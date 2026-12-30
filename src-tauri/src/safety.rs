use crate::models::{CleanMode, CleanProgressEvent, CleanResult, SkippedEntry};
use chrono::Local;
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use walkdir::WalkDir;

/// Normalize a path string for reliable, case-insensitive comparison on Windows.
pub fn normalize_path_key(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let mut normalized = stripped.replace('/', "\\");
    while normalized.ends_with('\\') && normalized.len() > 3 {
        normalized.pop();
    }
    if normalized.len() == 3 && normalized.ends_with(":\\") {
        normalized.pop();
    }
    normalized.to_lowercase()
}

/// Convert very long Windows paths (>= 240 chars) to extended-length `\\?\` paths
/// so filesystem metadata/removal succeeds past the legacy 260-char MAX_PATH limit.
pub fn to_long_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let raw = path.to_string_lossy();
        if raw.len() < 240 || raw.starts_with(r"\\?\") {
            return path.to_path_buf();
        }
        let replaced = raw.replace('/', "\\");
        if let Some(unc) = replaced.strip_prefix(r"\\") {
            return PathBuf::from(format!(r"\\?\UNC\{unc}"));
        }
        if replaced.len() >= 2 && replaced.as_bytes()[1] == b':' {
            return PathBuf::from(format!(r"\\?\{replaced}"));
        }
        path.to_path_buf()
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
    }
}

/// Strip extended-length `\\?\` prefix for external tools like Windows Explorer.
pub fn strip_long_path_prefix(path: &str) -> String {
    if let Some(rest) = path.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = path.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        path.to_string()
    }
}

/// Check symlink / Windows NTFS reparse point directly from an already-fetched `fs::Metadata`
/// (zero extra filesystem syscalls).
pub fn is_meta_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Returns true if `path` is a symlink, Windows NTFS directory junction, or reparse point.
/// We NEVER follow or descend into symlinks/junctions to prevent escaping into unintended folders.
pub fn is_reparse_or_symlink(path: &Path) -> bool {
    let probe = to_long_path(path);
    let Ok(meta) = fs::symlink_metadata(&probe) else {
        return false;
    };
    is_meta_reparse_or_symlink(&meta)
}

/// Returns true if `candidate` equals `protected` or is strictly inside `protected`.
pub fn is_same_or_inside(candidate: &Path, protected: &Path) -> bool {
    let cand = normalize_path_key(candidate);
    let prot = normalize_path_key(protected);
    is_key_same_or_inside(&cand, &prot)
}

#[inline]
fn is_key_same_or_inside(cand: &str, prot: &str) -> bool {
    if prot.is_empty() || cand.is_empty() {
        return false;
    }
    if cand == prot {
        return true;
    }
    cand.strip_prefix(prot)
        .is_some_and(|rest| rest.starts_with('\\'))
}

/// Find the first matching user whitelist entry protecting `path`, if any.
pub fn find_matching_whitelist(path: &Path, whitelist: &[String]) -> Option<String> {
    let cand = normalize_path_key(path);
    for entry in whitelist {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let prot = normalize_path_key(Path::new(trimmed));
        if is_key_same_or_inside(&cand, &prot) {
            return Some(trimmed.to_string());
        }
    }
    None
}

/// Cached built-in critical Windows & user personal root directories (computed ONCE per process —
/// eliminates thousands of repeated `SHGetKnownFolderPath` Win32 syscalls during bulk cleaning).
fn critical_system_roots_cached() -> &'static HashSet<String> {
    static ROOTS: OnceLock<HashSet<String>> = OnceLock::new();
    ROOTS.get_or_init(|| {
        let mut set = HashSet::from([
            r"c:".to_string(),
            r"d:".to_string(),
            r"e:".to_string(),
            r"c:\windows".to_string(),
            r"c:\windows\system32".to_string(),
            r"c:\windows\syswow64".to_string(),
            r"c:\windows\winsxs".to_string(),
            r"c:\program files".to_string(),
            r"c:\program files (x86)".to_string(),
            r"c:\users".to_string(),
            r"c:\programdata\microsoft\windows".to_string(),
        ]);

        if let Some(home) = dirs::home_dir() {
            let h = normalize_path_key(&home);
            set.insert(h.clone());
            set.insert(format!(r"{h}\desktop"));
            set.insert(format!(r"{h}\documents"));
            set.insert(format!(r"{h}\pictures"));
            set.insert(format!(r"{h}\videos"));
            set.insert(format!(r"{h}\music"));
        }

        set
    })
}

const DEEP_PROTECTED_OS_ROOTS: [&str; 6] = [
    r"c:\windows\system32",
    r"c:\windows\syswow64",
    r"c:\windows\winsxs",
    r"c:\windows\boot",
    r"c:\program files",
    r"c:\program files (x86)",
];

#[inline]
fn is_os_protected_key(cand: &str) -> bool {
    if cand.is_empty() {
        return true;
    }
    if cand.len() <= 2 && cand.ends_with(':') {
        return true;
    }
    if critical_system_roots_cached().contains(cand) {
        return true;
    }
    DEEP_PROTECTED_OS_ROOTS
        .iter()
        .any(|root| is_key_same_or_inside(cand, root))
}

/// Returns true if `path` is protected by built-in OS / Program Files / drive-root guardrails.
/// Note: `C:\Windows\Temp` is explicitly allowed as a subdir of `C:\Windows`,
/// while `C:\Windows` itself and `C:\Windows\System32` remain strictly blocked.
pub fn is_os_protected_path(path: &Path) -> bool {
    let cand = normalize_path_key(path);
    is_os_protected_key(&cand)
}

/// Pre-normalize a user whitelist slice once before entering hot scan/analyze/clean loops.
pub fn normalize_whitelist(whitelist: &[String]) -> Vec<String> {
    whitelist
        .iter()
        .map(|w| w.trim())
        .filter(|w| !w.is_empty())
        .map(|w| normalize_path_key(Path::new(w)))
        .collect()
}

/// Fast pre-normalized protection check for hot inner loops (5,000–500,000+ files).
#[inline]
pub fn is_key_protected_fast(cand: &str, normalized_whitelist: &[String]) -> bool {
    if normalized_whitelist
        .iter()
        .any(|prot| is_key_same_or_inside(cand, prot))
    {
        return true;
    }
    is_os_protected_key(cand)
}

/// Returns true if the target path is protected by either critical OS rules or user whitelist.
pub fn is_path_protected(path: &Path, whitelist: &[String]) -> bool {
    let cand = normalize_path_key(path);
    for entry in whitelist {
        let trimmed = entry.trim();
        if !trimmed.is_empty() {
            let prot = normalize_path_key(Path::new(trimmed));
            if is_key_same_or_inside(&cand, &prot) {
                return true;
            }
        }
    }
    is_os_protected_key(&cand)
}

/// Returns true if `path` is inside a known browser profile directory (Chrome, Edge, Brave, Firefox, Opera).
pub fn is_browser_profile_dir(path: &Path) -> bool {
    let key = normalize_path_key(path);
    is_browser_profile_key(&key)
}

#[inline]
fn is_browser_profile_key(key: &str) -> bool {
    const BROWSER_MARKERS: [&str; 5] = [
        r"\google\chrome\user data",
        r"\microsoft\edge\user data",
        r"\bravesoftware\brave-browser\user data",
        r"\mozilla\firefox\profiles",
        r"\opera software\opera",
    ];
    BROWSER_MARKERS.iter().any(|m| key.contains(m))
}

/// Defense-in-depth guard for browser directories: NEVER touch bookmarks, passwords,
/// cookies, history, extensions, or profile metadata.
pub fn is_browser_sensitive_path(path: &Path) -> bool {
    let key = normalize_path_key(path);
    is_browser_sensitive_key(&key)
}

#[inline]
fn is_browser_sensitive_key(key: &str) -> bool {
    const SENSITIVE_TOKENS: [&str; 15] = [
        "bookmarks",
        "login data",
        "web data",
        "cookies",
        "history",
        "local state",
        "preferences",
        "secure preferences",
        "extensions",
        "sessions",
        "sync data",
        "top sites",
        "favicons",
        "shortcuts",
        "network\\cookies",
    ];
    SENSITIVE_TOKENS.iter().any(|tok| key.contains(tok))
}

/// Non-destructive check to detect whether a file is currently locked by another process.
/// Used during scanning; during permanent deletion we unlink directly to avoid double-open AV stalls.
pub fn is_file_locked(path: &Path) -> bool {
    let probe = to_long_path(path);
    let Ok(meta) = fs::symlink_metadata(&probe) else {
        return false;
    };
    if meta.is_dir() || is_meta_reparse_or_symlink(&meta) {
        return false;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        match OpenOptions::new().read(true).share_mode(0).open(&probe) {
            Ok(_) => false,
            Err(err) => {
                // OS error 32 = ERROR_SHARING_VIOLATION, 33 = ERROR_LOCK_VIOLATION, 5 = ACCESS_DENIED
                matches!(err.raw_os_error(), Some(32) | Some(33) | Some(5))
            }
        }
    }
    #[cfg(not(windows))]
    {
        OpenOptions::new().read(true).open(&probe).is_err()
    }
}

/// Calculate the exact byte size of a file or directory safely, skipping symlinks/junctions
/// and unreadable entries. Reads metadata directly from `WalkDir::DirEntry` (`WIN32_FIND_DATA`)
/// to avoid redundant per-file `symlink_metadata` syscalls on Windows NTFS.
pub fn calculate_path_size(path: &Path) -> (u64, u64) {
    let probe = to_long_path(path);
    let Ok(meta) = fs::symlink_metadata(&probe) else {
        return (0, 0);
    };
    if is_meta_reparse_or_symlink(&meta) {
        return (0, 0);
    }
    if meta.is_file() {
        return (meta.len(), 1);
    }
    if !meta.is_dir() {
        return (0, 0);
    }
    let mut bytes = 0u64;
    let mut files = 0u64;
    let walker = WalkDir::new(&probe)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.file_type().is_symlink() {
                return false;
            }
            if e.file_type().is_dir() {
                // Uses cached entry metadata from FindNextFileW on Windows — zero extra syscall!
                return e
                    .metadata()
                    .map(|m| !is_meta_reparse_or_symlink(&m))
                    .unwrap_or(false);
            }
            true
        });

    for entry in walker.flatten() {
        if entry.file_type().is_file() {
            if let Ok(m) = entry.metadata() {
                if !is_meta_reparse_or_symlink(&m) {
                    bytes = bytes.saturating_add(m.len());
                    files = files.saturating_add(1);
                }
            }
        }
    }
    (bytes, files)
}

/// O(n * depth) deduplication of paths (case-insensitive on Windows) and pruning of any child
/// path whose ancestor directory is already selected. Replaces the old O(n^2) scan so 5,000+
/// paths deduplicate in < 2ms.
pub fn deduplicate_clean_paths(paths: &[String]) -> Vec<String> {
    let mut normalized_pairs: Vec<(String, String)> = Vec::with_capacity(paths.len());
    let mut seen_exact: HashSet<String> = HashSet::with_capacity(paths.len());

    for raw in paths {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let key = normalize_path_key(Path::new(trimmed));
        if seen_exact.insert(key.clone()) {
            normalized_pairs.push((key, trimmed.to_string()));
        }
    }

    // Sort shortest normalized path first so parent directories always precede descendants
    normalized_pairs.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));

    let mut kept_set: HashSet<String> = HashSet::with_capacity(normalized_pairs.len());
    let mut result: Vec<String> = Vec::with_capacity(normalized_pairs.len());

    for (key, original) in normalized_pairs {
        // Walk only ancestor prefixes at `\` boundaries — O(path depth), typically 4..10 checks
        let mut covered_by_parent = false;
        let bytes = key.as_bytes();
        for (idx, &b) in bytes.iter().enumerate() {
            if b == b'\\' && idx > 0 && kept_set.contains(&key[..idx]) {
                covered_by_parent = true;
                break;
            }
        }
        if !covered_by_parent {
            kept_set.insert(key);
            result.push(original);
        }
    }

    result
}

/// Clear the Windows read-only attribute only when the already-fetched metadata shows readonly.
#[inline]
fn clear_readonly_from_meta(path: &Path, meta: &fs::Metadata) {
    let mut perms = meta.permissions();
    if perms.readonly() {
        perms.set_readonly(false);
        let _ = fs::set_permissions(path, perms);
    }
}

fn friendly_remove_error(err: &std::io::Error) -> String {
    match err.raw_os_error() {
        Some(32) | Some(33) => "ไฟล์กำลังถูกใช้งานโดยระบบหรือโปรแกรมอื่น".to_string(),
        Some(5) => "ไม่มีสิทธิ์เข้าถึงหรือไฟล์ถูกล็อกโดยระบบ/แอนติไวรัส".to_string(),
        _ => format!("ข้ามไฟล์ที่ไม่สามารถลบได้: {err}"),
    }
}

/// Backward-compatible wrapper used by existing tests/callers without progress or cancel.
pub fn execute_clean(
    paths: &[String],
    mode: CleanMode,
    whitelist: &[String],
) -> CleanResult {
    let cancel = AtomicBool::new(false);
    execute_clean_with_progress(paths, mode, whitelist, &cancel, |_| {})
}

/// High-throughput, cooperative-cancel cleaning engine with throttled live progress events.
/// - O(n * depth) path deduplication
/// - Cached OS protection & pre-normalized whitelist (zero per-file SHGetKnownFolderPath calls)
/// - Direct unlink in Permanent mode (no redundant double-open AV stalls or double directory walks)
/// - Chunked Recycle Bin batches (`trash::delete_all`) with automatic per-item fallback on error
/// - Cooperative `cancel_flag` checked between every item AND inside large directory removals
pub fn execute_clean_with_progress<F>(
    paths: &[String],
    mode: CleanMode,
    whitelist: &[String],
    cancel_flag: &AtomicBool,
    mut on_progress: F,
) -> CleanResult
where
    F: FnMut(CleanProgressEvent),
{
    let started = Instant::now();
    let deduped = deduplicate_clean_paths(paths);
    let total = deduped.len() as u64;

    // Pre-normalize user whitelist once
    let norm_whitelist: Vec<String> = whitelist
        .iter()
        .map(|w| w.trim())
        .filter(|w| !w.is_empty())
        .map(|w| normalize_path_key(Path::new(w)))
        .collect();

    let mut cleaned_count = 0u64;
    let mut reclaimed_bytes = 0u64;
    let mut processed = 0u64;
    let mut skipped_locked: Vec<SkippedEntry> = Vec::new();
    let mut blocked_protected: Vec<String> = Vec::new();
    let mut cancelled = false;

    let throttle = Duration::from_millis(50);
    let mut last_emit = Instant::now() - throttle;

    let emit = |on_progress: &mut F,
                last_emit: &mut Instant,
                force: bool,
                processed: u64,
                total: u64,
                cleaned_count: u64,
                skipped_count: u64,
                reclaimed_bytes: u64,
                current_path: &str,
                cancelled: bool,
                phase: &str| {
        if !force && last_emit.elapsed() < throttle {
            return;
        }
        *last_emit = Instant::now();
        let elapsed_ms = started.elapsed().as_millis() as u64;
        let secs = (elapsed_ms as f64 / 1000.0).max(0.001);
        let pct = if total == 0 {
            100
        } else {
            ((processed.saturating_mul(100)) / total).min(100) as u8
        };
        on_progress(CleanProgressEvent {
            processed,
            total,
            percent: pct,
            cleaned_count,
            skipped_count,
            reclaimed_bytes,
            current_path: current_path.to_string(),
            elapsed_ms,
            items_per_sec: (processed as f64) / secs,
            cancelled,
            phase: phase.to_string(),
        });
    };

    emit(
        &mut on_progress,
        &mut last_emit,
        true,
        0,
        total,
        0,
        0,
        0,
        "กำลังเตรียมรายการและตรวจความปลอดภัย...",
        false,
        "preparing",
    );

    if mode == CleanMode::RecycleBin {
        // Chunked Recycle Bin batches (50 items/chunk) for 10x–20x faster Shell IFileOperation,
        // with per-item fallback whenever a chunk hits a locked/unmovable item.
        const RB_CHUNK_SIZE: usize = 50;
        let mut idx = 0usize;

        while idx < deduped.len() {
            if cancel_flag.load(Ordering::Relaxed) {
                cancelled = true;
                break;
            }

            let end = (idx + RB_CHUNK_SIZE).min(deduped.len());
            let mut batch_candidates: Vec<(&str, PathBuf, u64)> = Vec::with_capacity(end - idx);

            for raw in &deduped[idx..end] {
                if cancel_flag.load(Ordering::Relaxed) {
                    cancelled = true;
                    break;
                }
                let p = Path::new(raw);
                let long_p = to_long_path(p);
                let Ok(meta) = fs::symlink_metadata(&long_p) else {
                    processed += 1;
                    continue;
                };
                let key = normalize_path_key(p);

                if is_key_protected_fast(&key, &norm_whitelist)
                    || (is_browser_profile_key(&key) && is_browser_sensitive_key(&key))
                {
                    blocked_protected.push(raw.clone());
                    processed += 1;
                    continue;
                }
                if is_meta_reparse_or_symlink(&meta) {
                    skipped_locked.push(SkippedEntry {
                        path: raw.clone(),
                        reason: "ข้าม Symlink / Junction เพื่อความปลอดภัย".to_string(),
                    });
                    processed += 1;
                    continue;
                }
                if meta.is_dir()
                    && norm_whitelist
                        .iter()
                        .any(|w| is_key_same_or_inside(w, &key))
                {
                    blocked_protected.push(raw.clone());
                    processed += 1;
                    continue;
                }

                let size_before = if meta.is_file() {
                    meta.len()
                } else {
                    calculate_path_size(p).0
                };
                batch_candidates.push((raw.as_str(), long_p, size_before));
            }

            if !batch_candidates.is_empty() {
                let first_path = batch_candidates[0].0;
                emit(
                    &mut on_progress,
                    &mut last_emit,
                    false,
                    processed,
                    total,
                    cleaned_count,
                    skipped_locked.len() as u64,
                    reclaimed_bytes,
                    first_path,
                    false,
                    "cleaning",
                );

                let batch_paths: Vec<&Path> =
                    batch_candidates.iter().map(|(raw, _, _)| Path::new(*raw)).collect();

                if trash::delete_all(&batch_paths).is_ok() {
                    for (raw, long_p, sz) in batch_candidates {
                        processed += 1;
                        if fs::symlink_metadata(&long_p).is_err() {
                            cleaned_count += 1;
                            reclaimed_bytes = reclaimed_bytes.saturating_add(sz);
                        } else {
                            skipped_locked.push(SkippedEntry {
                                path: raw.to_string(),
                                reason: "ไฟล์ยังคงอยู่ในตำแหน่งเดิมหลังพยายามย้ายลงถังขยะ"
                                    .to_string(),
                            });
                        }
                    }
                } else {
                    // Fallback to per-item so one locked file never skips the rest of the chunk
                    for (raw, long_p, sz) in batch_candidates {
                        if cancel_flag.load(Ordering::Relaxed) {
                            cancelled = true;
                            break;
                        }
                        emit(
                            &mut on_progress,
                            &mut last_emit,
                            false,
                            processed,
                            total,
                            cleaned_count,
                            skipped_locked.len() as u64,
                            reclaimed_bytes,
                            raw,
                            false,
                            "cleaning",
                        );
                        match trash::delete(Path::new(raw)) {
                            Ok(_) if fs::symlink_metadata(&long_p).is_err() => {
                                cleaned_count += 1;
                                reclaimed_bytes = reclaimed_bytes.saturating_add(sz);
                            }
                            Ok(_) => {
                                skipped_locked.push(SkippedEntry {
                                    path: raw.to_string(),
                                    reason: "ไฟล์ยังคงอยู่ในตำแหน่งเดิมหลังพยายามย้ายลงถังขยะ"
                                        .to_string(),
                                });
                            }
                            Err(err) => {
                                skipped_locked.push(SkippedEntry {
                                    path: raw.to_string(),
                                    reason: format!("ข้ามไฟล์ที่ไม่สามารถย้ายลงถังขยะได้: {err}"),
                                });
                            }
                        }
                        processed += 1;
                    }
                }
            }

            idx = end;
            let last_label = deduped.get(end.saturating_sub(1)).map(|s| s.as_str()).unwrap_or("");
            emit(
                &mut on_progress,
                &mut last_emit,
                false,
                processed,
                total,
                cleaned_count,
                skipped_locked.len() as u64,
                reclaimed_bytes,
                last_label,
                cancelled,
                if cancelled { "cancelled" } else { "cleaning" },
            );
        }
    } else {
        // Permanent Delete mode: direct unlink without redundant AV-triggering read-open probes
        // or redundant double directory walks.
        for raw in &deduped {
            if cancel_flag.load(Ordering::Relaxed) {
                cancelled = true;
                break;
            }

            let p = Path::new(raw);
            let long_p = to_long_path(p);

            emit(
                &mut on_progress,
                &mut last_emit,
                false,
                processed,
                total,
                cleaned_count,
                skipped_locked.len() as u64,
                reclaimed_bytes,
                raw,
                false,
                "cleaning",
            );

            // File may have disappeared between scan and clean — advance processed cleanly
            let Ok(meta) = fs::symlink_metadata(&long_p) else {
                processed += 1;
                continue;
            };

            let key = normalize_path_key(p);

            if is_key_protected_fast(&key, &norm_whitelist)
                || (is_browser_profile_key(&key) && is_browser_sensitive_key(&key))
            {
                blocked_protected.push(raw.clone());
                processed += 1;
                continue;
            }

            if is_meta_reparse_or_symlink(&meta) {
                skipped_locked.push(SkippedEntry {
                    path: raw.clone(),
                    reason: "ข้าม Symlink / Junction เพื่อความปลอดภัย".to_string(),
                });
                processed += 1;
                continue;
            }

            if meta.is_file() {
                let sz = meta.len();
                clear_readonly_from_meta(&long_p, &meta);
                match fs::remove_file(&long_p) {
                    Ok(_) => {
                        cleaned_count += 1;
                        reclaimed_bytes = reclaimed_bytes.saturating_add(sz);
                    }
                    Err(err) => {
                        skipped_locked.push(SkippedEntry {
                            path: raw.clone(),
                            reason: friendly_remove_error(&err),
                        });
                    }
                }
            } else if meta.is_dir() {
                // Check if directory contains any whitelisted descendant
                if norm_whitelist
                    .iter()
                    .any(|w| is_key_same_or_inside(w, &key))
                {
                    blocked_protected.push(raw.clone());
                    processed += 1;
                    continue;
                }

                let mut sub_emit = |sub_path: &str, added_bytes: u64| {
                    emit(
                        &mut on_progress,
                        &mut last_emit,
                        false,
                        processed,
                        total,
                        cleaned_count,
                        skipped_locked.len() as u64,
                        reclaimed_bytes.saturating_add(added_bytes),
                        sub_path,
                        false,
                        "cleaning",
                    );
                };

                let (removed_bytes, removed_files, had_locked, sub_cancelled) =
                    remove_dir_best_effort_fast(
                        &long_p,
                        &norm_whitelist,
                        cancel_flag,
                        &mut sub_emit,
                    );

                let dir_gone = fs::symlink_metadata(&long_p).is_err();
                if removed_files > 0 || dir_gone {
                    cleaned_count += 1;
                    reclaimed_bytes = reclaimed_bytes.saturating_add(removed_bytes);
                }
                if had_locked {
                    skipped_locked.push(SkippedEntry {
                        path: raw.clone(),
                        reason: "ข้ามบางไฟล์ในโฟลเดอร์ที่กำลังถูกใช้งานหรือถูกล็อกอยู่".to_string(),
                    });
                }
                if sub_cancelled {
                    cancelled = true;
                    processed += 1;
                    break;
                }
            }

            processed += 1;
        }
    }

    let elapsed_ms = started.elapsed().as_millis() as u64;
    let remaining_count = total.saturating_sub(processed);

    emit(
        &mut on_progress,
        &mut last_emit,
        true,
        processed,
        total,
        cleaned_count,
        skipped_locked.len() as u64,
        reclaimed_bytes,
        if cancelled {
            "หยุดการทำงานตามคำขอของผู้ใช้แล้ว"
        } else {
            "ทำความสะอาดเสร็จสิ้น"
        },
        cancelled,
        if cancelled { "cancelled" } else { "done" },
    );

    CleanResult {
        cleaned_count,
        reclaimed_bytes,
        skipped_locked,
        blocked_protected,
        recycle_bin_emptied: false,
        cancelled,
        total_requested: total,
        remaining_count,
        elapsed_ms,
        mode,
        completed_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
    }
}

/// Fast single-pass bottom-up directory removal with cooperative cancellation,
/// symlink/junction skipping, direct unlink (no double-open AV scan), and live heartbeat callbacks.
fn remove_dir_best_effort_fast<F>(
    dir: &Path,
    norm_whitelist: &[String],
    cancel_flag: &AtomicBool,
    on_sub_progress: &mut F,
) -> (u64, u64, bool, bool)
where
    F: FnMut(&str, u64),
{
    let mut reclaimed = 0u64;
    let mut removed_files = 0u64;
    let mut had_locked = false;
    let mut was_cancelled = false;

    let walker = WalkDir::new(dir)
        .follow_links(false)
        .contents_first(true)
        .into_iter()
        .filter_entry(|e| !is_reparse_or_symlink(e.path()));

    for entry_res in walker {
        if cancel_flag.load(Ordering::Relaxed) {
            was_cancelled = true;
            break;
        }
        let Ok(entry) = entry_res else {
            had_locked = true;
            continue;
        };
        let p = entry.path();
        let key = normalize_path_key(p);
        if is_key_protected_fast(&key, norm_whitelist) {
            had_locked = true;
            continue;
        }

        let long_p = to_long_path(p);
        let ft = entry.file_type();
        if ft.is_symlink() {
            had_locked = true;
            continue;
        }

        if ft.is_file() {
            let Ok(meta) = fs::symlink_metadata(&long_p) else {
                continue;
            };
            if is_meta_reparse_or_symlink(&meta) {
                had_locked = true;
                continue;
            }
            let sz = meta.len();
            clear_readonly_from_meta(&long_p, &meta);
            match fs::remove_file(&long_p) {
                Ok(_) => {
                    reclaimed = reclaimed.saturating_add(sz);
                    removed_files += 1;
                    if removed_files % 25 == 0 {
                        on_sub_progress(&p.to_string_lossy(), reclaimed);
                    }
                }
                Err(_) => had_locked = true,
            }
        } else if ft.is_dir() {
            if fs::remove_dir(&long_p).is_err() {
                had_locked = true;
            }
        }
    }

    (reclaimed, removed_files, had_locked, was_cancelled)
}
