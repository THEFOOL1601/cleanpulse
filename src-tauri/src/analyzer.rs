use crate::advisor::classify_path;
use crate::models::{AnalyzeProgressEvent, DriveInfo, LargeEntry, LargeFilesResult};
use crate::safety::{
    is_meta_reparse_or_symlink, normalize_path_key, strip_long_path_prefix, to_long_path,
};
use chrono::{DateTime, Local, Utc};
use jwalk::WalkDir as JWalkDir;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use sysinfo::Disks;

const THIRTY_GB: u64 = 30 * 1024 * 1024 * 1024;
const TEN_GB: u64 = 10 * 1024 * 1024 * 1024;
const FIVE_MB: u64 = 5 * 1024 * 1024;
const TEN_MB: u64 = 10 * 1024 * 1024;

/// Retrieve live disk space telemetry for fixed Windows drives (prioritizing C: and D:).
pub fn get_drives() -> Vec<DriveInfo> {
    let disks = Disks::new_with_refreshed_list();
    let mut out = Vec::new();

    for disk in disks.list() {
        let mount = disk.mount_point().to_string_lossy().to_string();
        let total = disk.total_space();
        if total == 0 {
            continue;
        }
        let free = disk.available_space();
        let used = total.saturating_sub(free);
        let used_percent = ((used as f64 / total as f64) * 1000.0).round() / 10.0;
        let letter = mount
            .chars()
            .next()
            .map(|c| format!("{}:", c.to_ascii_uppercase()))
            .unwrap_or_else(|| mount.clone());
        let is_system_drive = letter.eq_ignore_ascii_case("C:");
        let label_raw = disk.name().to_string_lossy().to_string();
        let label = if label_raw.trim().is_empty() {
            if is_system_drive {
                "Windows System".to_string()
            } else {
                "Local Disk".to_string()
            }
        } else {
            label_raw
        };

        let low_space_warning = (is_system_drive && free < THIRTY_GB) || used_percent >= 88.0;
        let critical_space_warning = (is_system_drive && free < TEN_GB) || used_percent >= 95.0;

        out.push(DriveInfo {
            letter,
            label,
            mount_point: mount,
            file_system: disk.file_system().to_string_lossy().to_string(),
            total_bytes: total,
            used_bytes: used,
            free_bytes: free,
            used_percent,
            is_system_drive,
            low_space_warning,
            critical_space_warning,
        });
    }

    out.sort_by(|a, b| a.letter.cmp(&b.letter));
    out
}

fn format_time(st: SystemTime) -> String {
    let dt: DateTime<Local> = DateTime::<Utc>::from(st).with_timezone(&Local);
    dt.format("%Y-%m-%d %H:%M").to_string()
}

/// Entry stored inside the bounded Top-N min-heap (avoids String/Advice allocations for discarded files).
#[derive(Eq, PartialEq)]
struct HeapFile {
    size: u64,
    path: PathBuf,
    modified: Option<SystemTime>,
}

impl Ord for HeapFile {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.size
            .cmp(&other.size)
            .then_with(|| self.path.cmp(&other.path))
    }
}

impl PartialOrd for HeapFile {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Zero-allocation helper to slice depth-1 and depth-2 ancestor folder prefixes directly from a
/// Windows path string relative to `root_prefix_len`. Eliminates per-file `Vec<Component>` allocations.
#[inline]
fn extract_depth_1_2_slices(path_str: &str, root_prefix_len: usize) -> (Option<&str>, Option<&str>) {
    let bytes = path_str.as_bytes();
    if bytes.len() <= root_prefix_len {
        return (None, None);
    }
    let mut start = root_prefix_len;
    while start < bytes.len() && (bytes[start] == b'\\' || bytes[start] == b'/') {
        start += 1;
    }
    if start >= bytes.len() {
        return (None, None);
    }

    // Find first separator after depth-1 component (only valid if there's a file/child beneath it)
    let mut sep1 = None;
    for i in start..bytes.len() {
        if bytes[i] == b'\\' || bytes[i] == b'/' {
            sep1 = Some(i);
            break;
        }
    }
    let Some(s1) = sep1 else {
        return (None, None);
    };
    let d1 = &path_str[..s1];

    // Find second separator after depth-2 component
    let mut sep2 = None;
    for i in (s1 + 1)..bytes.len() {
        if bytes[i] == b'\\' || bytes[i] == b'/' {
            sep2 = Some(i);
            break;
        }
    }
    let d2 = sep2.map(|s2| &path_str[..s2]);
    (Some(d1), d2)
}

#[inline]
fn is_fast_skip_dir_name(name: &str, depth: usize) -> bool {
    if depth <= 1 {
        if name.eq_ignore_ascii_case("$Recycle.Bin")
            || name.eq_ignore_ascii_case("System Volume Information")
            || name.eq_ignore_ascii_case("$WinREAgent")
            || name.eq_ignore_ascii_case("Recovery")
        {
            return true;
        }
    }
    if depth == 2 && name.eq_ignore_ascii_case("WinSxS") {
        return true;
    }
    false
}

/// Backward-compatible wrapper for callers/tests without live progress or cancel flag.
pub fn analyze_large_files(
    root_path: &str,
    top_n: usize,
    whitelist: &[String],
) -> Result<LargeFilesResult, String> {
    let cancel = Arc::new(AtomicBool::new(false));
    analyze_large_files_with_progress(root_path, top_n, whitelist, cancel, |_| {})
}

/// Ultra-fast single-pass Windows NTFS analyzer:
/// - Parallel directory enumeration via `jwalk` (Rayon pool)
/// - Reads size & `FILE_ATTRIBUTE_REPARSE_POINT` directly from `WIN32_FIND_DATA` (zero redundant syscalls!)
/// - Bounded min-heap (`BinaryHeap<Reverse<HeapFile>>`) for Top-N files (constant tiny memory)
/// - Zero-allocation depth-1/depth-2 folder size accumulation via string-slice lookup
/// - Throttled `analyze-progress` events (~55ms) + cooperative `cancel_flag` returning partial Top-N results!
pub fn analyze_large_files_with_progress<F>(
    root_path: &str,
    top_n: usize,
    whitelist: &[String],
    cancel_flag: Arc<AtomicBool>,
    mut on_progress: F,
) -> Result<LargeFilesResult, String>
where
    F: FnMut(AnalyzeProgressEvent),
{
    let started = Instant::now();
    let root = PathBuf::from(root_path);
    if !root.exists() {
        return Err(format!("ไม่พบเส้นทาง {root_path}"));
    }

    let limit = top_n.clamp(10, 100);
    let root_str = root.to_string_lossy().to_string();
    let root_prefix_len = root_str.trim_end_matches(['\\', '/']).len();
    let root_norm = normalize_path_key(&root);

    let mut top_heap: BinaryHeap<Reverse<HeapFile>> = BinaryHeap::with_capacity(limit + 1);
    let mut folder_sizes: HashMap<String, u64> = HashMap::with_capacity(2048);
    let mut scanned_files = 0u64;
    let mut scanned_folders = 0u64;
    let mut total_bytes_scanned = 0u64;
    let mut current_dir = root_str.clone();
    let mut cancelled = false;

    let throttle = Duration::from_millis(55);
    let mut last_emit = Instant::now() - throttle;

    let emit = |on_progress: &mut F,
                last_emit: &mut Instant,
                force: bool,
                files_scanned: u64,
                folders_scanned: u64,
                bytes_scanned: u64,
                current_dir: &str,
                cancelled: bool,
                phase: &str| {
        if !force && last_emit.elapsed() < throttle {
            return;
        }
        *last_emit = Instant::now();
        let elapsed_ms = started.elapsed().as_millis() as u64;
        let secs = (elapsed_ms as f64 / 1000.0).max(0.001);
        on_progress(AnalyzeProgressEvent {
            files_scanned,
            folders_scanned,
            bytes_scanned,
            elapsed_ms,
            items_per_sec: (files_scanned as f64) / secs,
            current_dir: current_dir.to_string(),
            cancelled,
            phase: phase.to_string(),
        });
    };

    emit(
        &mut on_progress,
        &mut last_emit,
        true,
        0,
        0,
        0,
        &current_dir,
        false,
        "analyzing",
    );

    let cancel_for_walk = Arc::clone(&cancel_flag);
    let walker = JWalkDir::new(&root)
        .follow_links(false)
        .skip_hidden(false)
        .process_read_dir(move |depth, _path, _state, children| {
            // Cooperative abort: clear children immediately so Rayon worker threads stop descending!
            if cancel_for_walk.load(Ordering::Relaxed) {
                children.clear();
                return;
            }
            let d = depth.unwrap_or(0) + 1;
            children.retain(|entry_res| {
                let Ok(entry) = entry_res else {
                    return false;
                };
                let ft = entry.file_type();
                if ft.is_symlink() {
                    return false;
                }
                if ft.is_dir() {
                    let name = entry.file_name().to_string_lossy();
                    if is_fast_skip_dir_name(&name, d) {
                        return false;
                    }
                    // Uses WIN32_FIND_DATA metadata cached by jwalk — zero extra Win32 syscall!
                    if let Ok(meta) = entry.metadata() {
                        if is_meta_reparse_or_symlink(&meta) {
                            return false;
                        }
                    } else {
                        return false;
                    }
                }
                true
            });
        });

    for entry_res in walker {
        if cancel_flag.load(Ordering::Relaxed) {
            cancelled = true;
            break;
        }
        let Ok(entry) = entry_res else {
            continue;
        };

        let ft = entry.file_type();
        if ft.is_dir() {
            scanned_folders += 1;
            if scanned_folders % 32 == 0 || last_emit.elapsed() >= throttle {
                current_dir = entry.path().to_string_lossy().into_owned();
                emit(
                    &mut on_progress,
                    &mut last_emit,
                    false,
                    scanned_files,
                    scanned_folders,
                    total_bytes_scanned,
                    &current_dir,
                    false,
                    "analyzing",
                );
            }
            continue;
        }

        if !ft.is_file() {
            continue;
        }

        // Reads WIN32_FIND_DATA directly from DirEntry (zero extra stat syscall!)
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if is_meta_reparse_or_symlink(&meta) {
            continue;
        }

        let size = meta.len();
        scanned_files += 1;
        total_bytes_scanned = total_bytes_scanned.saturating_add(size);

        let path = entry.path();
        let path_cow = path.to_string_lossy();

        // Zero-allocation depth-1 & depth-2 ancestor rollup
        let (d1_opt, d2_opt) = extract_depth_1_2_slices(&path_cow, root_prefix_len);
        if let Some(d1) = d1_opt {
            if let Some(acc) = folder_sizes.get_mut(d1) {
                *acc = acc.saturating_add(size);
            } else {
                folder_sizes.insert(d1.to_string(), size);
            }
        }
        if let Some(d2) = d2_opt {
            if let Some(acc) = folder_sizes.get_mut(d2) {
                *acc = acc.saturating_add(size);
            } else {
                folder_sizes.insert(d2.to_string(), size);
            }
        }

        // Bounded Top-N min-heap for files >= 5 MB (no String/Advice allocations for losers!)
        if size >= FIVE_MB {
            let should_insert = if top_heap.len() < limit {
                true
            } else if let Some(Reverse(smallest)) = top_heap.peek() {
                size > smallest.size
            } else {
                false
            };

            if should_insert {
                if top_heap.len() >= limit {
                    top_heap.pop();
                }
                top_heap.push(Reverse(HeapFile {
                    size,
                    path,
                    modified: meta.modified().ok(),
                }));
            }
        }

        if scanned_files % 512 == 0 {
            emit(
                &mut on_progress,
                &mut last_emit,
                false,
                scanned_files,
                scanned_folders,
                total_bytes_scanned,
                &current_dir,
                false,
                "analyzing",
            );
        }
    }

    if cancel_flag.load(Ordering::Relaxed) {
        cancelled = true;
    }

    emit(
        &mut on_progress,
        &mut last_emit,
        true,
        scanned_files,
        scanned_folders,
        total_bytes_scanned,
        if cancelled {
            "กำลังสรุปผลบางส่วนที่วิเคราะห์ได้..."
        } else {
            "กำลังจัดอันดับและจำแนกระดับความปลอดภัย..."
        },
        cancelled,
        "sorting",
    );

    // Materialize ONLY the winning Top-N files with Advice & timestamps
    let mut winning_files: Vec<HeapFile> = top_heap.into_iter().map(|Reverse(f)| f).collect();
    winning_files.sort_by(|a, b| b.size.cmp(&a.size));

    let largest_files: Vec<LargeEntry> = winning_files
        .into_iter()
        .map(|hf| {
            let name = hf
                .path
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();
            let extension = hf
                .path
                .extension()
                .map(|s| format!(".{}", s.to_string_lossy().to_lowercase()))
                .unwrap_or_else(|| "ไฟล์".to_string());
            let modified_at = hf
                .modified
                .map(format_time)
                .unwrap_or_else(|| "-".to_string());
            let advice = classify_path(&hf.path, false, whitelist);
            LargeEntry {
                name,
                path: hf.path.to_string_lossy().to_string(),
                size_bytes: hf.size,
                is_dir: false,
                modified_at,
                extension,
                advice,
            }
        })
        .collect();

    // Sort & materialize ONLY Top-N winning folders (>= 10 MB)
    let mut folder_candidates: Vec<(String, u64)> = folder_sizes
        .into_iter()
        .filter(|(p, sz)| *sz >= TEN_MB && normalize_path_key(Path::new(p)) != root_norm)
        .collect();
    folder_candidates.sort_by(|a, b| b.1.cmp(&a.1));
    folder_candidates.truncate(limit);

    let largest_folders: Vec<LargeEntry> = folder_candidates
        .into_iter()
        .map(|(p_str, sz)| {
            let p = Path::new(&p_str);
            let name = p
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| p_str.clone());
            let modified_at = fs::symlink_metadata(to_long_path(p))
                .and_then(|m| m.modified())
                .map(format_time)
                .unwrap_or_else(|_| "-".to_string());
            let advice = classify_path(p, true, whitelist);
            LargeEntry {
                name,
                path: p_str,
                size_bytes: sz,
                is_dir: true,
                modified_at,
                extension: "โฟลเดอร์".to_string(),
                advice,
            }
        })
        .collect();

    emit(
        &mut on_progress,
        &mut last_emit,
        true,
        scanned_files,
        scanned_folders,
        total_bytes_scanned,
        if cancelled {
            "หยุดการวิเคราะห์ตามคำขอ — แสดงผลบางส่วนที่ตรวจพบแล้ว"
        } else {
            "วิเคราะห์พื้นที่เสร็จสมบูรณ์"
        },
        cancelled,
        if cancelled { "cancelled" } else { "done" },
    );

    Ok(LargeFilesResult {
        root_path: root_str,
        duration_ms: started.elapsed().as_millis() as u64,
        scanned_files,
        scanned_folders,
        total_bytes_scanned,
        cancelled,
        largest_files,
        largest_folders,
    })
}

/// Format Windows Explorer command-line arguments safely, handling spaces, commas, and Thai Unicode.
pub fn build_explorer_raw_arg(target_path: &str, is_file: bool) -> String {
    let clean = strip_long_path_prefix(target_path)
        .replace('/', "\\")
        .replace('"', "");
    if is_file {
        format!("/select,\"{clean}\"")
    } else {
        format!("\"{clean}\"")
    }
}

/// Reveal a file or folder cleanly in Windows File Explorer (supports spaces, commas & Thai paths).
pub fn open_in_explorer(target_path: &str) -> Result<(), String> {
    let cleaned = strip_long_path_prefix(target_path);
    let p = Path::new(&cleaned);
    let long_p = to_long_path(p);
    let meta = fs::symlink_metadata(&long_p)
        .map_err(|_| format!("ไม่พบเส้นทาง {cleaned}"))?;

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;
        let raw_arg = build_explorer_raw_arg(&cleaned, meta.is_file());
        Command::new("explorer.exe")
            .raw_arg(&raw_arg)
            .spawn()
            .map_err(|e| format!("ไม่สามารถเปิด File Explorer ได้: {e}"))?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        Ok(())
    }
}
