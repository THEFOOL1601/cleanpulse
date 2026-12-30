use crate::advisor::{advice_for_category, build_protected_summary};
use crate::models::{
    AppConfig, RecycleBinInfo, SafetyLevel, ScanCategory, ScanProgressEvent, ScanSummary,
    ScannedItem,
};
use crate::safety::{
    calculate_path_size, is_browser_sensitive_path, is_file_locked, is_key_protected_fast,
    is_meta_reparse_or_symlink, is_reparse_or_symlink, normalize_path_key, normalize_whitelist,
    to_long_path,
};
use chrono::{DateTime, Local, Utc};
use jwalk::WalkDir as JWalkDir;
use rayon::prelude::*;
use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Instant, SystemTime};

fn format_system_time(st: SystemTime) -> (String, i64) {
    let dt: DateTime<Local> = DateTime::<Utc>::from(st).with_timezone(&Local);
    (dt.format("%Y-%m-%d %H:%M").to_string(), dt.timestamp())
}

fn modified_info(meta: &fs::Metadata) -> (String, i64) {
    meta.modified()
        .map(format_system_time)
        .unwrap_or_else(|_| ("-".to_string(), 0))
}

/// Query Windows Recycle Bin size and item count safely via Win32 Shell API.
pub fn query_recycle_bin() -> RecycleBinInfo {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::Shell::{SHQueryRecycleBinW, SHQUERYRBINFO};
        unsafe {
            let mut info: SHQUERYRBINFO = std::mem::zeroed();
            info.cbSize = std::mem::size_of::<SHQUERYRBINFO>() as u32;
            let hr = SHQueryRecycleBinW(std::ptr::null(), &mut info);
            if hr == 0 {
                return RecycleBinInfo {
                    size_bytes: info.i64Size.max(0) as u64,
                    item_count: info.i64NumItems.max(0) as u64,
                };
            }
        }
    }
    RecycleBinInfo {
        size_bytes: 0,
        item_count: 0,
    }
}

/// Safely empty the Windows Recycle Bin when explicitly confirmed by the user.
pub fn empty_windows_recycle_bin() -> Result<(), String> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::Shell::{
            SHEmptyRecycleBinW, SHERB_NOCONFIRMATION, SHERB_NOPROGRESSUI, SHERB_NOSOUND,
        };
        let info = query_recycle_bin();
        if info.item_count == 0 && info.size_bytes == 0 {
            return Ok(());
        }
        unsafe {
            let flags = SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND;
            let hr = SHEmptyRecycleBinW(std::ptr::null_mut(), std::ptr::null(), flags);
            if hr == 0 {
                Ok(())
            } else {
                Err(format!("ไม่สามารถล้างถังขยะได้ (รหัสข้อผิดพลาด 0x{hr:08x})"))
            }
        }
    }
    #[cfg(not(windows))]
    {
        Ok(())
    }
}

/// Scan direct children of a list of safe cache/temp roots in parallel.
/// Uses pre-normalized whitelist + single-syscall metadata inspection (zero redundant stat calls).
pub fn scan_directory_children(
    category_id: &str,
    roots: &[PathBuf],
    whitelist: &[String],
    default_selected: bool,
    filter_browser_sensitive: bool,
    note_label: Option<&str>,
) -> (Vec<ScannedItem>, u64) {
    let norm_wl = normalize_whitelist(whitelist);
    scan_directory_children_fast(
        category_id,
        roots,
        &norm_wl,
        default_selected,
        filter_browser_sensitive,
        note_label,
    )
}

fn scan_directory_children_fast(
    category_id: &str,
    roots: &[PathBuf],
    norm_wl: &[String],
    default_selected: bool,
    filter_browser_sensitive: bool,
    note_label: Option<&str>,
) -> (Vec<ScannedItem>, u64) {
    let mut raw_entries: Vec<(PathBuf, String)> = Vec::new();
    let mut seen = HashSet::new();

    for root in roots {
        if !root.exists() || !root.is_dir() || is_reparse_or_symlink(root) {
            continue;
        }
        let root_key = normalize_path_key(root);
        if is_key_protected_fast(&root_key, norm_wl) {
            continue;
        }
        if let Ok(rd) = fs::read_dir(root) {
            for entry in rd.flatten() {
                let p = entry.path();
                let key = normalize_path_key(&p);
                if seen.insert(key.clone()) {
                    raw_entries.push((p, key));
                }
            }
        }
    }

    let skipped_locked = AtomicU64::new(0);
    let base_advice = advice_for_category(category_id);

    let mut items: Vec<ScannedItem> = raw_entries
        .into_par_iter()
        .filter_map(|(p, key)| {
            if is_key_protected_fast(&key, norm_wl) {
                return None;
            }
            if filter_browser_sensitive && is_browser_sensitive_path(&p) {
                return None;
            }
            let long_p = to_long_path(&p);
            let meta = match fs::symlink_metadata(&long_p) {
                Ok(m) => m,
                Err(_) => {
                    skipped_locked.fetch_add(1, Ordering::Relaxed);
                    return None;
                }
            };
            // Single metadata check for both symlink and NTFS junction!
            if is_meta_reparse_or_symlink(&meta) {
                return None;
            }
            if meta.is_file() && is_file_locked(&p) {
                skipped_locked.fetch_add(1, Ordering::Relaxed);
                return None;
            }

            let is_dir = meta.is_dir();
            let (size_bytes, file_count) = if is_dir {
                calculate_path_size(&p)
            } else {
                (meta.len(), 1)
            };

            if size_bytes == 0 && !is_dir {
                return None;
            }

            let (modified_at, modified_ts) = modified_info(&meta);
            let name = p
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| p.to_string_lossy().to_string());
            let path_str = p.to_string_lossy().to_string();

            Some(ScannedItem {
                id: format!("{category_id}:{key}"),
                category_id: category_id.to_string(),
                name,
                path: path_str,
                size_bytes,
                modified_at,
                modified_ts,
                is_dir,
                file_count,
                selected: default_selected,
                note: note_label.map(|s| s.to_string()),
                advice: base_advice.clone(),
            })
        })
        .collect();

    items.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    (items, skipped_locked.load(Ordering::Relaxed))
}

fn discover_browser_cache_dirs() -> Vec<PathBuf> {
    let mut dirs_out = Vec::new();
    let Some(local_app) = dirs::data_local_dir() else {
        return dirs_out;
    };

    let browsers = [
        local_app.join(r"Microsoft\Edge\User Data"),
        local_app.join(r"Google\Chrome\User Data"),
    ];
    let safe_cache_subfolders = [
        r"Cache\Cache_Data",
        r"Code Cache\js",
        r"Code Cache\wasm",
        r"GPUCache",
        r"GrShaderCache",
        r"Service Worker\CacheStorage",
    ];

    for user_data in &browsers {
        if !user_data.exists() {
            continue;
        }
        if let Ok(entries) = fs::read_dir(user_data) {
            for entry in entries.flatten() {
                let profile_path = entry.path();
                if !profile_path.is_dir() || is_reparse_or_symlink(&profile_path) {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_string();
                if name == "Default" || name.starts_with("Profile ") || name == "Guest Profile" {
                    for sub in &safe_cache_subfolders {
                        let candidate = profile_path.join(sub);
                        if candidate.exists()
                            && !is_reparse_or_symlink(&candidate)
                            && !is_browser_sensitive_path(&candidate)
                        {
                            dirs_out.push(candidate);
                        }
                    }
                }
            }
        }
    }
    dirs_out
}

fn discover_dev_package_cache_dirs() -> Vec<PathBuf> {
    let mut dirs_out = Vec::new();
    if let Some(local_app) = dirs::data_local_dir() {
        dirs_out.push(local_app.join(r"pip\cache"));
        dirs_out.push(local_app.join(r"uv\cache"));
        dirs_out.push(local_app.join("npm-cache"));
    }
    if let Some(roaming) = dirs::config_dir() {
        dirs_out.push(roaming.join("npm-cache"));
    }
    if let Some(home) = dirs::home_dir() {
        dirs_out.push(home.join(r".cargo\registry\cache"));
        dirs_out.push(home.join(r".cargo\registry\src"));
    }
    dirs_out
        .into_iter()
        .filter(|p| p.exists() && !is_reparse_or_symlink(p))
        .collect()
}

fn discover_creative_cache_dirs() -> Vec<PathBuf> {
    let mut dirs_out = Vec::new();
    if let Some(roaming) = dirs::config_dir() {
        dirs_out.push(roaming.join(r"Adobe\Common\Media Cache Files"));
        dirs_out.push(roaming.join(r"Adobe\Common\Media Cache"));
        dirs_out.push(roaming.join(r"Adobe\Common\Peak Files"));
        dirs_out.push(roaming.join(r"Adobe\Common\Team Projects Cache"));
    }
    if let Some(local_app) = dirs::data_local_dir() {
        let ae_root = local_app.join(r"Adobe\After Effects");
        if let Ok(entries) = fs::read_dir(&ae_root) {
            for e in entries.flatten() {
                let dc = e.path().join("Disk Cache");
                if dc.exists() {
                    dirs_out.push(dc);
                }
            }
        }
        let ps_temp = local_app.join(r"Adobe\Photoshop");
        if ps_temp.exists() {
            if let Ok(entries) = fs::read_dir(&ps_temp) {
                for e in entries.flatten() {
                    let cache_dir = e.path().join("Cache");
                    if cache_dir.exists() {
                        dirs_out.push(cache_dir);
                    }
                }
            }
        }
    }
    dirs_out
        .into_iter()
        .filter(|p| p.exists() && !is_reparse_or_symlink(p))
        .collect()
}

/// Scan user-chosen project root directories for stale `target/`, `node_modules/`, and `.venv/` folders.
pub fn scan_dev_project_artifacts(
    roots: &[String],
    whitelist: &[String],
) -> Vec<ScannedItem> {
    let norm_wl = normalize_whitelist(whitelist);
    scan_dev_project_artifacts_fast(roots, &norm_wl)
}

fn scan_dev_project_artifacts_fast(
    roots: &[String],
    norm_wl: &[String],
) -> Vec<ScannedItem> {
    let mut candidate_dirs: Vec<(PathBuf, &'static str)> = Vec::new();
    let mut seen = HashSet::new();

    for raw_root in roots {
        let root = PathBuf::from(raw_root.trim());
        if !root.exists()
            || !root.is_dir()
            || is_reparse_or_symlink(&root)
            || is_key_protected_fast(&normalize_path_key(&root), norm_wl)
        {
            continue;
        }

        let mut iter = walkdir::WalkDir::new(&root)
            .max_depth(4)
            .follow_links(false)
            .into_iter();

        while let Some(Ok(entry)) = iter.next() {
            let path = entry.path();
            if !entry.file_type().is_dir() {
                continue;
            }
            let is_reparse = entry
                .metadata()
                .map(|m| is_meta_reparse_or_symlink(&m))
                .unwrap_or(true);
            let key = normalize_path_key(path);
            if is_reparse || is_key_protected_fast(&key, norm_wl) {
                iter.skip_current_dir();
                continue;
            }
            let name = entry.file_name().to_string_lossy();
            let parent = path.parent();
            let matched: Option<&'static str> = match name.as_ref() {
                "target" if parent.is_some_and(|p| p.join("Cargo.toml").exists()) => {
                    Some("Rust build target/")
                }
                "node_modules" if parent.is_some_and(|p| p.join("package.json").exists()) => {
                    Some("Node.js node_modules/")
                }
                ".venv" | "venv" if path.join("pyvenv.cfg").exists() => {
                    Some("Python virtual env")
                }
                ".git" => {
                    iter.skip_current_dir();
                    None
                }
                _ => None,
            };

            if let Some(note) = matched {
                if seen.insert(key) {
                    candidate_dirs.push((path.to_path_buf(), note));
                }
                iter.skip_current_dir();
            }
        }
    }

    let base_advice = advice_for_category("dev_project_artifacts");

    let mut items: Vec<ScannedItem> = candidate_dirs
        .into_par_iter()
        .filter_map(|(path, note)| {
            let (size_bytes, file_count) = calculate_path_size(&path);
            if size_bytes == 0 {
                return None;
            }
            let meta = fs::symlink_metadata(to_long_path(&path)).ok()?;
            let (modified_at, modified_ts) = modified_info(&meta);
            let display_name = path
                .parent()
                .and_then(|p| p.file_name())
                .map(|proj| {
                    format!(
                        "{}\\{}",
                        proj.to_string_lossy(),
                        path.file_name().unwrap_or_default().to_string_lossy()
                    )
                })
                .unwrap_or_else(|| path.to_string_lossy().to_string());

            Some(ScannedItem {
                id: format!("dev_project_artifacts:{}", normalize_path_key(&path)),
                category_id: "dev_project_artifacts".to_string(),
                name: display_name,
                path: path.to_string_lossy().to_string(),
                size_bytes,
                modified_at,
                modified_ts,
                is_dir: true,
                file_count,
                selected: false,
                note: Some(note.to_string()),
                advice: base_advice.clone(),
            })
        })
        .collect();

    items.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    items
}

/// Scan Downloads folder for installers/archives older than `older_than_days` (unchecked by default).
pub fn scan_old_downloads(
    downloads_dir: &Path,
    older_than_days: u32,
    whitelist: &[String],
) -> Vec<ScannedItem> {
    let norm_wl = normalize_whitelist(whitelist);
    scan_old_downloads_fast(downloads_dir, older_than_days, &norm_wl)
}

fn scan_old_downloads_fast(
    downloads_dir: &Path,
    older_than_days: u32,
    norm_wl: &[String],
) -> Vec<ScannedItem> {
    if !downloads_dir.exists()
        || !downloads_dir.is_dir()
        || is_reparse_or_symlink(downloads_dir)
        || is_key_protected_fast(&normalize_path_key(downloads_dir), norm_wl)
    {
        return Vec::new();
    }

    let cutoff_secs = (older_than_days as i64) * 86_400;
    let now_ts = Utc::now().timestamp();
    let target_exts = ["exe", "msi", "zip", "iso", "rar", "7z"];
    let base_advice = advice_for_category("downloads_old");

    let mut items: Vec<ScannedItem> = JWalkDir::new(downloads_dir)
        .max_depth(2)
        .follow_links(false)
        .into_iter()
        .flatten()
        .filter_map(|e| {
            if !e.file_type().is_file() {
                return None;
            }
            let meta = e.metadata().ok()?;
            if is_meta_reparse_or_symlink(&meta) {
                return None;
            }
            let p = e.path();
            let key = normalize_path_key(&p);
            if is_key_protected_fast(&key, norm_wl) {
                return None;
            }
            let ext = p.extension()?.to_string_lossy().to_lowercase();
            if !target_exts.contains(&ext.as_str()) {
                return None;
            }
            let (modified_at, modified_ts) = modified_info(&meta);
            let age_secs = now_ts.saturating_sub(modified_ts);
            if age_secs < cutoff_secs {
                return None;
            }
            let age_days = age_secs / 86_400;
            let name = p.file_name()?.to_string_lossy().to_string();

            Some(ScannedItem {
                id: format!("downloads_old:{key}"),
                category_id: "downloads_old".to_string(),
                name,
                path: p.to_string_lossy().to_string(),
                size_bytes: meta.len(),
                modified_at,
                modified_ts,
                is_dir: false,
                file_count: 1,
                selected: false,
                note: Some(format!("ไฟล์ .{ext} อายุ {age_days} วัน")),
                advice: base_advice.clone(),
            })
        })
        .collect();

    items.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    items
}

/// Execute all 7 independent categories concurrently on Rayon for peak multi-core Windows speed,
/// emitting smooth progress updates as each category completes.
pub fn run_full_scan<F>(config: &AppConfig, on_progress: F) -> ScanSummary
where
    F: FnMut(ScanProgressEvent) + Send,
{
    let started = Instant::now();
    let norm_wl = normalize_whitelist(&config.whitelist);
    let progress_cb = Mutex::new(on_progress);
    let completed_cats = AtomicU64::new(0);
    let running_bytes_acc = AtomicU64::new(0);
    let running_items_acc = AtomicU64::new(0);

    let emit_step = |cat_id: &str, msg: &str, add_bytes: u64, add_items: u64| {
        let done = completed_cats.fetch_add(1, Ordering::Relaxed) + 1;
        let b = running_bytes_acc.fetch_add(add_bytes, Ordering::Relaxed) + add_bytes;
        let it = running_items_acc.fetch_add(add_items, Ordering::Relaxed) + add_items;
        let pct = ((done * 95) / 7).min(98) as u8;
        if let Ok(mut cb) = progress_cb.lock() {
            cb(ScanProgressEvent {
                percent: pct,
                category: cat_id.to_string(),
                message: msg.to_string(),
                found_bytes: b,
                found_items: it,
            });
        }
    };

    if let Ok(mut cb) = progress_cb.lock() {
        cb(ScanProgressEvent {
            percent: 6,
            category: "start".into(),
            message: "กำลังสแกนทั้ง 7 หมวดหมู่พร้อมกันแบบขนาน (Multi-Core NTFS Turbo)...".into(),
            found_bytes: 0,
            found_items: 0,
        });
    }

    // Run all 7 independent categories in parallel across Rayon worker threads
    let tasks: [usize; 7] = [0, 1, 2, 3, 4, 5, 6];
    let mut results: Vec<(usize, ScanCategory)> = tasks
        .into_par_iter()
        .map(|slot| {
            let cat = match slot {
                0 => {
                    let mut temp_roots = Vec::new();
                    if let Ok(user_temp) = env::var("TEMP") {
                        temp_roots.push(PathBuf::from(user_temp));
                    }
                    let win_temp = PathBuf::from(r"C:\Windows\Temp");
                    if win_temp.exists() {
                        temp_roots.push(win_temp);
                    }
                    let (items, locked) = scan_directory_children_fast(
                        "windows_temp",
                        &temp_roots,
                        &norm_wl,
                        true,
                        false,
                        Some("ไฟล์ชั่วคราว Windows"),
                    );
                    let bytes: u64 = items.iter().map(|i| i.size_bytes).sum();
                    let count = items.len() as u64;
                    emit_step("windows_temp", "สแกนไฟล์ชั่วคราว Windows เสร็จแล้ว", bytes, count);
                    ScanCategory {
                        id: "windows_temp".into(),
                        title: "ไฟล์ชั่วคราว Windows (Temp)".into(),
                        subtitle: "%TEMP% และ C:\\Windows\\Temp — ข้ามไฟล์ที่กำลังใช้งานอัตโนมัติ".into(),
                        safety_level: SafetyLevel::Safe,
                        advice: advice_for_category("windows_temp"),
                        default_selected: true,
                        total_bytes: bytes,
                        item_count: count,
                        skipped_locked: locked,
                        items,
                        is_recycle_bin: false,
                    }
                }
                1 => {
                    let browser_dirs = discover_browser_cache_dirs();
                    let (items, locked) = scan_directory_children_fast(
                        "browser_cache",
                        &browser_dirs,
                        &norm_wl,
                        true,
                        true,
                        Some("แคชเบราว์เซอร์"),
                    );
                    let bytes: u64 = items.iter().map(|i| i.size_bytes).sum();
                    let count = items.len() as u64;
                    emit_step("browser_cache", "สแกนแคชเบราว์เซอร์ (Edge / Chrome) เสร็จแล้ว", bytes, count);
                    ScanCategory {
                        id: "browser_cache".into(),
                        title: "แคชเบราว์เซอร์ (Edge & Chrome)".into(),
                        subtitle: "เฉพาะโฟลเดอร์ Cache/GPUCache — ปลอดภัย 100% ไม่แตะบุ๊กมาร์ก คุกกี้ หรือรหัสผ่าน".into(),
                        safety_level: SafetyLevel::Safe,
                        advice: advice_for_category("browser_cache"),
                        default_selected: true,
                        total_bytes: bytes,
                        item_count: count,
                        skipped_locked: locked,
                        items,
                        is_recycle_bin: false,
                    }
                }
                2 => {
                    let dev_cache_dirs = discover_dev_package_cache_dirs();
                    let (items, locked) = scan_directory_children_fast(
                        "dev_package_cache",
                        &dev_cache_dirs,
                        &norm_wl,
                        true,
                        false,
                        Some("แคชแพ็กเกจ Dev"),
                    );
                    let bytes: u64 = items.iter().map(|i| i.size_bytes).sum();
                    let count = items.len() as u64;
                    emit_step("dev_package_cache", "สแกนแคชนักพัฒนา (pip / uv / npm / Cargo) เสร็จแล้ว", bytes, count);
                    ScanCategory {
                        id: "dev_package_cache".into(),
                        title: "แคชเครื่องมือนักพัฒนา (Dev Caches)".into(),
                        subtitle: "pip / uv / npm / Cargo registry — โหลดใหม่ได้เมื่อ build ครั้งถัดไป".into(),
                        safety_level: SafetyLevel::Safe,
                        advice: advice_for_category("dev_package_cache"),
                        default_selected: true,
                        total_bytes: bytes,
                        item_count: count,
                        skipped_locked: locked,
                        items,
                        is_recycle_bin: false,
                    }
                }
                3 => {
                    let items = scan_dev_project_artifacts_fast(&config.dev_project_roots, &norm_wl);
                    let bytes: u64 = items.iter().map(|i| i.size_bytes).sum();
                    let count = items.len() as u64;
                    emit_step("dev_project_artifacts", "ตรวจหาโฟลเดอร์ Build โปรเจกต์เสร็จแล้ว", bytes, count);
                    let subtitle = if config.dev_project_roots.is_empty() {
                        "ยังไม่ได้ระบุโฟลเดอร์โปรเจกต์ — เพิ่มโฟลเดอร์ที่หน้าตั้งค่าเพื่อตรวจหา target/ หรือ node_modules/".into()
                    } else {
                        format!(
                            "สแกนใน {} โฟลเดอร์ที่เลือก — ลบคืนพื้นที่ก้อนใหญ่ได้ แต่ต้อง build/ติดตั้งใหม่ครั้งหน้า",
                            config.dev_project_roots.len()
                        )
                    };
                    ScanCategory {
                        id: "dev_project_artifacts".into(),
                        title: "โฟลเดอร์ Build โปรเจกต์ (target / node_modules / .venv)".into(),
                        subtitle,
                        safety_level: SafetyLevel::Rebuildable,
                        advice: advice_for_category("dev_project_artifacts"),
                        default_selected: false,
                        total_bytes: bytes,
                        item_count: count,
                        skipped_locked: 0,
                        items,
                        is_recycle_bin: false,
                    }
                }
                4 => {
                    let creative_dirs = discover_creative_cache_dirs();
                    let (items, locked) = scan_directory_children_fast(
                        "creative_cache",
                        &creative_dirs,
                        &norm_wl,
                        true,
                        false,
                        Some("Adobe Media Cache"),
                    );
                    let bytes: u64 = items.iter().map(|i| i.size_bytes).sum();
                    let count = items.len() as u64;
                    emit_step("creative_cache", "สแกนแคช Adobe Media Cache เสร็จแล้ว", bytes, count);
                    ScanCategory {
                        id: "creative_cache".into(),
                        title: "แคชโปรแกรมครีเอทีฟ (Adobe Media Cache)".into(),
                        subtitle: "Media Cache / Peak Files / Disk Cache ของ After Effects, Premiere Pro และ Photoshop".into(),
                        safety_level: SafetyLevel::Safe,
                        advice: advice_for_category("creative_cache"),
                        default_selected: true,
                        total_bytes: bytes,
                        item_count: count,
                        skipped_locked: locked,
                        items,
                        is_recycle_bin: false,
                    }
                }
                5 => {
                    let items = dirs::download_dir()
                        .map(|d| scan_old_downloads_fast(&d, config.downloads_older_days, &norm_wl))
                        .unwrap_or_default();
                    let bytes: u64 = items.iter().map(|i| i.size_bytes).sum();
                    let count = items.len() as u64;
                    emit_step("downloads_old", "ตรวจสอบไฟล์ติดตั้งเก่าใน Downloads เสร็จแล้ว", bytes, count);
                    ScanCategory {
                        id: "downloads_old".into(),
                        title: format!(
                            "ไฟล์ติดตั้งเก่าใน Downloads (เกิน {} วัน)",
                            config.downloads_older_days
                        ),
                        subtitle: "รายการ .exe, .msi, .zip, .iso, .rar สำหรับตรวจสอบเอง — ไม่ติ๊กเลือกอัตโนมัติ".into(),
                        safety_level: SafetyLevel::Review,
                        advice: advice_for_category("downloads_old"),
                        default_selected: false,
                        total_bytes: bytes,
                        item_count: count,
                        skipped_locked: 0,
                        items,
                        is_recycle_bin: false,
                    }
                }
                _ => {
                    let rb = query_recycle_bin();
                    let rb_advice = advice_for_category("recycle_bin");
                    let rb_items = if rb.item_count > 0 || rb.size_bytes > 0 {
                        vec![ScannedItem {
                            id: "recycle_bin:system".into(),
                            category_id: "recycle_bin".into(),
                            name: format!("ไฟล์ในถังขยะทั้งหมด ({} รายการ)", rb.item_count),
                            path: "Recycle Bin (Windows)".into(),
                            size_bytes: rb.size_bytes,
                            modified_at: Local::now().format("%Y-%m-%d %H:%M").to_string(),
                            modified_ts: Utc::now().timestamp(),
                            is_dir: true,
                            file_count: rb.item_count,
                            selected: false,
                            note: Some("ล้างถังขยะอย่างปลอดภัยเมื่อยืนยัน".into()),
                            advice: rb_advice.clone(),
                        }]
                    } else {
                        Vec::new()
                    };
                    emit_step("recycle_bin", "ตรวจสอบขนาดถังขยะ (Recycle Bin) เสร็จแล้ว", rb.size_bytes, rb.item_count);
                    ScanCategory {
                        id: "recycle_bin".into(),
                        title: "ถังขยะของระบบ (Recycle Bin)".into(),
                        subtitle: format!(
                            "ตรวจพบ {} รายการในถังขยะ — สามารถเลือกล้างเพื่อคืนพื้นที่ทันที",
                            rb.item_count
                        ),
                        safety_level: SafetyLevel::Review,
                        advice: rb_advice,
                        default_selected: false,
                        total_bytes: rb.size_bytes,
                        item_count: rb.item_count,
                        skipped_locked: 0,
                        items: rb_items,
                        is_recycle_bin: true,
                    }
                }
            };
            (slot, cat)
        })
        .collect();

    results.sort_by_key(|(slot, _)| *slot);
    let categories: Vec<ScanCategory> = results.into_iter().map(|(_, c)| c).collect();

    let mut total_reclaimable_bytes = 0u64;
    let mut safe_reclaimable_bytes = 0u64;
    let mut rebuildable_bytes = 0u64;
    let mut review_bytes = 0u64;
    let mut total_items = 0u64;
    let mut total_skipped_locked = 0u64;

    for c in &categories {
        total_reclaimable_bytes = total_reclaimable_bytes.saturating_add(c.total_bytes);
        total_skipped_locked = total_skipped_locked.saturating_add(c.skipped_locked);
        if !c.is_recycle_bin {
            total_items = total_items.saturating_add(c.item_count);
        }
        match c.safety_level {
            SafetyLevel::Safe => safe_reclaimable_bytes += c.total_bytes,
            SafetyLevel::Rebuildable => rebuildable_bytes += c.total_bytes,
            SafetyLevel::Review | SafetyLevel::Protected => review_bytes += c.total_bytes,
        }
    }

    if let Ok(mut cb) = progress_cb.lock() {
        cb(ScanProgressEvent {
            percent: 100,
            category: "done".into(),
            message: "สแกนเสร็จสมบูรณ์ — พร้อมดูคำแนะนำและตรวจสอบรายการก่อนทำความสะอาด".into(),
            found_bytes: total_reclaimable_bytes,
            found_items: total_items,
        });
    }

    let protected_items = build_protected_summary(&config.whitelist);

    ScanSummary {
        scanned_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        duration_ms: started.elapsed().as_millis() as u64,
        total_reclaimable_bytes,
        safe_reclaimable_bytes,
        rebuildable_bytes,
        review_bytes,
        total_items,
        total_skipped_locked,
        categories,
        protected_items,
    }
}
