use crate::advisor::{advice_for_category, build_protected_summary, classify_path};
use crate::analyzer::{
    analyze_large_files, analyze_large_files_with_progress, build_explorer_raw_arg,
};
use crate::config::{load_config_from, load_history_from, save_config_to, save_history_to};
use crate::models::{AppConfig, CleanMode, HistoryEntry, SafetyLevel};
use crate::safety::{
    calculate_path_size, deduplicate_clean_paths, execute_clean, execute_clean_with_progress,
    is_browser_sensitive_path, is_file_locked, is_path_protected, is_reparse_or_symlink,
    is_same_or_inside, to_long_path,
};
use crate::scanner::{scan_dev_project_artifacts, scan_directory_children, scan_old_downloads};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tempfile::tempdir;

#[test]
fn test_whitelist_prefix_boundary_and_os_protection() {
    let whitelist = vec![r"D:\Work".to_string(), r"D:\Studio-Projects\".to_string()];

    // Exact match and nested children (case-insensitive)
    assert!(is_path_protected(Path::new(r"D:\Work"), &whitelist));
    assert!(is_path_protected(Path::new(r"d:\work\secret.psd"), &whitelist));
    assert!(is_path_protected(Path::new(r"D:\Work\sub\deep\file.tmp"), &whitelist));
    assert!(is_path_protected(Path::new(r"D:\Studio-Projects\render.mp4"), &whitelist));

    // Boundary safety: D:\Work2 must NOT be falsely blocked by D:\Work
    assert!(!is_same_or_inside(Path::new(r"D:\Work2\temp.log"), Path::new(r"D:\Work")));
    assert!(!is_path_protected(Path::new(r"D:\Work2\temp.log"), &whitelist));

    // Critical Windows paths are always protected
    assert!(is_path_protected(Path::new(r"C:\"), &[]));
    assert!(is_path_protected(Path::new(r"C:\Windows"), &[]));
    assert!(is_path_protected(Path::new(r"C:\Windows\System32\kernel32.dll"), &[]));
    assert!(is_path_protected(Path::new(r"C:\Program Files\App\data.bin"), &[]));

    // Browser sensitive files are strictly guarded
    assert!(is_browser_sensitive_path(Path::new(r"C:\Users\me\AppData\Local\Google\Chrome\User Data\Default\Bookmarks")));
    assert!(is_browser_sensitive_path(Path::new(r"C:\Users\me\AppData\Local\Microsoft\Edge\User Data\Default\Login Data")));
    assert!(is_browser_sensitive_path(Path::new(r"C:\Users\me\AppData\Local\Google\Chrome\User Data\Default\Network\Cookies")));
    assert!(!is_browser_sensitive_path(Path::new(r"C:\Users\me\AppData\Local\Google\Chrome\User Data\Default\Cache\Cache_Data\f_0001")));
}

#[test]
fn test_smart_advisor_4_level_classification() {
    let whitelist = vec![r"D:\Work".to_string(), r"D:\Studio-Projects".to_string()];

    // 1. Safe
    assert_eq!(advice_for_category("windows_temp").level, SafetyLevel::Safe);
    assert_eq!(advice_for_category("browser_cache").level, SafetyLevel::Safe);
    assert_eq!(advice_for_category("dev_package_cache").level, SafetyLevel::Safe);
    assert_eq!(advice_for_category("creative_cache").level, SafetyLevel::Safe);
    let temp_adv = classify_path(Path::new(r"C:\Windows\Temp\junk.tmp"), false, &whitelist);
    assert_eq!(temp_adv.level, SafetyLevel::Safe);

    // 2. Rebuildable
    assert_eq!(advice_for_category("dev_project_artifacts").level, SafetyLevel::Rebuildable);
    let nm_adv = classify_path(Path::new(r"D:\dev\app\node_modules"), true, &whitelist);
    assert_eq!(nm_adv.level, SafetyLevel::Rebuildable);
    let target_adv = classify_path(Path::new(r"D:\dev\rust_app\target"), true, &whitelist);
    assert_eq!(target_adv.level, SafetyLevel::Rebuildable);

    // 3. Review (and ensure "history" in a non-browser path is NOT falsely marked Protected!)
    assert_eq!(advice_for_category("downloads_old").level, SafetyLevel::Review);
    assert_eq!(advice_for_category("recycle_bin").level, SafetyLevel::Review);
    let video_adv = classify_path(Path::new(r"D:\Videos\world_history.mp4"), false, &whitelist);
    assert_eq!(video_adv.level, SafetyLevel::Review);
    let installer_adv = classify_path(Path::new(r"C:\Users\me\Downloads\installer.exe"), false, &whitelist);
    assert_eq!(installer_adv.level, SafetyLevel::Review);

    // 4. Protected (Whitelist, OS, Browser profile)
    let wl_adv = classify_path(Path::new(r"D:\Work\render.mp4"), false, &whitelist);
    assert_eq!(wl_adv.level, SafetyLevel::Protected);
    assert!(!wl_adv.can_whitelist);
    assert!(wl_adv.reason.contains(r"D:\Work"));

    let os_adv = classify_path(Path::new(r"C:\Windows\System32\drivers"), true, &whitelist);
    assert_eq!(os_adv.level, SafetyLevel::Protected);

    let browser_adv = classify_path(
        Path::new(r"C:\Users\me\AppData\Local\Google\Chrome\User Data\Default\Login Data"),
        false,
        &whitelist,
    );
    assert_eq!(browser_adv.level, SafetyLevel::Protected);

    // Protected summary includes user whitelist + built-in guards
    let summary = build_protected_summary(&whitelist);
    assert_eq!(summary.len(), 4);
    assert!(summary.iter().all(|p| p.advice.level == SafetyLevel::Protected));
}

#[test]
fn test_duplicate_and_nested_path_deduplication_and_reclaimed_accuracy() {
    let dir = tempdir().expect("create temp dir");
    let root = dir.path();

    let sub = root.join("cache_dir");
    fs::create_dir_all(&sub).unwrap();
    let child = sub.join("chunk.bin");
    fs::write(&child, vec![7u8; 3000]).unwrap();
    let sibling = root.join("single.tmp");
    fs::write(&sibling, vec![8u8; 1500]).unwrap();
    let missing = root.join("already_gone.tmp");

    let raw_paths = vec![
        sub.to_string_lossy().to_string(),
        sub.to_string_lossy().to_uppercase(), // duplicate case variant
        child.to_string_lossy().to_string(),  // nested inside sub
        sibling.to_string_lossy().to_string(),
        sibling.to_string_lossy().to_string(), // exact duplicate
        missing.to_string_lossy().to_string(), // disappeared between scan & clean
    ];

    let deduped = deduplicate_clean_paths(&raw_paths);
    assert_eq!(deduped.len(), 3, "Should keep only sub, sibling, and missing (pruning child & duplicates)");

    let res = execute_clean(&raw_paths, CleanMode::Permanent, &[]);
    assert_eq!(res.cleaned_count, 2, "Missing file must NOT be counted as cleaned");
    assert_eq!(res.reclaimed_bytes, 4500, "Reclaimed bytes must be exact (3000 + 1500), never double-counted");
    assert!(!sub.exists());
    assert!(!sibling.exists());
}

#[test]
fn test_readonly_file_and_long_path_handling() {
    let dir = tempdir().expect("create temp dir");
    let root = dir.path();

    // Read-only file should be cleanly removed in Permanent mode (when not whitelisted)
    let ro_file = root.join("readonly_cache.dat");
    fs::write(&ro_file, vec![9u8; 1024]).unwrap();
    let mut perms = fs::metadata(&ro_file).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&ro_file, perms).unwrap();

    let res = execute_clean(
        &[ro_file.to_string_lossy().to_string()],
        CleanMode::Permanent,
        &[],
    );
    assert_eq!(res.cleaned_count, 1);
    assert_eq!(res.reclaimed_bytes, 1024);
    assert!(!ro_file.exists());

    // Long path (> 260 chars) helper & permanent removal
    let deep_rel = format!("{}\\{}\\{}\\{}", "a".repeat(70), "b".repeat(70), "c".repeat(70), "d".repeat(70));
    let deep_dir = root.join(&deep_rel);
    let deep_long_dir = to_long_path(&deep_dir);
    assert!(deep_dir.to_string_lossy().len() > 260);
    fs::create_dir_all(&deep_long_dir).unwrap();
    let deep_file = deep_dir.join("long_cache.tmp");
    fs::write(to_long_path(&deep_file), vec![5u8; 512]).unwrap();

    let res_long = execute_clean(
        &[deep_file.to_string_lossy().to_string()],
        CleanMode::Permanent,
        &[],
    );
    assert_eq!(res_long.cleaned_count, 1);
    assert_eq!(res_long.reclaimed_bytes, 512);
    assert!(fs::symlink_metadata(to_long_path(&deep_file)).is_err());
}

#[cfg(windows)]
#[test]
fn test_windows_junction_never_followed_or_deleted() {
    use std::process::Command;

    let dir = tempdir().expect("create temp dir");
    let root = dir.path();

    let secret_target = root.join("important_real_folder");
    fs::create_dir_all(&secret_target).unwrap();
    let secret_file = secret_target.join("precious.txt");
    fs::write(&secret_file, vec![b'S'; 2048]).unwrap();

    let scan_root = root.join("temp_area");
    fs::create_dir_all(&scan_root).unwrap();
    let junction = scan_root.join("sneaky_junction");

    // Create a real NTFS directory junction (works without admin rights on Windows)
    let status = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &junction.to_string_lossy(),
            &secret_target.to_string_lossy(),
        ])
        .status()
        .expect("create NTFS junction");
    assert!(status.success(), "mklink /J should succeed");

    // Verify reparse detection & zero size reporting
    assert!(is_reparse_or_symlink(&junction));
    assert_eq!(calculate_path_size(&junction), (0, 0));

    // Scanner must ignore the junction completely
    let (items, _) = scan_directory_children("windows_temp", &[scan_root.clone()], &[], true, false, None);
    assert!(items.is_empty(), "Junction must not be listed for cleaning");

    // Cleaner must skip the junction and leave secret_target + secret_file 100% intact!
    let res = execute_clean(&[junction.to_string_lossy().to_string()], CleanMode::Permanent, &[]);
    assert_eq!(res.cleaned_count, 0);
    assert_eq!(res.reclaimed_bytes, 0);
    assert_eq!(res.skipped_locked.len(), 1);
    assert!(secret_file.exists(), "Target file behind junction MUST remain untouched!");

    // Remove junction entry cleanly before tempdir drop
    let _ = fs::remove_dir(&junction);
}

#[test]
fn test_explorer_raw_arg_spaces_and_thai_unicode() {
    let file_arg = build_explorer_raw_arg(r"\\?\D:\งาน วิดีโอ, 2026\คลิป ทดสอบ.mp4", true);
    assert_eq!(file_arg, r#"/select,"D:\งาน วิดีโอ, 2026\คลิป ทดสอบ.mp4""#);

    let dir_arg = build_explorer_raw_arg(r"D:\Studio-Projects\โปรเจกต์ ใหม่", false);
    assert_eq!(dir_arg, r#""D:\Studio-Projects\โปรเจกต์ ใหม่""#);
}

#[test]
fn test_scan_accuracy_and_whitelist_filtering() {
    let dir = tempdir().expect("create temp dir");
    let root = dir.path();

    let safe_file = root.join("junk_cache.tmp");
    fs::write(&safe_file, vec![b'A'; 4096]).unwrap();

    let protected_dir = root.join("protected_work");
    fs::create_dir_all(&protected_dir).unwrap();
    fs::write(protected_dir.join("keep_me.bin"), vec![b'B'; 8192]).unwrap();

    let whitelist = vec![protected_dir.to_string_lossy().to_string()];
    let (items, skipped) = scan_directory_children(
        "windows_temp",
        &[root.to_path_buf()],
        &whitelist,
        true,
        false,
        Some("Unit test"),
    );

    assert_eq!(skipped, 0);
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].name, "junk_cache.tmp");
    assert_eq!(items[0].size_bytes, 4096);
    assert!(items[0].selected);
    assert_eq!(items[0].advice.level, SafetyLevel::Safe);
}

#[test]
fn test_dev_project_artifacts_detection() {
    let dir = tempdir().expect("create temp dir");
    let root = dir.path();

    let rust_proj = root.join("my_rust_app");
    fs::create_dir_all(rust_proj.join("target").join("debug")).unwrap();
    fs::write(rust_proj.join("Cargo.toml"), "[package]\nname = \"demo\"").unwrap();
    fs::write(rust_proj.join("target").join("debug").join("artifact.rlib"), vec![0u8; 2048]).unwrap();

    let node_proj = root.join("my_web_app");
    fs::create_dir_all(node_proj.join("node_modules").join("pkg")).unwrap();
    fs::write(node_proj.join("package.json"), "{}").unwrap();
    fs::write(node_proj.join("node_modules").join("pkg").join("index.js"), vec![b'x'; 1024]).unwrap();

    let fake_target = root.join("normal_folder").join("target");
    fs::create_dir_all(&fake_target).unwrap();
    fs::write(fake_target.join("photo.jpg"), vec![1u8; 512]).unwrap();

    let items = scan_dev_project_artifacts(&[root.to_string_lossy().to_string()], &[]);
    assert_eq!(items.len(), 2);
    assert!(items.iter().all(|i| !i.selected), "Dev artifacts must be unchecked by default");
    assert!(items.iter().all(|i| i.advice.level == SafetyLevel::Rebuildable));
    assert!(items.iter().any(|i| i.path.ends_with("my_rust_app\\target")));
    assert!(items.iter().any(|i| i.path.ends_with("my_web_app\\node_modules")));
}

#[test]
fn test_downloads_analyzer_unchecked_by_default() {
    let dir = tempdir().expect("create temp dir");
    let root = dir.path();

    let installer = root.join("setup_app.exe");
    fs::write(&installer, vec![0u8; 3072]).unwrap();
    let doc = root.join("notes.txt");
    fs::write(&doc, "hello").unwrap();

    let items = scan_old_downloads(root, 0, &[]);
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].name, "setup_app.exe");
    assert!(!items[0].selected, "Downloads items must be unchecked by default");
    assert_eq!(items[0].advice.level, SafetyLevel::Review);
}

#[test]
fn test_locked_file_skipping_and_permanent_clean() {
    let dir = tempdir().expect("create temp dir");
    let root = dir.path();

    let locked_path = root.join("in_use.lock");
    let unlocked_path = root.join("deletable.tmp");
    let protected_path = root.join("vip.dat");

    fs::write(&locked_path, vec![1u8; 1024]).unwrap();
    fs::write(&unlocked_path, vec![2u8; 2048]).unwrap();
    fs::write(&protected_path, vec![3u8; 4096]).unwrap();

    #[cfg(windows)]
    let _guard = {
        use std::os::windows::fs::OpenOptionsExt;
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&locked_path)
            .expect("lock test file");
        let _ = f.write_all(b"lock");
        f
    };

    #[cfg(windows)]
    assert!(is_file_locked(&locked_path));
    assert!(!is_file_locked(&unlocked_path));

    let whitelist = vec![protected_path.to_string_lossy().to_string()];

    let (scanned, skipped) = scan_directory_children(
        "windows_temp",
        &[root.to_path_buf()],
        &whitelist,
        true,
        false,
        None,
    );
    assert_eq!(scanned.len(), 1);
    assert_eq!(scanned[0].name, "deletable.tmp");
    #[cfg(windows)]
    assert_eq!(skipped, 1);

    let res = execute_clean(
        &[
            locked_path.to_string_lossy().to_string(),
            unlocked_path.to_string_lossy().to_string(),
            protected_path.to_string_lossy().to_string(),
        ],
        CleanMode::Permanent,
        &whitelist,
    );

    assert_eq!(res.cleaned_count, 1);
    assert_eq!(res.reclaimed_bytes, 2048);
    assert_eq!(res.blocked_protected.len(), 1);
    #[cfg(windows)]
    assert_eq!(res.skipped_locked.len(), 1);

    assert!(!unlocked_path.exists());
    assert!(locked_path.exists());
    assert!(protected_path.exists());
}

#[test]
fn test_recycle_bin_clean_mode_on_isolated_temp_file() {
    let dir = tempdir().expect("create temp dir");
    let unique_name = format!("cleanpulse_unit_test_rb_{}.tmp", std::process::id());
    let target = dir.path().join(&unique_name);
    fs::write(&target, vec![b'Z'; 1500]).unwrap();
    assert!(target.exists());

    let res = execute_clean(
        &[target.to_string_lossy().to_string()],
        CleanMode::RecycleBin,
        &[],
    );

    assert_eq!(res.cleaned_count, 1);
    assert_eq!(res.reclaimed_bytes, 1500);
    assert!(!target.exists(), "File should have been moved to Recycle Bin");

    if let Ok(trash_items) = trash::os_limited::list() {
        let ours: Vec<_> = trash_items
            .into_iter()
            .filter(|i| i.name.to_string_lossy() == unique_name)
            .collect();
        if !ours.is_empty() {
            let _ = trash::os_limited::purge_all(ours);
        }
    }
}

#[test]
fn test_large_files_analyzer_with_advisor_and_config_roundtrip() {
    let dir = tempdir().expect("create temp dir");
    let sub = dir.path().join("big_folder");
    fs::create_dir_all(&sub).unwrap();

    let big_file = sub.join("huge_video.mp4");
    fs::write(&big_file, vec![0u8; 6 * 1024 * 1024]).unwrap();

    // Inside %TEMP% without whitelist -> Safe (because tempdir lives in AppData\Local\Temp)
    let analysis = analyze_large_files(&dir.path().to_string_lossy(), 10, &[]).unwrap();
    assert_eq!(analysis.largest_files.len(), 1);
    assert_eq!(analysis.largest_files[0].name, "huge_video.mp4");
    assert_eq!(analysis.largest_files[0].advice.level, SafetyLevel::Safe);

    // With whitelist on big_folder -> Whitelist overrides even %TEMP% and marks it Protected!
    let wl = vec![sub.to_string_lossy().to_string()];
    let analysis_wl = analyze_large_files(&dir.path().to_string_lossy(), 10, &wl).unwrap();
    assert_eq!(analysis_wl.largest_files[0].advice.level, SafetyLevel::Protected);

    // Config & history round-trip in isolated dir
    let cfg_path = dir.path().join("config.json");
    let mut cfg = AppConfig::default();
    cfg.whitelist.push(r"D:\Work".into());
    cfg.downloads_older_days = 45;
    cfg.minimize_to_tray = true;
    save_config_to(&cfg_path, &cfg).unwrap();
    let loaded = load_config_from(&cfg_path);
    assert_eq!(loaded.whitelist, vec![r"D:\Work".to_string()]);
    assert_eq!(loaded.downloads_older_days, 45);
    assert!(loaded.minimize_to_tray);

    let hist_path = dir.path().join("history.json");
    let entries = vec![HistoryEntry {
        id: "h1".into(),
        timestamp: "2026-12-31 00:00:00".into(),
        mode: CleanMode::RecycleBin,
        reclaimed_bytes: 123456,
        cleaned_count: 5,
        skipped_locked_count: 1,
        categories_touched: vec!["windows_temp".into()],
    }];
    save_history_to(&hist_path, &entries).unwrap();
    let loaded_hist = load_history_from(&hist_path);
    assert_eq!(loaded_hist.len(), 1);
    assert_eq!(loaded_hist[0].reclaimed_bytes, 123456);
}

#[test]
fn test_clean_progress_events_and_cooperative_cancel_mid_batch() {
    let dir = tempdir().expect("create temp dir");
    let root = dir.path();

    // Create 30 isolated temp files
    let mut paths = Vec::new();
    for i in 0..30 {
        let f = root.join(format!("batch_{i:03}.tmp"));
        fs::write(&f, vec![b'P'; 512]).unwrap();
        paths.push(f.to_string_lossy().to_string());
    }

    // 1. Test full progress emission without cancelling (first 15 files)
    let cancel_false = AtomicBool::new(false);
    let mut events = Vec::new();
    let res_ok = execute_clean_with_progress(
        &paths[..15],
        CleanMode::Permanent,
        &[],
        &cancel_false,
        |ev| events.push(ev),
    );
    assert!(!res_ok.cancelled);
    assert_eq!(res_ok.cleaned_count, 15);
    assert_eq!(res_ok.reclaimed_bytes, 15 * 512);
    assert_eq!(res_ok.remaining_count, 0);
    assert!(events.len() >= 2, "Must emit at least start and done progress events");
    assert_eq!(events.first().unwrap().phase, "preparing");
    assert_eq!(events.last().unwrap().phase, "done");
    assert_eq!(events.last().unwrap().percent, 100);

    // 2. Test cooperative cancel flag stopping mid-batch (remaining 15 files)
    let cancel_mid = AtomicBool::new(false);
    let mut cancel_events = Vec::new();
    // Flip cancel_flag to true right after the initial preparing event fires
    let res_cancel = execute_clean_with_progress(
        &paths[15..],
        CleanMode::Permanent,
        &[],
        &cancel_mid,
        |ev| {
            if ev.phase == "preparing" {
                cancel_mid.store(true, Ordering::SeqCst);
            }
            cancel_events.push(ev);
        },
    );

    assert!(res_cancel.cancelled, "CleanResult must report cancelled = true");
    assert_eq!(res_cancel.cleaned_count, 0, "Should stop immediately once cancel_flag is set");
    assert_eq!(res_cancel.remaining_count, 15, "All 15 remaining items must remain untouched");
    assert_eq!(cancel_events.last().unwrap().phase, "cancelled");
    assert!(Path::new(&paths[15]).exists(), "Uncleaned file after cancel must still exist");
}

#[test]
fn test_deduplicate_6000_paths_linear_performance() {
    let mut paths = Vec::with_capacity(6000);
    for i in 0..6000 {
        paths.push(format!(r"C:\Users\demo\AppData\Local\Temp\chunk_{}\file_{}.tmp", i / 50, i));
    }
    let started = std::time::Instant::now();
    let deduped = deduplicate_clean_paths(&paths);
    let elapsed_ms = started.elapsed().as_millis();
    assert_eq!(deduped.len(), 6000);
    assert!(elapsed_ms < 500, "O(n * depth) dedup of 6,000 paths should take < 500ms, took {elapsed_ms}ms");
}

#[test]
fn test_analyze_progress_single_pass_top_n_and_cancel() {
    let dir = tempdir().expect("create temp dir");
    let root = dir.path();

    // Build two subfolders with > 10MB total and multiple > 5MB files to verify single-pass Top-N
    let folder_a = root.join("folder_a");
    let folder_b = root.join("folder_b");
    fs::create_dir_all(&folder_a).unwrap();
    fs::create_dir_all(&folder_b).unwrap();

    fs::write(folder_a.join("f1_6mb.bin"), vec![1u8; 6 * 1024 * 1024]).unwrap();
    fs::write(folder_a.join("f2_8mb.bin"), vec![2u8; 8 * 1024 * 1024]).unwrap();
    fs::write(folder_b.join("f3_11mb.bin"), vec![3u8; 11 * 1024 * 1024]).unwrap();

    // 1. Full single-pass run emits progress events and ranks Top-N accurately
    let cancel_false = Arc::new(AtomicBool::new(false));
    let mut events = Vec::new();
    let res = analyze_large_files_with_progress(
        &root.to_string_lossy(),
        10,
        &[],
        cancel_false,
        |ev| events.push(ev),
    )
    .unwrap();

    assert!(!res.cancelled);
    assert_eq!(res.scanned_files, 3);
    assert_eq!(res.total_bytes_scanned, 25 * 1024 * 1024);
    assert_eq!(res.largest_files.len(), 3);
    assert_eq!(res.largest_files[0].name, "f3_11mb.bin");
    assert_eq!(res.largest_files[1].name, "f2_8mb.bin");
    assert_eq!(res.largest_files[2].name, "f1_6mb.bin");
    assert_eq!(res.largest_folders.len(), 2);
    assert_eq!(res.largest_folders[0].name, "folder_a"); // 14 MB > 11 MB
    assert_eq!(res.largest_folders[0].size_bytes, 14 * 1024 * 1024);
    assert_eq!(res.largest_folders[1].name, "folder_b"); // 11 MB
    assert!(events.len() >= 2);
    assert_eq!(events.last().unwrap().phase, "done");

    // 2. Cooperative cancel_analyze stops cleanly and reports cancelled = true
    let cancel_now = Arc::new(AtomicBool::new(false));
    let cancel_trigger = Arc::clone(&cancel_now);
    let mut cancel_events = Vec::new();
    let res_cancelled = analyze_large_files_with_progress(
        &root.to_string_lossy(),
        10,
        &[],
        cancel_now,
        |ev| {
            if ev.phase == "analyzing" {
                cancel_trigger.store(true, Ordering::SeqCst);
            }
            cancel_events.push(ev);
        },
    )
    .unwrap();

    assert!(res_cancelled.cancelled);
    assert_eq!(cancel_events.last().unwrap().phase, "cancelled");
}

#[test]
fn test_analyzer_speed_benchmark_isolated_tree() {
    let dir = tempdir().expect("create temp dir");
    let root = dir.path();

    // Create 1,200 isolated files across 24 directories
    for d in 0..24 {
        let sub = root.join(format!("dir_{d:02}"));
        fs::create_dir_all(&sub).unwrap();
        for f in 0..50 {
            fs::write(sub.join(format!("item_{f:02}.dat")), b"cleanpulse-bench").unwrap();
        }
    }

    let res = analyze_large_files(&root.to_string_lossy(), 20, &[]).unwrap();
    assert_eq!(res.scanned_files, 1200);
    let secs = (res.duration_ms as f64 / 1000.0).max(0.001);
    let fps = res.scanned_files as f64 / secs;
    println!(
        "[BENCH] Isolated 1,200-file tree analyzed in {} ms ({:.0} files/sec)",
        res.duration_ms, fps
    );
}
