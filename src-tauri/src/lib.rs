pub mod advisor;
pub mod analyzer;
pub mod config;
pub mod models;
pub mod safety;
pub mod scanner;

#[cfg(test)]
mod tests;

use crate::models::{
    AdviceInfo, AppConfig, CleanMode, CleanProgressEvent, CleanRequest, CleanResult, DriveInfo,
    FolderPreset, HistoryEntry, LargeFilesResult, RecycleBinInfo, ScanSummary,
};
use chrono::Local;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager, WindowEvent,
};

struct TrayState {
    minimize_to_tray: Arc<AtomicBool>,
}

struct CleanCancelState {
    cancel_flag: Arc<AtomicBool>,
}

struct AnalyzeCancelState {
    cancel_flag: Arc<AtomicBool>,
}

#[tauri::command]
fn get_drives() -> Vec<DriveInfo> {
    analyzer::get_drives()
}

#[tauri::command]
fn get_user_folder_presets() -> Vec<FolderPreset> {
    let mut presets = Vec::new();
    let candidates: [(&str, Option<std::path::PathBuf>); 4] = [
        ("Documents", dirs::document_dir()),
        ("Desktop", dirs::desktop_dir()),
        ("Pictures", dirs::picture_dir()),
        ("Videos", dirs::video_dir()),
    ];
    for (label, opt_path) in candidates {
        if let Some(p) = opt_path {
            if p.exists() {
                presets.push(FolderPreset {
                    label: label.to_string(),
                    path: p.to_string_lossy().to_string(),
                });
            }
        }
    }
    presets
}

#[tauri::command]
fn get_recycle_bin_info() -> RecycleBinInfo {
    scanner::query_recycle_bin()
}

#[tauri::command]
fn get_config() -> AppConfig {
    config::load_config()
}

#[tauri::command]
fn save_config(
    app: AppHandle,
    cfg: AppConfig,
    tray_state: tauri::State<'_, TrayState>,
) -> Result<AppConfig, String> {
    config::save_config(&cfg)?;
    tray_state
        .minimize_to_tray
        .store(cfg.minimize_to_tray, Ordering::Relaxed);
    let _ = app.emit("config-updated", &cfg);
    Ok(cfg)
}

#[tauri::command]
fn get_history() -> Vec<HistoryEntry> {
    config::load_history()
}

#[tauri::command]
fn clear_history() -> Result<(), String> {
    config::clear_history()
}

#[tauri::command]
fn classify_file_path(path: String, is_dir: bool) -> AdviceInfo {
    let cfg = config::load_config();
    advisor::classify_path(Path::new(&path), is_dir, &cfg.whitelist)
}

#[tauri::command]
fn cancel_clean(cancel_state: tauri::State<'_, CleanCancelState>) {
    cancel_state.cancel_flag.store(true, Ordering::SeqCst);
}

#[tauri::command]
fn cancel_analyze(analyze_cancel_state: tauri::State<'_, AnalyzeCancelState>) {
    analyze_cancel_state
        .cancel_flag
        .store(true, Ordering::SeqCst);
}

#[tauri::command]
async fn save_report_file(
    default_name: String,
    extension: String,
    content: String,
) -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let ext = extension.trim_start_matches('.').to_string();
        let label = match ext.as_str() {
            "md" => "Markdown Report",
            "csv" => "CSV Table",
            "json" => "JSON Data",
            _ => "Text File",
        };
        let picked = rfd::FileDialog::new()
            .set_title("บันทึกรายงานผลสแกน CleanPulse")
            .set_file_name(&default_name)
            .add_filter(label, &[ext.as_str()])
            .save_file();
        if let Some(path) = picked {
            std::fs::write(&path, content.as_bytes())
                .map_err(|e| format!("ไม่สามารถบันทึกไฟล์ได้: {e}"))?;
            Ok(Some(path.to_string_lossy().to_string()))
        } else {
            Ok(None)
        }
    })
    .await
    .map_err(|e| format!("เกิดข้อผิดพลาดขณะบันทึกไฟล์: {e}"))?
}

#[tauri::command]
async fn scan_system(app: AppHandle) -> Result<ScanSummary, String> {
    let cfg = config::load_config();
    tauri::async_runtime::spawn_blocking(move || {
        scanner::run_full_scan(&cfg, |progress| {
            let _ = app.emit("scan-progress", progress);
        })
    })
    .await
    .map_err(|e| format!("เกิดข้อผิดพลาดระหว่างสแกน: {e}"))
}

#[tauri::command]
async fn clean_selected(
    app: AppHandle,
    request: CleanRequest,
    categories_touched: Vec<String>,
    cancel_state: tauri::State<'_, CleanCancelState>,
) -> Result<CleanResult, String> {
    let cfg = config::load_config();
    let cancel_flag = Arc::clone(&cancel_state.cancel_flag);
    cancel_flag.store(false, Ordering::SeqCst);

    tauri::async_runtime::spawn_blocking(move || {
        let mut res = safety::execute_clean_with_progress(
            &request.paths,
            request.mode.clone(),
            &cfg.whitelist,
            &cancel_flag,
            |progress| {
                let _ = app.emit("clean-progress", progress);
            },
        );

        if request.empty_recycle_bin && !res.cancelled && !cancel_flag.load(Ordering::Relaxed) {
            let _ = app.emit(
                "clean-progress",
                CleanProgressEvent {
                    processed: res.total_requested,
                    total: res.total_requested,
                    percent: 99,
                    cleaned_count: res.cleaned_count,
                    skipped_count: res.skipped_locked.len() as u64,
                    reclaimed_bytes: res.reclaimed_bytes,
                    current_path: "กำลังล้างถังขยะของระบบ (Recycle Bin)...".into(),
                    elapsed_ms: res.elapsed_ms,
                    items_per_sec: 0.0,
                    cancelled: false,
                    phase: "recycle_bin".into(),
                },
            );
            let rb_before = scanner::query_recycle_bin();
            match scanner::empty_windows_recycle_bin() {
                Ok(_) => {
                    res.recycle_bin_emptied = true;
                    res.reclaimed_bytes = res.reclaimed_bytes.saturating_add(rb_before.size_bytes);
                    res.cleaned_count = res.cleaned_count.saturating_add(rb_before.item_count);
                }
                Err(err) => {
                    res.skipped_locked.push(models::SkippedEntry {
                        path: "Recycle Bin (Windows)".into(),
                        reason: err,
                    });
                }
            }
        }

        if res.cleaned_count > 0 || res.recycle_bin_emptied {
            let entry = HistoryEntry {
                id: format!("clean-{}", Local::now().timestamp_millis()),
                timestamp: res.completed_at.clone(),
                mode: res.mode.clone(),
                reclaimed_bytes: res.reclaimed_bytes,
                cleaned_count: res.cleaned_count,
                skipped_locked_count: res.skipped_locked.len() as u64,
                categories_touched,
            };
            let _ = config::append_history(entry);
        }

        Ok(res)
    })
    .await
    .map_err(|e| format!("เกิดข้อผิดพลาดระหว่างทำความสะอาด: {e}"))?
}

#[tauri::command]
async fn analyze_large_files(
    app: AppHandle,
    root_path: String,
    top_n: Option<usize>,
    analyze_cancel_state: tauri::State<'_, AnalyzeCancelState>,
) -> Result<LargeFilesResult, String> {
    let limit = top_n.unwrap_or(35);
    let cfg = config::load_config();
    let cancel_flag = Arc::clone(&analyze_cancel_state.cancel_flag);
    cancel_flag.store(false, Ordering::SeqCst);

    tauri::async_runtime::spawn_blocking(move || {
        analyzer::analyze_large_files_with_progress(
            &root_path,
            limit,
            &cfg.whitelist,
            cancel_flag,
            |progress| {
                let _ = app.emit("analyze-progress", progress);
            },
        )
    })
    .await
    .map_err(|e| format!("เกิดข้อผิดพลาดระหว่างวิเคราะห์ไฟล์ขนาดใหญ่: {e}"))?
}

#[tauri::command]
fn open_in_explorer(path: String) -> Result<(), String> {
    analyzer::open_in_explorer(&path)
}

#[tauri::command]
async fn pick_folder(title: Option<String>) -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let mut dialog = rfd::FileDialog::new();
        if let Some(t) = title {
            dialog = dialog.set_title(&t);
        }
        Ok(dialog
            .pick_folder()
            .map(|p| p.to_string_lossy().to_string()))
    })
    .await
    .map_err(|e| format!("ไม่สามารถเปิดหน้าต่างเลือกโฟลเดอร์ได้: {e}"))?
}

#[tauri::command]
fn get_default_clean_mode() -> CleanMode {
    config::load_config().default_clean_mode
}

fn setup_system_tray(app: &tauri::App) -> tauri::Result<()> {
    let open_item = MenuItem::with_id(app, "open", "เปิด CleanPulse", true, None::<&str>)?;
    let scan_item = MenuItem::with_id(app, "quick_scan", "สแกนทั้งเครื่องด่วน", true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, "quit", "ออกจากโปรแกรม", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open_item, &scan_item, &quit_item])?;

    let mut builder = TrayIconBuilder::new()
        .menu(&menu)
        .tooltip("CleanPulse — ทำความสะอาดและวิเคราะห์พื้นที่ดิสก์")
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "open" => {
                if let Some(win) = app.get_webview_window("main") {
                    let _ = win.show();
                    let _ = win.unminimize();
                    let _ = win.set_focus();
                }
            }
            "quick_scan" => {
                if let Some(win) = app.get_webview_window("main") {
                    let _ = win.show();
                    let _ = win.unminimize();
                    let _ = win.set_focus();
                }
                let _ = app.emit("tray-quick-scan", ());
            }
            "quit" => {
                app.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                let app = tray.app_handle();
                if let Some(win) = app.get_webview_window("main") {
                    let _ = win.show();
                    let _ = win.unminimize();
                    let _ = win.set_focus();
                }
            }
        });

    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }

    builder.build(app)?;
    Ok(())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let initial_cfg = config::load_config();
    let minimize_flag = Arc::new(AtomicBool::new(initial_cfg.minimize_to_tray));
    let minimize_flag_for_event = Arc::clone(&minimize_flag);
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let analyze_cancel_flag = Arc::new(AtomicBool::new(false));

    tauri::Builder::default()
        .manage(TrayState {
            minimize_to_tray: minimize_flag,
        })
        .manage(CleanCancelState { cancel_flag })
        .manage(AnalyzeCancelState {
            cancel_flag: analyze_cancel_flag,
        })
        .setup(|app| {
            setup_system_tray(app)?;
            Ok(())
        })
        .on_window_event(move |window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                if minimize_flag_for_event.load(Ordering::Relaxed) {
                    api.prevent_close();
                    let _ = window.hide();
                } else {
                    window.app_handle().exit(0);
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_drives,
            get_user_folder_presets,
            get_recycle_bin_info,
            get_config,
            save_config,
            get_history,
            clear_history,
            classify_file_path,
            cancel_clean,
            cancel_analyze,
            save_report_file,
            scan_system,
            clean_selected,
            analyze_large_files,
            open_in_explorer,
            pick_folder,
            get_default_clean_mode,
        ])
        .run(tauri::generate_context!())
        .expect("error while running CleanPulse application");
}
