use crate::models::{AppConfig, HistoryEntry};
use std::fs;
use std::path::{Path, PathBuf};

pub fn app_data_dir() -> PathBuf {
    let base = dirs::config_dir().unwrap_or_else(|| PathBuf::from("."));
    let dir = base.join("CleanPulse");
    let _ = fs::create_dir_all(&dir);
    dir
}

pub fn config_path() -> PathBuf {
    app_data_dir().join("config.json")
}

pub fn history_path() -> PathBuf {
    app_data_dir().join("history.json")
}

pub fn load_config_from(path: &Path) -> AppConfig {
    match fs::read_to_string(path) {
        Ok(raw) => serde_json::from_str(&raw).unwrap_or_default(),
        Err(_) => AppConfig::default(),
    }
}

pub fn save_config_to(path: &Path, cfg: &AppConfig) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("สร้างโฟลเดอร์ตั้งค่าไม่สำเร็จ: {e}"))?;
    }
    let json = serde_json::to_string_pretty(cfg)
        .map_err(|e| format!("แปลงข้อมูลตั้งค่าไม่สำเร็จ: {e}"))?;
    fs::write(path, json).map_err(|e| format!("บันทึกไฟล์ตั้งค่าไม่สำเร็จ: {e}"))
}

pub fn load_config() -> AppConfig {
    load_config_from(&config_path())
}

pub fn save_config(cfg: &AppConfig) -> Result<(), String> {
    save_config_to(&config_path(), cfg)
}

pub fn load_history_from(path: &Path) -> Vec<HistoryEntry> {
    match fs::read_to_string(path) {
        Ok(raw) => serde_json::from_str(&raw).unwrap_or_default(),
        Err(_) => Vec::new(),
    }
}

pub fn save_history_to(path: &Path, entries: &[HistoryEntry]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("สร้างโฟลเดอร์ประวัติไม่สำเร็จ: {e}"))?;
    }
    let json = serde_json::to_string_pretty(entries)
        .map_err(|e| format!("แปลงข้อมูลประวัติไม่สำเร็จ: {e}"))?;
    fs::write(path, json).map_err(|e| format!("บันทึกไฟล์ประวัติไม่สำเร็จ: {e}"))
}

pub fn load_history() -> Vec<HistoryEntry> {
    load_history_from(&history_path())
}

pub fn append_history(entry: HistoryEntry) -> Result<Vec<HistoryEntry>, String> {
    let path = history_path();
    let mut list = load_history_from(&path);
    list.insert(0, entry);
    if list.len() > 200 {
        list.truncate(200);
    }
    save_history_to(&path, &list)?;
    Ok(list)
}

pub fn clear_history() -> Result<(), String> {
    save_history_to(&history_path(), &[])
}
