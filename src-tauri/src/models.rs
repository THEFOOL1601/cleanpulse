use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SafetyLevel {
    Safe,
    Rebuildable,
    Review,
    Protected,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdviceInfo {
    pub level: SafetyLevel,
    pub badge_label: String,
    pub recommendation: String,
    pub reason: String,
    pub impact: String,
    pub recoverable: String,
    pub can_whitelist: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CleanMode {
    RecycleBin,
    Permanent,
}

impl Default for CleanMode {
    fn default() -> Self {
        CleanMode::RecycleBin
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DriveInfo {
    pub letter: String,
    pub label: String,
    pub mount_point: String,
    pub file_system: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub free_bytes: u64,
    pub used_percent: f64,
    pub is_system_drive: bool,
    pub low_space_warning: bool,
    pub critical_space_warning: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScannedItem {
    pub id: String,
    pub category_id: String,
    pub name: String,
    pub path: String,
    pub size_bytes: u64,
    pub modified_at: String,
    pub modified_ts: i64,
    pub is_dir: bool,
    pub file_count: u64,
    pub selected: bool,
    pub note: Option<String>,
    pub advice: AdviceInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanCategory {
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub safety_level: SafetyLevel,
    pub advice: AdviceInfo,
    pub default_selected: bool,
    pub total_bytes: u64,
    pub item_count: u64,
    pub skipped_locked: u64,
    pub items: Vec<ScannedItem>,
    pub is_recycle_bin: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectedSummaryItem {
    pub id: String,
    pub name: String,
    pub path: String,
    pub source: String,
    pub advice: AdviceInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanSummary {
    pub scanned_at: String,
    pub duration_ms: u64,
    pub total_reclaimable_bytes: u64,
    pub safe_reclaimable_bytes: u64,
    pub rebuildable_bytes: u64,
    pub review_bytes: u64,
    pub total_items: u64,
    pub total_skipped_locked: u64,
    pub categories: Vec<ScanCategory>,
    pub protected_items: Vec<ProtectedSummaryItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanProgressEvent {
    pub percent: u8,
    pub category: String,
    pub message: String,
    pub found_bytes: u64,
    pub found_items: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanProgressEvent {
    pub processed: u64,
    pub total: u64,
    pub percent: u8,
    pub cleaned_count: u64,
    pub skipped_count: u64,
    pub reclaimed_bytes: u64,
    pub current_path: String,
    pub elapsed_ms: u64,
    pub items_per_sec: f64,
    pub cancelled: bool,
    pub phase: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalyzeProgressEvent {
    pub files_scanned: u64,
    pub folders_scanned: u64,
    pub bytes_scanned: u64,
    pub elapsed_ms: u64,
    pub items_per_sec: f64,
    pub current_dir: String,
    pub cancelled: bool,
    pub phase: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanRequest {
    pub paths: Vec<String>,
    pub empty_recycle_bin: bool,
    pub mode: CleanMode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SkippedEntry {
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanResult {
    pub cleaned_count: u64,
    pub reclaimed_bytes: u64,
    pub skipped_locked: Vec<SkippedEntry>,
    pub blocked_protected: Vec<String>,
    pub recycle_bin_emptied: bool,
    pub cancelled: bool,
    pub total_requested: u64,
    pub remaining_count: u64,
    pub elapsed_ms: u64,
    pub mode: CleanMode,
    pub completed_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryEntry {
    pub id: String,
    pub timestamp: String,
    pub mode: CleanMode,
    pub reclaimed_bytes: u64,
    pub cleaned_count: u64,
    pub skipped_locked_count: u64,
    pub categories_touched: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppConfig {
    pub whitelist: Vec<String>,
    pub dev_project_roots: Vec<String>,
    pub downloads_older_days: u32,
    pub default_clean_mode: CleanMode,
    pub theme: String,
    pub minimize_to_tray: bool,
    pub first_run_guide_seen: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            whitelist: vec![],
            dev_project_roots: vec![],
            downloads_older_days: 30,
            default_clean_mode: CleanMode::RecycleBin,
            theme: "dark".to_string(),
            minimize_to_tray: false,
            first_run_guide_seen: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LargeEntry {
    pub name: String,
    pub path: String,
    pub size_bytes: u64,
    pub is_dir: bool,
    pub modified_at: String,
    pub extension: String,
    pub advice: AdviceInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LargeFilesResult {
    pub root_path: String,
    pub duration_ms: u64,
    pub scanned_files: u64,
    pub scanned_folders: u64,
    pub total_bytes_scanned: u64,
    pub cancelled: bool,
    pub largest_files: Vec<LargeEntry>,
    pub largest_folders: Vec<LargeEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecycleBinInfo {
    pub size_bytes: u64,
    pub item_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FolderPreset {
    pub label: String,
    pub path: String,
}
