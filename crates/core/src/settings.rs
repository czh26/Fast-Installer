//! 应用配置持久化模块（`settings.json`）。
//!
//! 所有配置均通过 [`crate::cache::data_dir`] 解析路径落盘至 `<data_dir>\settings.json`，
//! 在便携模式（`portable.flag`）下自动收敛到 `<exe_dir>\data\settings.json`。

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::cache::{data_dir, data_dir_with};
use crate::quarantine::RetentionPolicy;
use crate::quarantine::undo::{DEFAULT_RETENTION_DAYS, DEFAULT_RETENTION_MAX_BYTES};

/// 配置文件默认文件名。
pub const SETTINGS_FILE_NAME: &str = "settings.json";

/// Tier 2 NTFS MFT 与便携扫描扩展配置默认文件名。
pub const MFT_PORTABLE_SETTINGS_FILE_NAME: &str = "mft_portable_settings.json";

/// 默认隔离区容量上限（GB）。
pub const DEFAULT_QUARANTINE_MAX_GB: u64 = DEFAULT_RETENTION_MAX_BYTES / (1024 * 1024 * 1024);

/// 最小/最大允许配置的隔离区保留天数。
pub const MIN_RETENTION_DAYS: u64 = 1;
pub const MAX_RETENTION_DAYS: u64 = 3650;

/// 最小/最大允许配置的隔离区容量上限（GB）。
pub const MIN_QUARANTINE_MAX_GB: u64 = 1;
pub const MAX_QUARANTINE_MAX_GB: u64 = 1024;

static SETTINGS_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// 设置读写错误类型。
#[derive(Debug, Error)]
pub enum SettingsError {
    /// 文件系统 I/O 失败。
    #[error("读写配置文件失败：{0}")]
    Io(#[from] std::io::Error),

    /// JSON 解析或序列化失败。
    #[error("配置文件 JSON 格式无效：{0}")]
    Json(#[from] serde_json::Error),
}

/// 界面外观主题模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppTheme {
    /// 跟随 Windows 系统亮/暗设置。
    #[default]
    System,
    /// 强制浅色主题。
    Light,
    /// 强制深色主题。
    Dark,
}

impl AppTheme {
    /// 返回用于设置面板展示的简体中文标签。
    pub fn label(self) -> &'static str {
        match self {
            AppTheme::System => "跟随系统",
            AppTheme::Light => "浅色模式",
            AppTheme::Dark => "深色模式",
        }
    }

    /// 转换为 UI 单选索引（`0=跟随系统, 1=浅色, 2=深色`）。
    pub fn to_index(self) -> i32 {
        match self {
            AppTheme::System => 0,
            AppTheme::Light => 1,
            AppTheme::Dark => 2,
        }
    }

    /// 从 UI 单选索引构造主题枚举（未知索引回退为 `System`）。
    pub fn from_index(index: i32) -> Self {
        match index {
            1 => AppTheme::Light,
            2 => AppTheme::Dark,
            _ => AppTheme::System,
        }
    }
}

/// 界面语言设置（支持 `zh-CN` 与 `en-US` 框架）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AppLanguage {
    /// 简体中文（默认）。
    #[serde(rename = "zh-CN", alias = "zh", alias = "zh_CN")]
    #[default]
    ZhCn,
    /// English (US)。
    #[serde(rename = "en-US", alias = "en", alias = "en_US")]
    EnUs,
}

impl AppLanguage {
    /// 返回标准 BCP-47 语言代码。
    pub fn code(self) -> &'static str {
        match self {
            AppLanguage::ZhCn => "zh-CN",
            AppLanguage::EnUs => "en-US",
        }
    }

    /// 返回界面展示名称。
    pub fn label(self) -> &'static str {
        match self {
            AppLanguage::ZhCn => "简体中文 (zh-CN)",
            AppLanguage::EnUs => "English (en-US)",
        }
    }

    /// 转换为 UI 单选索引（`0=zh-CN, 1=en-US`）。
    pub fn to_index(self) -> i32 {
        match self {
            AppLanguage::ZhCn => 0,
            AppLanguage::EnUs => 1,
        }
    }

    /// 从 UI 单选索引构造语言枚举（未知索引回退为 `ZhCn`）。
    pub fn from_index(index: i32) -> Self {
        match index {
            1 => AppLanguage::EnUs,
            _ => AppLanguage::ZhCn,
        }
    }

    /// 从语言代码解析（不区分大小写，无法识别时返回 `None`）。
    pub fn from_code(code: &str) -> Option<Self> {
        let norm = code.trim().replace('_', "-").to_ascii_lowercase();
        match norm.as_str() {
            "zh" | "zh-cn" | "zh-hans" => Some(AppLanguage::ZhCn),
            "en" | "en-us" => Some(AppLanguage::EnUs),
            _ => None,
        }
    }
}

/// 应用全局持久化设置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    /// 界面外观主题（`system` / `light` / `dark`）。
    pub theme: AppTheme,
    /// 界面语言（`zh-CN` / `en-US`）。
    pub language: AppLanguage,
    /// 事务隔离区保留天数（默认 14 天）。
    pub quarantine_retention_days: u64,
    /// 事务隔离区容量上限（单位 GB，默认 5 GB）。
    pub quarantine_max_gb: u64,
    /// 批量卸载队列开始前是否异步尝试创建 Windows 系统还原点（默认关闭）。
    pub create_restore_point_before_batch: bool,
    /// 是否启用轻量后台自启动监控托盘守护（默认关闭；开启后随开机启动并通过托盘气泡提示新增启动项）。
    #[serde(default)]
    pub startup_tray_monitor: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme: AppTheme::System,
            language: AppLanguage::ZhCn,
            quarantine_retention_days: DEFAULT_RETENTION_DAYS,
            quarantine_max_gb: DEFAULT_QUARANTINE_MAX_GB.max(1),
            create_restore_point_before_batch: false,
            startup_tray_monitor: false,
        }
    }
}

impl AppSettings {
    /// 规范化数值字段到安全合理区间（防止手工编辑配置造成 0 天或 0 GB 误淘汰）。
    pub fn normalized(mut self) -> Self {
        self.quarantine_retention_days = self
            .quarantine_retention_days
            .clamp(MIN_RETENTION_DAYS, MAX_RETENTION_DAYS);
        self.quarantine_max_gb = self
            .quarantine_max_gb
            .clamp(MIN_QUARANTINE_MAX_GB, MAX_QUARANTINE_MAX_GB);
        self
    }

    /// 转换为隔离区清理引擎使用的 [`RetentionPolicy`]。
    pub fn retention_policy(&self) -> RetentionPolicy {
        let norm = self.clone().normalized();
        RetentionPolicy {
            max_age_days: norm.quarantine_retention_days,
            max_total_bytes: norm.quarantine_max_gb.saturating_mul(1024 * 1024 * 1024),
        }
    }

    /// 从指定路径严格读取并反序列化配置文件。
    pub fn load_from(path: &Path) -> Result<Self, SettingsError> {
        let content = fs::read_to_string(path)?;
        let parsed: Self = serde_json::from_str(&content)?;
        Ok(parsed.normalized())
    }

    /// 从指定路径读取配置文件；若文件不存在或内容损坏则优雅回退为默认配置。
    pub fn load_or_default_from(path: &Path) -> Self {
        Self::load_from(path).unwrap_or_default()
    }

    /// 从默认配置路径（`<data_dir>\settings.json`）加载设置。
    pub fn load_default() -> Self {
        Self::load_or_default_from(&default_settings_path())
    }

    /// 将设置原子写入指定路径（先写临时文件再替换，避免写半截损坏配置）。
    pub fn save_to(&self, path: &Path) -> Result<(), SettingsError> {
        let normalized = self.clone().normalized();
        let json = serde_json::to_string_pretty(&normalized)?;
        atomic_write_json_file(path, SETTINGS_FILE_NAME, &json)
    }

    /// 将当前设置原子保存到默认路径（`<data_dir>\settings.json`）。
    pub fn save_default(&self) -> Result<(), SettingsError> {
        self.save_to(&default_settings_path())
    }
}

/// Tier 2 NTFS MFT 全盘深度扫描与绿色便携软件扫描配置。
///
/// 独立持久化至 `<data_dir>\mft_portable_settings.json`，并在缺失时兼容尝试读取
/// `settings.json` 中同名可选字段（便于未来与全局设置统一集成）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MftPortableSettings {
    /// 是否启用 Tier 2 NTFS MFT 全盘深度扫描（按需由提权 Worker 执行，默认关闭）。
    pub enable_mft_deep_scan: bool,
    /// 用户配置的绿色便携软件扫描根目录列表（例如 `D:\Tools`）。
    pub portable_scan_dirs: Vec<String>,
}

impl MftPortableSettings {
    /// 规范化目录列表：去除首尾空白/引号、折叠分隔符并按大小写不敏感去重（保持首次出现顺序）。
    pub fn normalized(mut self) -> Self {
        let mut seen = std::collections::HashSet::new();
        let mut deduped = Vec::with_capacity(self.portable_scan_dirs.len());
        for raw in self.portable_scan_dirs {
            let trimmed = raw
                .trim()
                .trim_matches('"')
                .trim()
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_owned();
            // 保留如 "C:" 的盘符形式补全，但正常路径如 "D:\Tools" 保持去除末尾反斜杠
            let clean = if trimmed.len() == 2 && trimmed.as_bytes().get(1) == Some(&b':') {
                format!("{trimmed}\\")
            } else {
                trimmed
            };
            if clean.is_empty() {
                continue;
            }
            let key = clean.to_ascii_lowercase();
            if seen.insert(key) {
                deduped.push(clean);
            }
        }
        self.portable_scan_dirs = deduped;
        self
    }

    /// 转换为供 [`crate::sources::scan_portable_directories`] 使用的 `Vec<PathBuf>`（自动展开环境变量）。
    pub fn portable_dir_paths(&self) -> Vec<PathBuf> {
        self.clone()
            .normalized()
            .portable_scan_dirs
            .into_iter()
            .filter_map(|raw| {
                let expanded = crate::uninstall::expand_env(&raw);
                let clean = expanded.trim().trim_matches('"').trim();
                if clean.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(clean))
                }
            })
            .collect()
    }

    /// 从指定路径严格读取并反序列化 MFT 与便携扫描配置。
    pub fn load_from(path: &Path) -> Result<Self, SettingsError> {
        let content = fs::read_to_string(path)?;
        let parsed: Self = serde_json::from_str(&content)?;
        Ok(parsed.normalized())
    }

    /// 从指定路径读取配置；若文件不存在或损坏则回退默认配置（`enable_mft_deep_scan = false`）。
    pub fn load_or_default_from(path: &Path) -> Self {
        Self::load_from(path).unwrap_or_default()
    }

    /// 优先从独立配置文件加载，缺失时兼容回退读取 `settings.json` 中的扩展字段。
    pub fn load_default() -> Self {
        let dedicated = default_mft_portable_settings_path();
        if let Ok(cfg) = Self::load_from(&dedicated) {
            return cfg;
        }
        let legacy = default_settings_path();
        Self::load_or_default_from(&legacy)
    }

    /// 将当前 MFT 与便携扫描配置原子写入指定路径。
    pub fn save_to(&self, path: &Path) -> Result<(), SettingsError> {
        let normalized = self.clone().normalized();
        let json = serde_json::to_string_pretty(&normalized)?;
        atomic_write_json_file(path, MFT_PORTABLE_SETTINGS_FILE_NAME, &json)
    }

    /// 将当前配置原子保存到默认路径（`<data_dir>\mft_portable_settings.json`）。
    pub fn save_default(&self) -> Result<(), SettingsError> {
        self.save_to(&default_mft_portable_settings_path())
    }
}

fn atomic_write_json_file(
    path: &Path,
    fallback_name: &str,
    json: &str,
) -> Result<(), SettingsError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .unwrap_or(fallback_name);
    let seq = SETTINGS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = path.with_file_name(format!("{file_name}.tmp.{}.{seq}", std::process::id()));

    let write_res = (|| -> Result<(), std::io::Error> {
        let mut f = File::create(&tmp_path)?;
        f.write_all(json.as_bytes())?;
        f.write_all(b"\n")?;
        f.flush()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(SettingsError::Io(err));
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(SettingsError::Io(err));
    }

    Ok(())
}

/// 返回默认设置文件路径（`<data_dir>\settings.json`）。
pub fn default_settings_path() -> PathBuf {
    data_dir().join(SETTINGS_FILE_NAME)
}

/// 返回默认 MFT 与便携扫描设置文件路径（`<data_dir>\mft_portable_settings.json`）。
pub fn default_mft_portable_settings_path() -> PathBuf {
    data_dir().join(MFT_PORTABLE_SETTINGS_FILE_NAME)
}

/// 基于注入的可执行文件路径与可选 `LocalAppData` 路径解析配置文件路径（单元测试隔离用）。
pub fn settings_path_with(
    exe_path: Option<&Path>,
    local_app_data_override: Option<&Path>,
) -> PathBuf {
    data_dir_with(exe_path, local_app_data_override).join(SETTINGS_FILE_NAME)
}

/// 基于注入路径解析 MFT 与便携扫描配置文件路径（单元测试隔离用）。
pub fn mft_portable_settings_path_with(
    exe_path: Option<&Path>,
    local_app_data_override: Option<&Path>,
) -> PathBuf {
    data_dir_with(exe_path, local_app_data_override).join(MFT_PORTABLE_SETTINGS_FILE_NAME)
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::cache::PORTABLE_FLAG_FILE;

    use super::*;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let unique = format!(
                "fu_settings_{tag}_{}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0),
                TEST_SEQ.fetch_add(1, Ordering::Relaxed)
            );
            let path = std::env::temp_dir().join(unique);
            fs::create_dir_all(&path).expect("创建设置测试临时目录失败");
            Self { path }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn settings_roundtrip_normalization_and_partial_json_fallback() {
        let temp = TempDirGuard::new("roundtrip");
        let file = temp.path.join("nested").join("settings.json");

        // 1) 不存在时返回合理默认值
        let fallback = AppSettings::load_or_default_from(&file);
        assert_eq!(fallback, AppSettings::default());
        assert_eq!(fallback.theme, AppTheme::System);
        assert_eq!(fallback.language, AppLanguage::ZhCn);
        assert_eq!(fallback.quarantine_retention_days, 14);
        assert_eq!(fallback.quarantine_max_gb, 5);
        assert!(!fallback.create_restore_point_before_batch);
        assert!(!fallback.startup_tray_monitor);

        // 2) 保存越界数值时应自动归一化并往返一致
        let custom = AppSettings {
            theme: AppTheme::Dark,
            language: AppLanguage::EnUs,
            quarantine_retention_days: 0,
            quarantine_max_gb: 9999,
            create_restore_point_before_batch: true,
            startup_tray_monitor: true,
        };
        custom.save_to(&file).unwrap();

        let loaded = AppSettings::load_from(&file).unwrap();
        assert_eq!(loaded.theme, AppTheme::Dark);
        assert_eq!(loaded.language, AppLanguage::EnUs);
        assert_eq!(loaded.quarantine_retention_days, MIN_RETENTION_DAYS);
        assert_eq!(loaded.quarantine_max_gb, MAX_QUARANTINE_MAX_GB);
        assert!(loaded.create_restore_point_before_batch);
        assert!(loaded.startup_tray_monitor);

        let policy = loaded.retention_policy();
        assert_eq!(policy.max_age_days, MIN_RETENTION_DAYS);
        assert_eq!(
            policy.max_total_bytes,
            MAX_QUARANTINE_MAX_GB * 1024 * 1024 * 1024
        );

        // 3) 仅包含部分字段的旧/精简 JSON 应正确填充其余默认值
        fs::write(&file, r#"{"theme":"light","language":"en-US"}"#).unwrap();
        let partial = AppSettings::load_from(&file).unwrap();
        assert_eq!(partial.theme, AppTheme::Light);
        assert_eq!(partial.language, AppLanguage::EnUs);
        assert_eq!(partial.quarantine_retention_days, 14);
        assert_eq!(partial.quarantine_max_gb, 5);
        assert!(!partial.create_restore_point_before_batch);
        assert!(!partial.startup_tray_monitor);

        // 4) 损坏 JSON 容错加载返回默认值
        fs::write(&file, b"{broken json").unwrap();
        assert_eq!(
            AppSettings::load_or_default_from(&file),
            AppSettings::default()
        );
    }

    #[test]
    fn settings_path_follows_portable_flag() {
        let temp = TempDirGuard::new("portable_path");
        let exe_dir = temp.path.join("App");
        let local_app = temp.path.join("Local");
        fs::create_dir_all(&exe_dir).unwrap();
        fs::create_dir_all(&local_app).unwrap();
        let exe = exe_dir.join("uninstaller.exe");

        assert_eq!(
            settings_path_with(Some(&exe), Some(&local_app)),
            local_app.join("FastUninstaller").join("settings.json")
        );

        fs::write(exe_dir.join(PORTABLE_FLAG_FILE), b"").unwrap();
        assert_eq!(
            settings_path_with(Some(&exe), Some(&local_app)),
            exe_dir.join("data").join("settings.json")
        );
        assert_eq!(
            mft_portable_settings_path_with(Some(&exe), Some(&local_app)),
            exe_dir.join("data").join("mft_portable_settings.json")
        );
    }

    #[test]
    fn mft_portable_settings_roundtrip_and_normalization() {
        let temp = TempDirGuard::new("mft_portable");
        let file = temp.path.join("mft_portable_settings.json");

        let defaults = MftPortableSettings::load_or_default_from(&file);
        assert!(!defaults.enable_mft_deep_scan);
        assert!(defaults.portable_scan_dirs.is_empty());

        let custom = MftPortableSettings {
            enable_mft_deep_scan: true,
            portable_scan_dirs: vec![
                r#" "D:/Tools/" "#.to_owned(),
                r"d:\tools".to_owned(),
                r"E:\PortableApps\".to_owned(),
                "   ".to_owned(),
            ],
        };
        custom.save_to(&file).unwrap();

        let loaded = MftPortableSettings::load_from(&file).unwrap();
        assert!(loaded.enable_mft_deep_scan);
        assert_eq!(
            loaded.portable_scan_dirs,
            vec![r"D:\Tools".to_owned(), r"E:\PortableApps".to_owned()]
        );
        assert_eq!(
            loaded.portable_dir_paths(),
            vec![
                PathBuf::from(r"D:\Tools"),
                PathBuf::from(r"E:\PortableApps")
            ]
        );

        // 仅部分字段兼容读取（确保默认 enable_mft_deep_scan = false）
        fs::write(&file, r#"{"portable_scan_dirs":["C:\\Apps"]}"#).unwrap();
        let partial = MftPortableSettings::load_from(&file).unwrap();
        assert!(!partial.enable_mft_deep_scan);
        assert_eq!(partial.portable_scan_dirs, vec![r"C:\Apps".to_owned()]);
    }
}
