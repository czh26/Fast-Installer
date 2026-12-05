//! Install & Trace 核心编排引擎：噪音过滤、进程树与 `_MSIExecute` 监控、`TraceLog` 持久化与索引。
//!
//! # 流程总览
//! 1. [`start_trace`]：采集安装前全固定卷 NTFS USN 游标（提权优先经 Worker IPC）+
//!    注册表增量快照 + 降级两级目录快照；
//! 2. [`run_install_and_trace`]：在 Windows Job Object 中运行安装包（`.msi` 自动包装为
//!    `msiexec /i`，无条件禁止关闭时强杀子进程树）并等待整个进程树归零 + 等待
//!    `Global\_MSIExecute` 互斥量空闲；
//! 3. [`finish_trace`]：读取安装后 USN 增量记录并还原路径，对比注册表快照；若卷不支持
//!    USN 或日志中途重置/截断，则自动融合降级目录快照差异；
//! 4. 经过可配置的 [`NoiseFilterConfig`] 噪音过滤规则表清洗后，自动识别新增的
//!    `Uninstall` 注册表条目作为 `app_id`，并将完整 [`TraceLog`] 原子写入
//!    `cache::data_dir().join("traces").join(format!("{safe_app_id}.json"))`。

use std::collections::HashSet;
use std::ffi::c_void;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use windows::Win32::Security::Cryptography::{
    BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE, BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS,
    BCRYPT_SHA256_ALGORITHM, BCryptCloseAlgorithmProvider, BCryptCreateHash, BCryptDestroyHash,
    BCryptFinishHash, BCryptHashData, BCryptOpenAlgorithmProvider,
};

use crate::cache;
use crate::ipc::ElevatedClient;
use crate::ipc::protocol::{IpcVolumeUsnCursor, RegistryHive, RegistryView, Request, Response};
use crate::model::InstalledApp;
use crate::quarantine::reg_hive::open_reg_key_with_ctx;
use crate::registry::scan_installed_apps;
use crate::uninstall::runner::is_current_process_elevated;
use crate::uninstall::{
    CommandSpec, RunOptions, RunOutcome, is_msi_installer_busy, run_and_wait_tree,
};

use super::TraceError;
use super::snapshot::{
    DetectedUninstallKey, DirFallbackAction, DirSnapshot, DirSnapshotConfig, RegSnapshotDiff,
    RegistryChangeAction, RegistrySnapshot, RegistrySnapshotConfig, capture_dir_snapshot,
    capture_registry_snapshot, default_dir_fallback_roots, diff_dir_snapshots,
    diff_registry_snapshots,
};
use super::usn_journal::{
    UsnJournalState, VolumeUsnCursor, VolumeUsnDelta, query_all_volume_usn_cursors, read_usn_deltas,
};
use super::watcher::{DirWatchReport, DirWatcherConfig, UserModeDirWatcher};

/// 安装追踪会话单调递增序号，避免同秒内并发启动导致 `trace_id` 冲突。
static TRACE_SEQ: AtomicU64 = AtomicU64::new(1);

/// 持久化 `TraceLog` JSON 协议版本。
pub const TRACE_LOG_SCHEMA_VERSION: u32 = 1;

/// 默认单卷最大读取 USN 原始记录条数上限。
pub const DEFAULT_USN_MAX_RECORDS_PER_VOLUME: u32 =
    super::usn_journal::DEFAULT_USN_MAX_RECORDS_PER_VOLUME;

/// 安装结束后等待 `Global\_MSIExecute` 互斥量释放的最大超时毫秒数。
pub const DEFAULT_MSI_IDLE_WAIT_MS: u64 = 30_000;

/// 噪音分类标签。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NoiseCategory {
    /// 本卸载工具自身的数据/缓存/日志目录（`cache::data_dir()`）。
    ToolOwnData,
    /// `%Temp%` / `Windows\Temp` 临时目录（标记 `is_temp`，默认过滤但可配置保留）。
    TempDirectory,
    /// 浏览器缓存、Code Cache、GPUCache 及 Profile 运行时数据。
    BrowserCache,
    /// `Windows\Prefetch` 预读缓存。
    WindowsPrefetch,
    /// `Windows\SoftwareDistribution` / 系统更新临时数据。
    WindowsUpdate,
    /// `System Volume Information` / `$Recycle.Bin` / 虚拟内存文件等卷级系统元数据。
    SystemVolume,
    /// `*.etl` / 系统诊断跟踪日志。
    EtlTelemetry,
    /// Microsoft Defender 扫描与特征库目录。
    Defender,
    /// OneDrive 临时区与同步缓存/日志。
    OneDrive,
    /// Windows Search 索引数据库。
    WindowsSearch,
    /// 用户个人数据目录（下载/图片/音乐/视频以及桌面/开始菜单中的非快捷方式文件）。
    UserPersonalDir,
    /// 用户自定义的噪音过滤规则。
    Custom,
}

impl NoiseCategory {
    /// 返回简体中文分类说明。
    pub fn label(self) -> &'static str {
        match self {
            Self::ToolOwnData => "工具自身数据目录",
            Self::TempDirectory => "临时目录",
            Self::BrowserCache => "浏览器缓存与配置文件",
            Self::WindowsPrefetch => "Windows 预读缓存",
            Self::WindowsUpdate => "Windows 更新缓存",
            Self::SystemVolume => "卷系统元信息/回收站",
            Self::EtlTelemetry => "ETL 诊断日志",
            Self::Defender => "Windows Defender",
            Self::OneDrive => "OneDrive 缓存",
            Self::WindowsSearch => "Windows Search 索引",
            Self::UserPersonalDir => "用户个人目录文件",
            Self::Custom => "自定义噪音规则",
        }
    }
}

/// 噪音规则匹配原语（全部大小写无关，路径统一按 `\` 分隔）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NoiseMatcher {
    /// 路径前缀匹配（可带盘符，也可无盘符以 `\...` 匹配任意盘符）。
    PathPrefix(String),
    /// 规范化小写路径子串匹配（如 `\appdata\local\google\chrome\user data\`）。
    PathSubstring(String),
    /// 单级目录片段严格匹配（如 `"$recycle.bin"`、`"system volume information"`）。
    DirSegment(String),
    /// 文件扩展名匹配（如 `".etl"`）。
    Extension(String),
}

/// 单条可配置噪音过滤规则。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoiseRule {
    /// 规则唯一 ID，方便用户精确启用或禁用。
    pub id: String,
    /// 所属噪音分类。
    pub category: NoiseCategory,
    /// 匹配条件。
    pub matcher: NoiseMatcher,
    /// 是否属于 `%Temp%` 临时路径规则。
    pub is_temp: bool,
    /// 规则是否启用。
    pub enabled: bool,
    /// 中文说明。
    pub description: String,
}

/// 路径命中噪音过滤规则后的裁决结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoiseMatch {
    /// 命中的规则 ID。
    pub rule_id: String,
    /// 所属噪音分类。
    pub category: NoiseCategory,
    /// 该路径是否属于临时目录范围。
    pub is_temp: bool,
    /// 依据当前 [`NoiseFilterConfig`]，是否应从 `TraceLog` 正式产物中过滤丢弃。
    pub filtered: bool,
}

/// 可配置的安装追踪噪音过滤规则表。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoiseFilterConfig {
    /// 是否过滤本卸载工具自身 `data_dir()`（避免记录追踪日志自身落盘，默认 `true`）。
    pub filter_tool_data_dir: bool,
    /// 是否默认过滤 `%Temp%` 临时文件（默认 `true`；设为 `false` 时保留并标记 `is_temp = true`）。
    pub filter_temp_by_default: bool,
    /// 是否启用浏览器缓存、Prefetch、Defender、OneDrive、Search、ETL 等内置系统噪音规则（默认 `true`）。
    pub filter_system_and_browser_noise: bool,
    /// 工具自身数据目录列表（默认包含 `crate::cache::data_dir()`）。
    pub tool_data_dirs: Vec<PathBuf>,
    /// 临时目录根列表（默认采集 `%TEMP%`、`%TMP%`、`%LOCALAPPDATA%\Temp`、`%SystemRoot%\Temp`）。
    pub temp_dirs: Vec<PathBuf>,
    /// 豁免前缀列表（主要用于测试目录恰好位于 `std::env::temp_dir()` 下时豁免其模拟安装目录）。
    pub exempt_prefixes: Vec<PathBuf>,
    /// 内置与自定义规则明细表（调用方可直接追加或调整 `enabled` 开关）。
    pub rules: Vec<NoiseRule>,
}

impl Default for NoiseFilterConfig {
    fn default() -> Self {
        let mut tool_data_dirs = Vec::new();
        let own = cache::data_dir();
        tool_data_dirs.push(own);

        let temp_dirs = collect_default_temp_dirs();
        Self {
            filter_tool_data_dir: true,
            filter_temp_by_default: true,
            filter_system_and_browser_noise: true,
            tool_data_dirs,
            temp_dirs,
            exempt_prefixes: Vec::new(),
            rules: default_noise_rules(),
        }
    }
}

impl NoiseFilterConfig {
    /// 添加一条自定义前缀/子串/扩展名噪音规则。
    pub fn push_custom_rule(
        &mut self,
        id: impl Into<String>,
        matcher: NoiseMatcher,
        is_temp: bool,
        description: impl Into<String>,
    ) {
        self.rules.push(NoiseRule {
            id: id.into(),
            category: NoiseCategory::Custom,
            matcher,
            is_temp,
            enabled: true,
            description: description.into(),
        });
    }
}

fn default_noise_rules() -> Vec<NoiseRule> {
    vec![
        NoiseRule {
            id: "builtin.windows_prefetch".to_owned(),
            category: NoiseCategory::WindowsPrefetch,
            matcher: NoiseMatcher::PathSubstring(r"\windows\prefetch\".to_owned()),
            is_temp: false,
            enabled: true,
            description: "过滤 Windows 预读文件缓存".to_owned(),
        },
        NoiseRule {
            id: "builtin.windows_prefetch_dir".to_owned(),
            category: NoiseCategory::WindowsPrefetch,
            matcher: NoiseMatcher::PathSubstring(r"\windows\prefetch".to_owned()),
            is_temp: false,
            enabled: true,
            description: "过滤 Windows 预读目录本身".to_owned(),
        },
        NoiseRule {
            id: "builtin.windows_softwaredistribution".to_owned(),
            category: NoiseCategory::WindowsUpdate,
            matcher: NoiseMatcher::PathSubstring(r"\windows\softwaredistribution".to_owned()),
            is_temp: false,
            enabled: true,
            description: "过滤 Windows Update 下载与元数据缓存".to_owned(),
        },
        NoiseRule {
            id: "builtin.windows_logs_cbs".to_owned(),
            category: NoiseCategory::WindowsUpdate,
            matcher: NoiseMatcher::PathSubstring(r"\windows\logs\cbs".to_owned()),
            is_temp: false,
            enabled: true,
            description: "过滤 CBS 更新日志".to_owned(),
        },
        NoiseRule {
            id: "builtin.sys_vol_info".to_owned(),
            category: NoiseCategory::SystemVolume,
            matcher: NoiseMatcher::DirSegment("system volume information".to_owned()),
            is_temp: false,
            enabled: true,
            description: "过滤 System Volume Information 卷级快照".to_owned(),
        },
        NoiseRule {
            id: "builtin.recycle_bin".to_owned(),
            category: NoiseCategory::SystemVolume,
            matcher: NoiseMatcher::DirSegment("$recycle.bin".to_owned()),
            is_temp: false,
            enabled: true,
            description: "过滤 $Recycle.Bin 回收站目录".to_owned(),
        },
        NoiseRule {
            id: "builtin.ext_etl".to_owned(),
            category: NoiseCategory::EtlTelemetry,
            matcher: NoiseMatcher::Extension(".etl".to_owned()),
            is_temp: false,
            enabled: true,
            description: "过滤 *.etl ETW 事件跟踪日志".to_owned(),
        },
        NoiseRule {
            id: "builtin.windows_defender_programdata".to_owned(),
            category: NoiseCategory::Defender,
            matcher: NoiseMatcher::PathSubstring(
                r"\programdata\microsoft\windows defender".to_owned(),
            ),
            is_temp: false,
            enabled: true,
            description: "过滤 Windows Defender 实时扫描缓存与库".to_owned(),
        },
        NoiseRule {
            id: "builtin.defender_atp".to_owned(),
            category: NoiseCategory::Defender,
            matcher: NoiseMatcher::PathSubstring(
                r"\programdata\microsoft\windows defender advanced threat protection".to_owned(),
            ),
            is_temp: false,
            enabled: true,
            description: "过滤 Defender ATP 运行数据".to_owned(),
        },
        NoiseRule {
            id: "builtin.onedrive_cache".to_owned(),
            category: NoiseCategory::OneDrive,
            matcher: NoiseMatcher::PathSubstring(r"\microsoft\onedrive\logs".to_owned()),
            is_temp: false,
            enabled: true,
            description: "过滤 OneDrive 客户端日志".to_owned(),
        },
        NoiseRule {
            id: "builtin.onedrive_temp".to_owned(),
            category: NoiseCategory::OneDrive,
            matcher: NoiseMatcher::DirSegment("onedrivetemp".to_owned()),
            is_temp: false,
            enabled: true,
            description: "过滤 OneDrive 临时目录".to_owned(),
        },
        NoiseRule {
            id: "builtin.windows_search".to_owned(),
            category: NoiseCategory::WindowsSearch,
            matcher: NoiseMatcher::PathSubstring(r"\programdata\microsoft\search\data".to_owned()),
            is_temp: false,
            enabled: true,
            description: "过滤 Windows Search 索引数据库".to_owned(),
        },
        NoiseRule {
            id: "builtin.browser_code_cache".to_owned(),
            category: NoiseCategory::BrowserCache,
            matcher: NoiseMatcher::DirSegment("code cache".to_owned()),
            is_temp: false,
            enabled: true,
            description: "过滤 Chromium/Electron Code Cache".to_owned(),
        },
        NoiseRule {
            id: "builtin.browser_gpucache".to_owned(),
            category: NoiseCategory::BrowserCache,
            matcher: NoiseMatcher::DirSegment("gpucache".to_owned()),
            is_temp: false,
            enabled: true,
            description: "过滤浏览器 GPUCache".to_owned(),
        },
        NoiseRule {
            id: "builtin.browser_chrome_profile".to_owned(),
            category: NoiseCategory::BrowserCache,
            matcher: NoiseMatcher::PathSubstring(r"\google\chrome\user data\".to_owned()),
            is_temp: false,
            enabled: true,
            description: "过滤 Google Chrome User Data 配置与缓存".to_owned(),
        },
        NoiseRule {
            id: "builtin.browser_edge_profile".to_owned(),
            category: NoiseCategory::BrowserCache,
            matcher: NoiseMatcher::PathSubstring(r"\microsoft\edge\user data\".to_owned()),
            is_temp: false,
            enabled: true,
            description: "过滤 Microsoft Edge User Data 配置与缓存".to_owned(),
        },
        NoiseRule {
            id: "builtin.browser_firefox_profiles".to_owned(),
            category: NoiseCategory::BrowserCache,
            matcher: NoiseMatcher::PathSubstring(r"\mozilla\firefox\profiles\".to_owned()),
            is_temp: false,
            enabled: true,
            description: "过滤 Mozilla Firefox Profiles 运行期写入".to_owned(),
        },
        NoiseRule {
            id: "builtin.browser_cache2".to_owned(),
            category: NoiseCategory::BrowserCache,
            matcher: NoiseMatcher::DirSegment("cache2".to_owned()),
            is_temp: false,
            enabled: true,
            description: "过滤 Firefox cache2 缓存目录".to_owned(),
        },
        NoiseRule {
            id: "builtin.browser_service_worker_cache".to_owned(),
            category: NoiseCategory::BrowserCache,
            matcher: NoiseMatcher::PathSubstring(r"\service worker\cachestorage".to_owned()),
            is_temp: false,
            enabled: true,
            description: "过滤浏览器 Service Worker CacheStorage".to_owned(),
        },
        NoiseRule {
            id: "builtin.browser_brave_profile".to_owned(),
            category: NoiseCategory::BrowserCache,
            matcher: NoiseMatcher::PathSubstring(
                r"\bravesoftware\brave-browser\user data\".to_owned(),
            ),
            is_temp: false,
            enabled: true,
            description: "过滤 Brave 浏览器 User Data 配置与缓存".to_owned(),
        },
        NoiseRule {
            id: "builtin.windows_inetcache".to_owned(),
            category: NoiseCategory::BrowserCache,
            matcher: NoiseMatcher::PathSubstring(r"\microsoft\windows\inetcache".to_owned()),
            is_temp: false,
            enabled: true,
            description: "过滤 Windows INetCache 浏览器缓存".to_owned(),
        },
        NoiseRule {
            id: "builtin.windows_webcache".to_owned(),
            category: NoiseCategory::BrowserCache,
            matcher: NoiseMatcher::PathSubstring(r"\microsoft\windows\webcache".to_owned()),
            is_temp: false,
            enabled: true,
            description: "过滤 Windows WebCache 数据库缓存".to_owned(),
        },
        NoiseRule {
            id: "builtin.windows_winevt_logs".to_owned(),
            category: NoiseCategory::EtlTelemetry,
            matcher: NoiseMatcher::PathSubstring(r"\windows\system32\winevt\logs\".to_owned()),
            is_temp: false,
            enabled: true,
            description: "过滤 Windows 事件服务后台日志".to_owned(),
        },
        NoiseRule {
            id: "builtin.windows_temp".to_owned(),
            category: NoiseCategory::TempDirectory,
            matcher: NoiseMatcher::PathSubstring(r"\windows\temp\".to_owned()),
            is_temp: true,
            enabled: true,
            description: "过滤 Windows\\Temp 系统临时文件".to_owned(),
        },
        NoiseRule {
            id: "builtin.appdata_local_temp".to_owned(),
            category: NoiseCategory::TempDirectory,
            matcher: NoiseMatcher::PathSubstring(r"\appdata\local\temp\".to_owned()),
            is_temp: true,
            enabled: true,
            description: "过滤用户 LocalAppData\\Temp 临时文件".to_owned(),
        },
        NoiseRule {
            id: "builtin.user_downloads".to_owned(),
            category: NoiseCategory::UserPersonalDir,
            matcher: NoiseMatcher::PathSubstring(r"\downloads\".to_owned()),
            is_temp: false,
            enabled: true,
            description: "排除用户 Downloads 下载目录，避免安装期间浏览器下载文件混入追踪日志"
                .to_owned(),
        },
        NoiseRule {
            id: "builtin.user_pictures".to_owned(),
            category: NoiseCategory::UserPersonalDir,
            matcher: NoiseMatcher::PathSubstring(r"\pictures\".to_owned()),
            is_temp: false,
            enabled: true,
            description: "排除用户 Pictures 图片目录，避免安装期间截图/图片写入混入追踪日志"
                .to_owned(),
        },
        NoiseRule {
            id: "builtin.user_music".to_owned(),
            category: NoiseCategory::UserPersonalDir,
            matcher: NoiseMatcher::PathSubstring(r"\music\".to_owned()),
            is_temp: false,
            enabled: true,
            description: "排除用户 Music 音乐目录".to_owned(),
        },
        NoiseRule {
            id: "builtin.user_videos".to_owned(),
            category: NoiseCategory::UserPersonalDir,
            matcher: NoiseMatcher::PathSubstring(r"\videos\".to_owned()),
            is_temp: false,
            enabled: true,
            description: "排除用户 Videos 视频目录".to_owned(),
        },
    ]
}

fn collect_default_temp_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for var in ["TEMP", "TMP"] {
        if let Some(val) = std::env::var_os(var)
            && !val.is_empty()
        {
            push_unique_path(&mut dirs, PathBuf::from(val));
        }
    }
    if let Some(local) = std::env::var_os("LOCALAPPDATA")
        && !local.is_empty()
    {
        push_unique_path(&mut dirs, PathBuf::from(local).join("Temp"));
    }
    if let Some(win_dir) = std::env::var_os("SystemRoot").or_else(|| std::env::var_os("windir"))
        && !win_dir.is_empty()
    {
        push_unique_path(&mut dirs, PathBuf::from(win_dir).join("Temp"));
    }
    dirs
}

fn push_unique_path(list: &mut Vec<PathBuf>, p: PathBuf) {
    let p_norm = normalize_path_lower(&p);
    if !list.iter().any(|x| normalize_path_lower(x) == p_norm) {
        list.push(p);
    }
}

/// 评估路径是否命中噪音过滤规则；未命中时返回 `None`。
pub fn classify_path_noise(path: &Path, cfg: &NoiseFilterConfig) -> Option<NoiseMatch> {
    let norm = normalize_path_lower(path);
    if norm.is_empty() {
        return None;
    }

    // 1) 始终优先判定本卸载工具自身 data_dir()，防止自产自消写入污染 TraceLog。
    for own_dir in &cfg.tool_data_dirs {
        let own_norm = normalize_path_lower(own_dir);
        if is_equal_or_under_lower(&norm, &own_norm) {
            return Some(NoiseMatch {
                rule_id: "builtin.tool_data_dir".to_owned(),
                category: NoiseCategory::ToolOwnData,
                is_temp: false,
                filtered: cfg.filter_tool_data_dir,
            });
        }
    }

    // 2) 若路径落在测试豁免前缀内（如测试把虚拟安装目录建在 `%Temp%` 下），仅继续检查系统/浏览器静态规则，跳过 `%Temp%` 拦截。
    let is_exempt_from_temp = cfg.exempt_prefixes.iter().any(|ex| {
        let ex_norm = normalize_path_lower(ex);
        is_equal_or_under_lower(&norm, &ex_norm)
    });

    if !is_exempt_from_temp {
        for temp_dir in &cfg.temp_dirs {
            let t_norm = normalize_path_lower(temp_dir);
            if is_equal_or_under_lower(&norm, &t_norm) {
                return Some(NoiseMatch {
                    rule_id: "builtin.env_temp_dir".to_owned(),
                    category: NoiseCategory::TempDirectory,
                    is_temp: true,
                    filtered: cfg.filter_temp_by_default,
                });
            }
        }
    }

    // 3) 桌面与开始菜单中仅保留 `.lnk` / `.url` 快捷方式（及菜单文件夹），排除安装窗口期用户顺手保存到桌面的普通个人文件。
    if cfg.filter_system_and_browser_noise
        && (norm.contains(r"\desktop\") || norm.contains(r"\start menu\"))
        && let Some(leaf) = norm.rsplit('\\').next()
        && leaf.contains('.')
        && !leaf.ends_with(".lnk")
        && !leaf.ends_with(".url")
    {
        return Some(NoiseMatch {
            rule_id: "builtin.desktop_or_startmenu_non_shortcut".to_owned(),
            category: NoiseCategory::UserPersonalDir,
            is_temp: false,
            filtered: true,
        });
    }

    // 4) 检查显式规则表。
    for rule in &cfg.rules {
        if !rule.enabled {
            continue;
        }
        if rule.is_temp && is_exempt_from_temp {
            continue;
        }
        if !rule.is_temp
            && rule.category != NoiseCategory::Custom
            && !cfg.filter_system_and_browser_noise
        {
            continue;
        }

        if match_noise_rule(&norm, &rule.matcher) {
            let filtered = if rule.is_temp {
                cfg.filter_temp_by_default
            } else {
                true
            };
            return Some(NoiseMatch {
                rule_id: rule.id.clone(),
                category: rule.category,
                is_temp: rule.is_temp,
                filtered,
            });
        }
    }

    None
}

fn match_noise_rule(norm_lower: &str, matcher: &NoiseMatcher) -> bool {
    match matcher {
        NoiseMatcher::PathPrefix(prefix) => {
            let p = normalize_str_lower(prefix);
            if p.starts_with('\\') {
                // 无盘符前缀按去盘符路径或子串起始匹配。
                let no_drive = strip_drive_prefix(norm_lower);
                is_equal_or_under_lower(no_drive, &p)
            } else {
                is_equal_or_under_lower(norm_lower, &p)
            }
        }
        NoiseMatcher::PathSubstring(sub) => {
            let s = sub.replace('/', "\\").to_ascii_lowercase();
            norm_lower.contains(&s)
                || norm_lower.ends_with(s.trim_end_matches('\\'))
                    && matches_segment_suffix(norm_lower, s.trim_end_matches('\\'))
        }
        NoiseMatcher::DirSegment(seg) => {
            let target = seg.trim_matches('\\').to_ascii_lowercase();
            norm_lower
                .split('\\')
                .any(|part| !part.is_empty() && part == target)
        }
        NoiseMatcher::Extension(ext) => {
            let clean = ext.to_ascii_lowercase();
            let with_dot = if clean.starts_with('.') {
                clean
            } else {
                format!(".{clean}")
            };
            norm_lower.ends_with(&with_dot)
        }
    }
}

fn matches_segment_suffix(norm_lower: &str, trimmed_sub: &str) -> bool {
    norm_lower.ends_with(trimmed_sub)
}

fn strip_drive_prefix(norm: &str) -> &str {
    let bytes = norm.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' {
        &norm[2..]
    } else {
        norm
    }
}

fn normalize_path_lower(p: &Path) -> String {
    normalize_str_lower(&p.to_string_lossy())
}

fn normalize_str_lower(s: &str) -> String {
    let replaced = s.trim().replace('/', "\\");
    let stripped = replaced
        .strip_prefix(r"\\?\UNC\")
        .map(|r| format!(r"\\{r}"))
        .or_else(|| replaced.strip_prefix(r"\\?\").map(str::to_owned))
        .unwrap_or(replaced);
    stripped.trim_end_matches('\\').to_ascii_lowercase()
}

fn is_equal_or_under_lower(path_lower: &str, prefix_lower: &str) -> bool {
    if prefix_lower.is_empty() {
        return false;
    }
    if path_lower == prefix_lower {
        return true;
    }
    path_lower.starts_with(prefix_lower)
        && path_lower.as_bytes().get(prefix_lower.len()) == Some(&b'\\')
}

/// 文件变更动作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TraceFileAction {
    /// 安装期间新建文件或目录（包含重命名移入且原名不在安装作用域中）。
    Created,
    /// 安装期间被覆写或扩/截断的既有文件。
    Modified,
    /// 安装期间被删除的文件或目录。
    Deleted,
    /// 安装期间被重命名/移出的事件。
    Renamed,
}

impl TraceFileAction {
    /// 返回简明中文动作名称。
    pub fn label(self) -> &'static str {
        match self {
            Self::Created => "新建",
            Self::Modified => "修改",
            Self::Deleted => "删除",
            Self::Renamed => "重命名",
        }
    }
}

/// 单个文件变动的捕获来源引擎。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TraceChangeSource {
    /// NTFS USN 日志增量解析。
    UsnJournal,
    /// 用户态 `ReadDirectoryChangesW` 实时目录监控回退引擎。
    DirectoryWatcher,
    /// 非 NTFS / 重置降级目录快照比对。
    DirectorySnapshot,
}

impl TraceChangeSource {
    /// 返回简明中文来源标签。
    pub fn label(self) -> &'static str {
        match self {
            Self::UsnJournal => "USN 日志",
            Self::DirectoryWatcher => "用户态目录监控",
            Self::DirectorySnapshot => "目录快照",
        }
    }
}

/// `TraceLog` 中记录的单条文件或目录变更项。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceFileChange {
    /// 完整路径。
    pub path: PathBuf,
    /// 文件或目录末级名称。
    pub file_name: String,
    /// 是否为目录。
    pub is_dir: bool,
    /// 变更动作。
    pub action: TraceFileAction,
    /// 若落在 `%Temp%` 且配置保留，则标记为 `true`。
    pub is_temp: bool,
    /// 安装结束后该路径是否仍存在于磁盘上。
    pub exists_after_trace: bool,
    /// 文件大小（目录或删除项为 `0`）。
    pub size_bytes: u64,
    /// 捕获来源（USN 日志或目录降级快照）。
    pub source: TraceChangeSource,
}

/// `TraceLog` 中记录的单条注册表变更项。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceRegChange {
    /// 根键（`HKLM` / `HKCU`）。
    pub hive: RegistryHive,
    /// 架构视图。
    pub view: RegistryView,
    /// 相对根键的子键路径。
    pub key_path: String,
    /// 若为值变更则包含值名；键变更时为 `None`。
    pub value_name: Option<String>,
    /// 变更动作（`AddedKey` / `ModifiedValue` 等）。
    pub action: RegistryChangeAction,
    /// 是否发生在热点子树。
    pub is_hotspot: bool,
    /// 完整格式路径（如 `HKLM\SOFTWARE\...`）。
    pub full_path: String,
}

/// 整次追踪的完整性状态评级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TraceIntegrity {
    /// 全固定 NTFS 卷均成功基于 USN 增量闭合追踪，且无重置、截断或漏读。
    Complete,
    /// 部分卷为非 NTFS 或未启用 USN（已自动降级用两级目录快照兜底），无中途重置异常。
    PartialUnsupported,
    /// 存在 USN 未提权拒绝访问、`UsnJournalID` 重置、游标覆盖截断或记录数上限截断。
    Degraded,
}

impl TraceIntegrity {
    /// 返回简明中文完整性徽章文本。
    pub fn label(self) -> &'static str {
        match self {
            Self::Complete => "完整追踪",
            Self::PartialUnsupported => "部分卷降级（非 NTFS/离线）",
            Self::Degraded => "不完整降级（权限受限或日志重置）",
        }
    }
}

/// 单个磁盘卷在本次追踪中的状态摘要。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeTraceStatus {
    /// 盘符（如 `"C:"`）。
    pub drive: String,
    /// 文件系统名称。
    pub filesystem: String,
    /// USN 最终状态。
    pub state: UsnJournalState,
    /// 本卷读取到的原始 USN 记录条数。
    pub raw_records_read: u64,
    /// 本卷是否触发了降级目录快照补偿。
    pub used_dir_fallback: bool,
    /// 中文状态附注。
    pub note: String,
}

/// 持久化到 `<data_dir>\traces\<safe_app_id>.json` 的完整安装追踪档案。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceLog {
    /// 结构版本号。
    pub schema_version: u32,
    /// 唯一追踪 ID。
    pub trace_id: String,
    /// 关联的软件主标识（优先采用新写入的 `Uninstall` 注册表完整路径）。
    pub app_id: String,
    /// 经安全字符转义后的文件名主干（不含 `.json`）。
    pub safe_app_id: String,
    /// 软件显示名称。
    pub app_name: String,
    /// 软件发布者。
    pub publisher: String,
    /// 软件版本号。
    pub version: String,
    /// 关联主安装目录。
    pub install_location: String,
    /// 新增的 `Uninstall` 末级子键名（若识别到）。
    pub uninstall_key_name: String,
    /// 开始时间（Unix 秒）。
    pub started_at_unix: u64,
    /// 结束时间（Unix 秒）。
    pub finished_at_unix: u64,
    /// 开始时间（UTC ISO8601 字符串）。
    pub started_at_iso: String,
    /// 结束时间（UTC ISO8601 字符串）。
    pub finished_at_iso: String,
    /// 安装包文件路径。
    pub installer_path: PathBuf,
    /// 附加命令行参数。
    pub installer_args: String,
    /// 安装包文件大小（字节）。
    pub installer_size_bytes: u64,
    /// 安装包 SHA-256 十六进制摘要（可读文件均采集）。
    pub installer_sha256: Option<String>,
    /// 安装进程退出码。
    pub installer_exit_code: Option<u32>,
    /// 安装期间观察到的进程树峰值数。
    pub peak_processes: u32,
    /// 安装流程耗时（毫秒）。
    pub elapsed_ms: u64,
    /// 追踪完整性状态。
    pub integrity: TraceIntegrity,
    /// 完整性详情说明列表。
    pub integrity_notes: Vec<String>,
    /// 分卷状态。
    pub volume_statuses: Vec<VolumeTraceStatus>,
    /// 过滤噪音后保留下来的文件与目录变更列表。
    pub file_changes: Vec<TraceFileChange>,
    /// 被噪音过滤表剔除的文件变更总数。
    pub filtered_noise_count: u64,
    /// 因在安装结束前已被删去而未能还原完整路径的事件数。
    pub unresolved_deleted_count: u64,
    /// 注册表增删改明细。
    pub reg_changes: Vec<TraceRegChange>,
}

/// 供界面展示或索引列表使用的轻量追踪摘要。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceSummary {
    /// 唯一追踪 ID。
    pub trace_id: String,
    /// 软件 `app_id`。
    pub app_id: String,
    /// 安全文件名主干。
    pub safe_app_id: String,
    /// 软件显示名。
    pub app_name: String,
    /// 安装包路径。
    pub installer_path: PathBuf,
    /// 完成时间 ISO 文本。
    pub finished_at_iso: String,
    /// 完整性状态。
    pub integrity: TraceIntegrity,
    /// 新建文件/目录数。
    pub created_files_count: usize,
    /// 新建/修改注册表项数。
    pub reg_changes_count: usize,
    /// 磁盘 JSON 文件路径。
    pub log_path: PathBuf,
}

impl TraceLog {
    /// 统计本次追踪中新创建的文件或目录数量。
    pub fn created_files_count(&self) -> usize {
        self.file_changes
            .iter()
            .filter(|f| f.action == TraceFileAction::Created)
            .count()
    }

    /// 统计本次追踪中涉及的注册表条目数量。
    pub fn reg_changes_count(&self) -> usize {
        self.reg_changes.len()
    }

    /// 转换为供列表或界面摘要展示的 [`TraceSummary`]。
    pub fn to_summary(&self, log_path: PathBuf) -> TraceSummary {
        TraceSummary {
            trace_id: self.trace_id.clone(),
            app_id: self.app_id.clone(),
            safe_app_id: self.safe_app_id.clone(),
            app_name: self.app_name.clone(),
            installer_path: self.installer_path.clone(),
            finished_at_iso: self.finished_at_iso.clone(),
            integrity: self.integrity,
            created_files_count: self.created_files_count(),
            reg_changes_count: self.reg_changes_count(),
            log_path,
        }
    }
}

/// 启动与编排 Install & Trace 的参数选项。
#[derive(Debug, Clone)]
pub struct TraceOptions {
    /// 要运行的安装包路径（`.exe` / `.msi` 等）。
    pub installer_path: PathBuf,
    /// 附加命令行参数（例如 `/S`、`/VERYSILENT`、`/passive`）。
    pub installer_args: String,
    /// 可选工作目录。
    pub working_dir: Option<PathBuf>,
    /// 若安装未写出 `DisplayName`，用作回退展示名称。
    pub app_name_hint: Option<String>,
    /// 最大等待安装完成超时时长（`None` 表示持续等待直至用户完成安装向导）。
    pub timeout: Option<Duration>,
    /// 取消等待令牌（仅停止等待与追踪，绝不强杀安装进程）。
    pub cancel: Option<Arc<AtomicBool>>,
    /// 遇到提权需求（740）时是否允许通过 [`ElevatedClient`] 转交 Worker。
    pub allow_elevation_via_worker: bool,
    /// 进程树退出后等待 `Global\_MSIExecute` 释放的超时毫秒数（`0` 表示跳过等待）。
    pub wait_msi_idle_ms: u64,
    /// 单卷最多读取的 USN 原始记录条数上限。
    pub max_usn_records_per_volume: u32,
    /// 是否启用真实固定卷 USN 日志游标与增量读取（单测可设为 `false` 仅走隔离目录与注册表快照）。
    pub enable_usn: bool,
    /// 当任一卷无法使用 USN 时，是否自动启用用户态 `ReadDirectoryChangesW` 实时目录监控兜底（默认 `true`）。
    pub enable_dir_watcher: bool,
    /// 注册表快照配置。
    pub registry_config: RegistrySnapshotConfig,
    /// 降级目录快照配置。
    pub dir_fallback_config: DirSnapshotConfig,
    /// 噪音过滤规则表配置。
    pub noise_filter: NoiseFilterConfig,
    /// `TraceLog` 保存目录覆盖（单测隔离写入 `temp_dir`，`None` 时保存到 `cache::data_dir()/traces`）。
    pub traces_dir_override: Option<PathBuf>,
    /// 是否结合真实系统 `scan_installed_apps()` 关联补全软件信息（单测建议设为 `false`）。
    pub enrich_from_system_apps: bool,
}

impl Default for TraceOptions {
    fn default() -> Self {
        Self {
            installer_path: PathBuf::new(),
            installer_args: String::new(),
            working_dir: None,
            app_name_hint: None,
            timeout: None,
            cancel: None,
            allow_elevation_via_worker: true,
            wait_msi_idle_ms: DEFAULT_MSI_IDLE_WAIT_MS,
            max_usn_records_per_volume: DEFAULT_USN_MAX_RECORDS_PER_VOLUME,
            enable_usn: true,
            enable_dir_watcher: true,
            registry_config: RegistrySnapshotConfig::default(),
            dir_fallback_config: DirSnapshotConfig::default(),
            noise_filter: NoiseFilterConfig::default(),
            traces_dir_override: None,
            enrich_from_system_apps: true,
        }
    }
}

/// 安装前已采集基线的活动追踪会话句柄（可配合手动调用 [`start_trace`] / [`finish_trace`]）。
#[derive(Debug, Clone)]
pub struct ActiveTraceSession {
    /// 追踪唯一 ID。
    pub trace_id: String,
    /// 会话参数选项。
    pub options: TraceOptions,
    /// 安装前时间戳（Unix 秒）。
    pub started_at_unix: u64,
    /// 安装前精确计时器。
    pub started_instant: Instant,
    /// 安装包字节大小。
    pub installer_size_bytes: u64,
    /// 安装包 SHA-256（若文件可读）。
    pub installer_sha256: Option<String>,
    /// 安装前已安装软件基线列表（`enrich_from_system_apps` 为 `true` 时采集）。
    pub pre_installed_apps: Vec<InstalledApp>,
    /// 安装前固定卷 USN 游标。
    pub pre_usn_cursors: Vec<VolumeUsnCursor>,
    /// 调用 Worker 获取 USN 时是否存在额外告警。
    pub usn_pre_notes: Vec<String>,
    /// 安装前注册表快照。
    pub pre_reg: RegistrySnapshot,
    /// 安装前两级目录兜底快照（随时准备应付无 USN 或重置降级）。
    pub pre_dir: DirSnapshot,
    /// 是否已启动用户态 `ReadDirectoryChangesW` 实时目录监控回退。
    pub pre_dir_watcher_active: bool,
    /// 目录监控启动阶段的附加提示信息。
    pub dir_watcher_notes: Vec<String>,
    dir_watcher: Arc<Mutex<Option<UserModeDirWatcher>>>,
}

/// 计算指定文件的 SHA-256 十六进制小写摘要（基于 Windows CNG `BCrypt`）。
pub fn compute_file_sha256(path: &Path) -> Result<String, TraceError> {
    let mut file = File::open(path)?;

    struct AlgGuard(BCRYPT_ALG_HANDLE);
    impl Drop for AlgGuard {
        fn drop(&mut self) {
            if !self.0.0.is_null() {
                // SAFETY: `self.0` 由 `BCryptOpenAlgorithmProvider` 成功分配，仅在析构时关闭一次。
                let _ = unsafe { BCryptCloseAlgorithmProvider(self.0, 0) };
            }
        }
    }

    struct HashGuard(BCRYPT_HASH_HANDLE);
    impl Drop for HashGuard {
        fn drop(&mut self) {
            if !self.0.0.is_null() {
                // SAFETY: `self.0` 由 `BCryptCreateHash` 成功分配，仅在析构时销毁一次。
                let _ = unsafe { BCryptDestroyHash(self.0) };
            }
        }
    }

    let mut raw_alg = BCRYPT_ALG_HANDLE(std::ptr::null_mut());
    // SAFETY: `BCRYPT_SHA256_ALGORITHM` 为常量宽字符标识，`raw_alg` 为有效输出指针。
    let status = unsafe {
        BCryptOpenAlgorithmProvider(
            &mut raw_alg,
            BCRYPT_SHA256_ALGORITHM,
            None,
            BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS(0),
        )
    };
    if status.is_err() {
        return Err(TraceError::Win32 {
            context: "BCryptOpenAlgorithmProvider(SHA256)",
            code: status.0 as u32,
            message: format!("打开 SHA-256 算法提供者失败：{status:?}"),
        });
    }
    let alg = AlgGuard(raw_alg);

    let mut raw_hash = BCRYPT_HASH_HANDLE(std::ptr::null_mut());
    // SAFETY: `alg.0` 为有效算法句柄，`raw_hash` 为有效输出指针。
    let status = unsafe { BCryptCreateHash(alg.0, &mut raw_hash, None, None, 0) };
    if status.is_err() {
        return Err(TraceError::Win32 {
            context: "BCryptCreateHash(SHA256)",
            code: status.0 as u32,
            message: format!("创建 SHA-256 哈希上下文失败：{status:?}"),
        });
    }
    let hash = HashGuard(raw_hash);

    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        // SAFETY: `hash.0` 为有效哈希句柄，`chunk[..n]` 在本调用内只读有效。
        let status = unsafe { BCryptHashData(hash.0, &chunk[..n], 0) };
        if status.is_err() {
            return Err(TraceError::Win32 {
                context: "BCryptHashData(SHA256)",
                code: status.0 as u32,
                message: format!("更新 SHA-256 哈希数据失败：{status:?}"),
            });
        }
    }

    let mut digest = [0u8; 32];
    // SAFETY: `hash.0` 为有效哈希句柄，`digest` 精确为 SHA-256 输出的 32 字节缓冲区。
    let status = unsafe { BCryptFinishHash(hash.0, &mut digest, 0) };
    if status.is_err() {
        return Err(TraceError::Win32 {
            context: "BCryptFinishHash(SHA256)",
            code: status.0 as u32,
            message: format!("完成 SHA-256 计算失败：{status:?}"),
        });
    }

    let mut hex = String::with_capacity(64);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    Ok(hex)
}

/// 等待全局 Windows Installer 互斥量 `Global\_MSIExecute` 变为空闲。
///
/// 返回 `Ok(true)` 表示已确认空闲；`Ok(false)` 表示达到最大等待时长或收到取消信号。
pub fn wait_for_msi_idle(
    max_wait: Duration,
    cancel: Option<&AtomicBool>,
) -> Result<bool, TraceError> {
    if !is_msi_installer_busy() {
        return Ok(true);
    }
    let deadline = Instant::now() + max_wait;
    while is_msi_installer_busy() {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) || Instant::now() >= deadline {
            return Ok(false);
        }
        thread::sleep(Duration::from_millis(150));
    }
    Ok(true)
}

/// 第一阶段：在启动安装前采集 USN 游标（或用户态 `ReadDirectoryChangesW` 回退监控）+ 已安装列表基线 + 注册表基线快照 + 目录降级快照。
pub fn start_trace(
    opts: TraceOptions,
    client: Option<&ElevatedClient>,
) -> Result<ActiveTraceSession, TraceError> {
    if opts.installer_path.as_os_str().is_empty() {
        return Err(TraceError::InvalidArgument("安装包路径不能为空".to_owned()));
    }

    let started_at_unix = unix_now_secs();
    let started_instant = Instant::now();
    let seq = TRACE_SEQ.fetch_add(1, Ordering::Relaxed);
    let trace_id = format!("tr_{started_at_unix}_{}_{seq}", std::process::id());

    let (installer_size_bytes, installer_sha256) = if opts.installer_path.is_file() {
        let size = fs::metadata(&opts.installer_path).map_or(0, |m| m.len());
        let sha = compute_file_sha256(&opts.installer_path).ok();
        (size, sha)
    } else {
        (0, None)
    };

    let pre_installed_apps = if opts.enrich_from_system_apps {
        scan_installed_apps().apps
    } else {
        Vec::new()
    };

    let mut usn_pre_notes = Vec::new();
    let pre_usn_cursors = if opts.enable_usn {
        query_cursors_with_optional_worker(client, &mut usn_pre_notes)
    } else {
        Vec::new()
    };

    let pre_reg = capture_registry_snapshot(&opts.registry_config);
    let pre_dir = capture_dir_snapshot(&opts.dir_fallback_config);

    // 当未启用 USN、未能枚举到卷、或任意本地固定卷不处于 Active（如 AccessDenied / Unsupported）时，
    // 自动在用户态启动 `ReadDirectoryChangesW` 实时目录监控回退，覆盖任意深度的文件写入。
    let mut dir_watcher_notes = Vec::new();
    let need_dir_watcher = opts.enable_dir_watcher
        && (!opts.enable_usn
            || pre_usn_cursors.is_empty()
            || pre_usn_cursors
                .iter()
                .any(|c| c.state != UsnJournalState::Active));

    let watcher = if need_dir_watcher {
        let active_drives: HashSet<String> = if opts.enable_usn {
            pre_usn_cursors
                .iter()
                .filter(|c| c.state == UsnJournalState::Active)
                .map(|c| c.drive.to_ascii_uppercase())
                .collect()
        } else {
            HashSet::new()
        };
        let candidate_roots = opts
            .dir_fallback_config
            .roots
            .clone()
            .unwrap_or_else(default_dir_fallback_roots);
        let watch_roots: Vec<PathBuf> = candidate_roots
            .into_iter()
            .filter(|root| {
                if !opts.enable_usn {
                    return true;
                }
                let drive = extract_drive_prefix(root);
                drive.is_empty() || !active_drives.contains(&drive)
            })
            .collect();

        if watch_roots.is_empty() {
            None
        } else {
            match UserModeDirWatcher::start(DirWatcherConfig::with_roots(watch_roots)) {
                Ok(w) => {
                    dir_watcher_notes.push(format!(
                        "已启用用户态 ReadDirectoryChangesW 实时监控（覆盖 {} 个目录根）",
                        w.watched_root_count()
                    ));
                    Some(w)
                }
                Err(err) => {
                    dir_watcher_notes.push(format!(
                        "启动用户态 ReadDirectoryChangesW 目录监控失败（将由前后快照比对兜底）：{err}"
                    ));
                    None
                }
            }
        }
    } else {
        None
    };

    let pre_dir_watcher_active = watcher.as_ref().is_some_and(|w| w.watched_root_count() > 0);

    Ok(ActiveTraceSession {
        trace_id,
        options: opts,
        started_at_unix,
        started_instant,
        installer_size_bytes,
        installer_sha256,
        pre_installed_apps,
        pre_usn_cursors,
        usn_pre_notes,
        pre_reg,
        pre_dir,
        pre_dir_watcher_active,
        dir_watcher_notes,
        dir_watcher: Arc::new(Mutex::new(watcher)),
    })
}

/// 第二阶段：读取安装期 USN 增量记录、停止用户态目录监控、比对注册表与目录快照、过滤噪音并持久化 [`TraceLog`]。
pub fn finish_trace(
    session: ActiveTraceSession,
    exec: Option<RunOutcome>,
    client: Option<&ElevatedClient>,
) -> Result<TraceLog, TraceError> {
    let opts = &session.options;

    if opts.wait_msi_idle_ms > 0 {
        let _ = wait_for_msi_idle(
            Duration::from_millis(opts.wait_msi_idle_ms),
            opts.cancel.as_deref(),
        );
    }

    let mut notes = session.usn_pre_notes.clone();
    notes.extend(session.dir_watcher_notes.clone());

    // 1) 读取各固定卷 USN 增量记录
    let usn_deltas = if opts.enable_usn && !session.pre_usn_cursors.is_empty() {
        read_deltas_with_optional_worker(
            &session.pre_usn_cursors,
            opts.max_usn_records_per_volume,
            client,
            &mut notes,
        )
    } else {
        Vec::new()
    };

    // 1b) 停止用户态 ReadDirectoryChangesW 目录监控（若已启用）
    let watch_report: Option<DirWatchReport> = session
        .dir_watcher
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .map(|w| w.stop());
    if let Some(ref rep) = watch_report {
        if rep.truncated {
            notes.push(
                "用户态 ReadDirectoryChangesW 监控队列发生溢出截断，已结合前后目录快照补全"
                    .to_owned(),
            );
        }
        for (skipped_root, reason) in &rep.skipped_roots {
            if skipped_root.exists() {
                notes.push(format!(
                    "目录实时监控跳过 {}：{reason}",
                    skipped_root.display()
                ));
            }
        }
    }

    // 2) 判断是否存在不支持 USN / 拒绝访问 / 重置 / 截断的卷，需要目录降级快照补充
    let has_incomplete_usn_volume = !opts.enable_usn
        || usn_deltas.is_empty()
        || usn_deltas
            .iter()
            .any(|d| d.state != UsnJournalState::Active || d.truncated);

    let dir_diff = if has_incomplete_usn_volume {
        let post_dir = capture_dir_snapshot(&opts.dir_fallback_config);
        diff_dir_snapshots(&session.pre_dir, &post_dir)
    } else {
        Vec::new()
    };

    // 3) 计算注册表前后差异
    let post_reg = capture_registry_snapshot(&opts.registry_config);
    let reg_diff = diff_registry_snapshots(&session.pre_reg, &post_reg, &opts.registry_config);

    // 4) 归并 USN、ReadDirectoryChangesW 与目录降级快照文件变更，并执行噪音过滤
    let usn_active_drives: HashSet<String> = usn_deltas
        .iter()
        .filter(|d| d.state == UsnJournalState::Active && !d.truncated)
        .map(|d| d.drive.to_ascii_uppercase())
        .collect();

    let (file_changes, mut filtered_noise_count, unresolved_deleted_count) =
        merge_and_filter_file_changes(
            &usn_deltas,
            watch_report.as_ref(),
            &dir_diff,
            &usn_active_drives,
            opts.enable_usn,
            &opts.noise_filter,
        );

    let mut reg_changes = Vec::with_capacity(reg_diff.changes.len());
    for c in &reg_diff.changes {
        if opts.noise_filter.filter_system_and_browser_noise
            && is_noisy_trace_registry_path(&c.key_path)
        {
            filtered_noise_count += 1;
            continue;
        }
        reg_changes.push(TraceRegChange {
            hive: c.hive,
            view: c.view,
            key_path: c.key_path.clone(),
            value_name: c.value_name.clone(),
            action: c.action,
            is_hotspot: c.is_hotspot,
            full_path: c.full_path.clone(),
        });
    }

    // 5) 评估分卷状态与整次追踪完整性等级
    let mut volume_statuses = Vec::with_capacity(usn_deltas.len());
    let mut any_degraded = false;
    let mut any_unsupported = false;

    for delta in &usn_deltas {
        let degraded_vol = delta.truncated
            || matches!(
                delta.state,
                UsnJournalState::AccessDenied
                    | UsnJournalState::JournalReset
                    | UsnJournalState::JournalTruncated
                    | UsnJournalState::ReadError
            );
        let unsupported_vol = delta.state == UsnJournalState::Unsupported;
        if degraded_vol {
            any_degraded = true;
            notes.push(delta.note.clone());
        } else if unsupported_vol {
            any_unsupported = true;
            notes.push(delta.note.clone());
        }

        volume_statuses.push(VolumeTraceStatus {
            drive: delta.drive.clone(),
            filesystem: delta.filesystem.clone(),
            state: delta.state,
            raw_records_read: delta.raw_records_read,
            used_dir_fallback: delta.state != UsnJournalState::Active || delta.truncated,
            note: delta.note.clone(),
        });
    }

    if !opts.enable_usn {
        any_unsupported = true;
        notes.push(
            "未启用 USN 增量读取，已采用 ReadDirectoryChangesW 用户态监控 + 注册表/目录快照完成追踪"
                .to_owned(),
        );
    } else if usn_deltas.is_empty() {
        any_degraded = true;
        notes.push(
            "未能枚举或查询到任何本地固定卷 USN 游标，已自动降级为 ReadDirectoryChangesW + 目录快照"
                .to_owned(),
        );
    }

    if unresolved_deleted_count > 0 {
        notes.push(format!(
            "有 {unresolved_deleted_count} 条安装期临时创建后随即删除的文件无法还原完整目录路径"
        ));
    }

    let integrity = if any_degraded {
        TraceIntegrity::Degraded
    } else if any_unsupported {
        TraceIntegrity::PartialUnsupported
    } else {
        TraceIntegrity::Complete
    };

    // 6) 自动关联新增 `Uninstall` 注册表键或已安装列表差量，抽取 `app_id` 与软件元数据
    let post_installed_apps = if opts.enrich_from_system_apps {
        Some(scan_installed_apps().apps)
    } else {
        None
    };
    let matched_meta = resolve_app_metadata(
        opts,
        &reg_diff,
        &file_changes,
        &session.pre_installed_apps,
        post_installed_apps.as_deref(),
    );
    let safe_app_id = sanitize_app_id(&matched_meta.app_id);

    let finished_at_unix = unix_now_secs();
    let elapsed_ms = exec.as_ref().map_or_else(
        || session.started_instant.elapsed().as_millis() as u64,
        |o| o.elapsed.as_millis() as u64,
    );

    let log = TraceLog {
        schema_version: TRACE_LOG_SCHEMA_VERSION,
        trace_id: session.trace_id,
        app_id: matched_meta.app_id,
        safe_app_id,
        app_name: matched_meta.app_name,
        publisher: matched_meta.publisher,
        version: matched_meta.version,
        install_location: matched_meta.install_location,
        uninstall_key_name: matched_meta.uninstall_key_name,
        started_at_unix: session.started_at_unix,
        finished_at_unix,
        started_at_iso: format_unix_utc_iso(session.started_at_unix),
        finished_at_iso: format_unix_utc_iso(finished_at_unix),
        installer_path: opts.installer_path.clone(),
        installer_args: opts.installer_args.clone(),
        installer_size_bytes: session.installer_size_bytes,
        installer_sha256: session.installer_sha256,
        installer_exit_code: exec.as_ref().map(|o| o.root_exit_code),
        peak_processes: exec.as_ref().map_or(0, |o| o.peak_processes),
        elapsed_ms,
        integrity,
        integrity_notes: notes,
        volume_statuses,
        file_changes,
        filtered_noise_count,
        unresolved_deleted_count,
        reg_changes,
    };

    match &opts.traces_dir_override {
        Some(dir) => {
            save_trace_log_in(dir, &log)?;
        }
        None => {
            save_trace_log(&log)?;
        }
    }

    Ok(log)
}

/// 一站式启动安装包并在整个安装进程树及 MSI 服务彻底空闲后完成追踪归档。
pub fn run_install_and_trace(
    opts: TraceOptions,
    client: Option<&ElevatedClient>,
) -> Result<TraceLog, TraceError> {
    if opts.installer_path.as_os_str().is_empty() {
        return Err(TraceError::InvalidArgument("安装包路径不能为空".to_owned()));
    }
    if !opts.installer_path.is_file() {
        return Err(TraceError::InvalidArgument(format!(
            "安装包文件不存在：{}",
            opts.installer_path.display()
        )));
    }

    if opts.wait_msi_idle_ms > 0 {
        let _ = wait_for_msi_idle(
            Duration::from_millis(opts.wait_msi_idle_ms),
            opts.cancel.as_deref(),
        );
    }

    let session = start_trace(opts.clone(), client)?;
    let spec = build_installer_command_spec(&opts);
    let run_opts = RunOptions {
        timeout: opts.timeout,
        cancel: opts.cancel.clone(),
        allow_elevation_via_worker: opts.allow_elevation_via_worker,
        wait_msi_mutex: opts.wait_msi_idle_ms > 0,
        verify_quiet_period: false,
    };

    let outcome = run_and_wait_tree(&spec, &run_opts, client)?;
    finish_trace(session, Some(outcome), client)
}

fn build_installer_command_spec(opts: &TraceOptions) -> CommandSpec {
    let is_msi = opts
        .installer_path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("msi"));

    let (file, params) = if is_msi {
        let path_str = opts.installer_path.to_string_lossy();
        let extra = opts.installer_args.trim();
        let msi_params = if extra.is_empty() {
            format!("/i \"{path_str}\"")
        } else {
            format!("/i \"{path_str}\" {extra}")
        };
        (resolve_system32_msiexec(), msi_params)
    } else {
        (
            opts.installer_path.to_string_lossy().into_owned(),
            opts.installer_args.trim().to_owned(),
        )
    };

    let working_dir = opts
        .working_dir
        .clone()
        .or_else(|| opts.installer_path.parent().map(Path::to_path_buf))
        .map(|p| p.to_string_lossy().into_owned());

    CommandSpec {
        file,
        params,
        working_dir,
        uninstall_registry_path: None,
        uninstall_scope: None,
        install_location: None,
        residual_uninstaller: None,
    }
}

fn query_cursors_with_optional_worker(
    client: Option<&ElevatedClient>,
    notes: &mut Vec<String>,
) -> Vec<VolumeUsnCursor> {
    if let Some(c) = client
        && (c.has_active_session() || !is_current_process_elevated())
    {
        match c.call(Request::QueryUsnCursors) {
            Ok(Response::UsnCursorsResult { volumes }) => {
                return volumes.into_iter().map(VolumeUsnCursor::from).collect();
            }
            Ok(Response::Error { message, .. }) => {
                notes.push(format!(
                    "Worker 查询 USN 游标失败：{message}；已尝试本地降级"
                ));
            }
            Ok(_) => {
                notes.push("Worker 返回非预期 USN 游标响应；已尝试本地降级".to_owned());
            }
            Err(err) => {
                notes.push(format!(
                    "未能通过提权 Worker 查询 USN 游标（{err}）；已尝试本地降级"
                ));
            }
        }
    }
    query_all_volume_usn_cursors()
}

fn read_deltas_with_optional_worker(
    cursors: &[VolumeUsnCursor],
    max_records_per_volume: u32,
    client: Option<&ElevatedClient>,
    notes: &mut Vec<String>,
) -> Vec<VolumeUsnDelta> {
    let any_active = cursors.iter().any(|c| c.state == UsnJournalState::Active);
    if any_active
        && let Some(c) = client
        && (c.has_active_session() || !is_current_process_elevated())
    {
        let ipc_cursors: Vec<IpcVolumeUsnCursor> =
            cursors.iter().map(IpcVolumeUsnCursor::from).collect();
        match c.call(Request::ReadUsnDelta {
            cursors: ipc_cursors,
            max_records_per_volume,
        }) {
            Ok(Response::UsnDeltaResult { volumes }) => {
                return volumes.into_iter().map(VolumeUsnDelta::from).collect();
            }
            Ok(Response::Error { message, .. }) => {
                notes.push(format!("Worker 读取 USN 增量失败：{message}；已降级"));
            }
            Ok(_) => {
                notes.push("Worker 返回非预期 USN 增量响应；已降级".to_owned());
            }
            Err(err) => {
                notes.push(format!(
                    "未能通过提权 Worker 读取 USN 增量（{err}）；已降级"
                ));
            }
        }
    }
    let limit = if max_records_per_volume == 0 {
        DEFAULT_USN_MAX_RECORDS_PER_VOLUME as usize
    } else {
        max_records_per_volume as usize
    };
    read_usn_deltas(cursors, limit)
}

fn extract_drive_prefix(path: &Path) -> String {
    let s = path.to_string_lossy();
    let trimmed = s.trim();
    let no_verb = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    let bytes = no_verb.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        format!("{}:", (bytes[0] as char).to_ascii_uppercase())
    } else {
        String::new()
    }
}

#[derive(Debug)]
struct MergedFile {
    path: PathBuf,
    file_name: String,
    is_dir: bool,
    action: TraceFileAction,
    is_temp: bool,
    exists_after_trace: bool,
    size_bytes: u64,
    source: TraceChangeSource,
}

fn source_rank(source: TraceChangeSource) -> u8 {
    match source {
        TraceChangeSource::UsnJournal => 3,
        TraceChangeSource::DirectoryWatcher => 2,
        TraceChangeSource::DirectorySnapshot => 1,
    }
}

fn merge_and_filter_file_changes(
    usn_deltas: &[VolumeUsnDelta],
    watch_report: Option<&DirWatchReport>,
    dir_diff: &[super::snapshot::DirFallbackChange],
    usn_active_drives: &HashSet<String>,
    enable_usn: bool,
    noise_cfg: &NoiseFilterConfig,
) -> (Vec<TraceFileChange>, u64, u64) {
    let mut by_lower: std::collections::BTreeMap<String, MergedFile> =
        std::collections::BTreeMap::new();
    let mut filtered_noise_count = 0u64;
    let mut unresolved_deleted_count = 0u64;

    // 1) 合入 USN 事件
    for delta in usn_deltas {
        for ev in &delta.events {
            let Some(path) = ev.path.as_ref() else {
                unresolved_deleted_count += 1;
                continue;
            };

            let mut is_temp = false;
            if let Some(m) = classify_path_noise(path, noise_cfg) {
                if m.filtered {
                    filtered_noise_count += 1;
                    continue;
                }
                is_temp = m.is_temp;
            }

            let exists = path.exists();
            let action = if ev.created && (!ev.deleted || exists) {
                TraceFileAction::Created
            } else if ev.deleted && !exists {
                TraceFileAction::Deleted
            } else if ev.modified {
                TraceFileAction::Modified
            } else if ev.created {
                TraceFileAction::Created
            } else {
                TraceFileAction::Renamed
            };

            let size_bytes = if !ev.is_dir && exists {
                fs::metadata(path).map_or(0, |m| m.len())
            } else {
                0
            };

            let key = normalize_path_lower(path);
            insert_or_upgrade_merged(
                &mut by_lower,
                key,
                MergedFile {
                    path: path.clone(),
                    file_name: ev.file_name.clone(),
                    is_dir: ev.is_dir,
                    action,
                    is_temp,
                    exists_after_trace: exists,
                    size_bytes,
                    source: TraceChangeSource::UsnJournal,
                },
            );
        }
    }

    // 2) 合入用户态 ReadDirectoryChangesW 监控事件（覆盖任意深度子目录）
    if let Some(rep) = watch_report {
        for ev in &rep.events {
            if enable_usn {
                let drive = extract_drive_prefix(&ev.path);
                if !drive.is_empty() && usn_active_drives.contains(&drive) {
                    continue;
                }
            }

            let mut is_temp = false;
            if let Some(m) = classify_path_noise(&ev.path, noise_cfg) {
                if m.filtered {
                    filtered_noise_count += 1;
                    continue;
                }
                is_temp = m.is_temp;
            }

            let exists = ev.path.exists();
            let action = if ev.created && (!ev.deleted || exists) {
                TraceFileAction::Created
            } else if ev.deleted && !exists {
                TraceFileAction::Deleted
            } else if ev.modified {
                TraceFileAction::Modified
            } else if ev.created {
                TraceFileAction::Created
            } else {
                TraceFileAction::Renamed
            };

            let is_dir =
                ev.is_dir || (exists && fs::symlink_metadata(&ev.path).is_ok_and(|m| m.is_dir()));
            let size_bytes = if !is_dir && exists {
                fs::metadata(&ev.path).map_or(0, |m| m.len())
            } else {
                0
            };

            let key = normalize_path_lower(&ev.path);
            insert_or_upgrade_merged(
                &mut by_lower,
                key,
                MergedFile {
                    path: ev.path.clone(),
                    file_name: ev.file_name.clone(),
                    is_dir,
                    action,
                    is_temp,
                    exists_after_trace: exists,
                    size_bytes,
                    source: TraceChangeSource::DirectoryWatcher,
                },
            );
        }
    }

    // 3) 合入降级目录快照差异（仅针对未成功通过 USN 闭合追踪的磁盘卷）
    for d in dir_diff {
        if enable_usn {
            let drive = extract_drive_prefix(&d.path);
            if !drive.is_empty() && usn_active_drives.contains(&drive) {
                continue;
            }
        }

        let mut is_temp = false;
        if let Some(m) = classify_path_noise(&d.path, noise_cfg) {
            if m.filtered {
                filtered_noise_count += 1;
                continue;
            }
            is_temp = m.is_temp;
        }

        let exists = d.path.exists();
        let action = match d.action {
            DirFallbackAction::Created => TraceFileAction::Created,
            DirFallbackAction::Modified => TraceFileAction::Modified,
            DirFallbackAction::Deleted => TraceFileAction::Deleted,
        };
        let file_name = d
            .path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();

        let key = normalize_path_lower(&d.path);
        insert_or_upgrade_merged(
            &mut by_lower,
            key,
            MergedFile {
                path: d.path.clone(),
                file_name,
                is_dir: d.is_dir,
                action,
                is_temp,
                exists_after_trace: exists,
                size_bytes: d.size_bytes,
                source: TraceChangeSource::DirectorySnapshot,
            },
        );
    }

    let out = by_lower
        .into_values()
        .map(|m| TraceFileChange {
            path: m.path,
            file_name: m.file_name,
            is_dir: m.is_dir,
            action: m.action,
            is_temp: m.is_temp,
            exists_after_trace: m.exists_after_trace,
            size_bytes: m.size_bytes,
            source: m.source,
        })
        .collect();

    (out, filtered_noise_count, unresolved_deleted_count)
}

fn insert_or_upgrade_merged(
    map: &mut std::collections::BTreeMap<String, MergedFile>,
    key: String,
    candidate: MergedFile,
) {
    if let Some(existing) = map.get_mut(&key) {
        if candidate.action == TraceFileAction::Created
            && (candidate.exists_after_trace || existing.action != TraceFileAction::Deleted)
        {
            existing.action = TraceFileAction::Created;
        } else if candidate.action == TraceFileAction::Deleted && !candidate.exists_after_trace {
            existing.action = TraceFileAction::Deleted;
            existing.exists_after_trace = false;
        }
        existing.exists_after_trace = existing.exists_after_trace || candidate.exists_after_trace;
        existing.is_dir = existing.is_dir || candidate.is_dir;
        existing.is_temp = existing.is_temp || candidate.is_temp;
        if existing.size_bytes == 0 && candidate.size_bytes > 0 {
            existing.size_bytes = candidate.size_bytes;
        }
        if existing.file_name.is_empty() && !candidate.file_name.is_empty() {
            existing.file_name = candidate.file_name;
        }
        if source_rank(candidate.source) > source_rank(existing.source) {
            existing.source = candidate.source;
        }
    } else {
        map.insert(key, candidate);
    }
}

#[derive(Debug, Default)]
struct ResolvedAppMeta {
    app_id: String,
    app_name: String,
    publisher: String,
    version: String,
    install_location: String,
    uninstall_key_name: String,
}

fn resolve_app_metadata(
    opts: &TraceOptions,
    reg_diff: &RegSnapshotDiff,
    file_changes: &[TraceFileChange],
    pre_apps: &[InstalledApp],
    post_apps: Option<&[InstalledApp]>,
) -> ResolvedAppMeta {
    let user_ctx = opts
        .registry_config
        .user_context
        .clone()
        .unwrap_or_default();

    // 1) 从新增 `Uninstall` 键列表中读取属性，优先选择带有效 DisplayName 且非更新补丁的条目。
    let mut best: Option<(i32, ResolvedAppMeta)> = None;
    for candidate in &reg_diff.added_uninstall_keys {
        let meta = read_uninstall_candidate_meta(&user_ctx, candidate);
        let mut score = 0i32;
        if !meta.app_name.trim().is_empty() {
            score += 100;
        }
        if !meta.install_location.trim().is_empty() {
            score += 30;
        }
        if !meta.publisher.trim().is_empty() {
            score += 10;
        }
        let lower_name = meta.app_name.to_ascii_lowercase();
        if lower_name.contains("redistributable")
            || lower_name.contains("runtime")
            || lower_name.contains("update")
        {
            score -= 25;
        }
        if best.as_ref().is_none_or(|(b_score, _)| score > *b_score) {
            best = Some((score, meta));
        }
    }

    if let Some((_, mut meta)) = best {
        if let Some(app) = post_apps.and_then(|apps| {
            apps.iter().find(|a| {
                a.registry_path.eq_ignore_ascii_case(&meta.app_id)
                    || a.key_name.eq_ignore_ascii_case(&meta.uninstall_key_name)
            })
        }) {
            if meta.app_name.is_empty() {
                meta.app_name = app.name.clone();
            }
            if meta.publisher.is_empty() {
                meta.publisher = app.publisher.clone();
            }
            if meta.version.is_empty() {
                meta.version = app.version.clone();
            }
            if meta.install_location.is_empty() {
                meta.install_location = app.install_location.clone();
            }
        }
        if meta.app_name.trim().is_empty() {
            meta.app_name = fallback_app_name(opts, Some(&meta.uninstall_key_name));
        }
        if meta.install_location.trim().is_empty() {
            meta.install_location = infer_install_location_from_files(
                file_changes,
                opts,
                pre_apps,
                Some(&meta.app_name),
            );
        }
        return meta;
    }

    // 1b) 若未捕获到 Uninstall 注册表新增（例如 MSIX/Store/便携注册），比对安装前后软件列表差量。
    //     排除安装前已存在相同 `key_name` / `install_location` 的已有软件（防止后台自动更新误归因）。
    if let Some(after_apps) = post_apps {
        let pre_ids: HashSet<String> = pre_apps
            .iter()
            .filter(|a| !a.registry_path.trim().is_empty())
            .map(|a| a.registry_path.to_ascii_lowercase())
            .collect();
        let pre_keys: HashSet<String> = pre_apps
            .iter()
            .filter(|a| !a.key_name.trim().is_empty())
            .map(|a| a.key_name.trim().to_ascii_lowercase())
            .collect();
        let pre_names: HashSet<String> = pre_apps
            .iter()
            .filter(|a| !a.name.trim().is_empty())
            .map(|a| a.name.trim().to_ascii_lowercase())
            .collect();
        let pre_locs: HashSet<String> = pre_apps
            .iter()
            .filter(|a| !a.install_location.trim().is_empty())
            .map(|a| normalize_str_lower(&a.install_location))
            .collect();

        let stem_hint = opts
            .installer_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let app_hint_lower = opts
            .app_name_hint
            .as_deref()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();

        let mut best_new: Option<(i32, &InstalledApp)> = None;
        for a in after_apps {
            let reg_lower = a.registry_path.trim().to_ascii_lowercase();
            let key_lower = a.key_name.trim().to_ascii_lowercase();
            let name_lower = a.name.trim().to_ascii_lowercase();
            let loc_lower = normalize_str_lower(&a.install_location);

            // 若 registry_path / key_name / name / install_location 任一已在安装前存在，视为既有软件版本变更而非本次新装。
            if (!reg_lower.is_empty() && pre_ids.contains(&reg_lower))
                || (!key_lower.is_empty() && pre_keys.contains(&key_lower))
                || (!name_lower.is_empty() && pre_names.contains(&name_lower))
                || (!loc_lower.is_empty() && pre_locs.contains(&loc_lower))
            {
                continue;
            }
            if reg_lower.is_empty() && name_lower.is_empty() {
                continue;
            }

            let mut score = 0i32;
            if !loc_lower.is_empty()
                && file_changes.iter().any(|ch| {
                    ch.action == TraceFileAction::Created
                        && is_equal_or_under_lower(&normalize_path_lower(&ch.path), &loc_lower)
                })
            {
                score += 100;
            }
            if !app_hint_lower.is_empty()
                && (name_lower.contains(&app_hint_lower) || app_hint_lower.contains(&name_lower))
            {
                score += 50;
            }
            if !stem_hint.is_empty()
                && name_lower
                    .split(|c: char| !c.is_alphanumeric())
                    .any(|tok| tok.len() >= 3 && stem_hint.contains(tok))
            {
                score += 30;
            }
            if best_new.is_none_or(|(best_score, _)| score > best_score) {
                best_new = Some((score, a));
            }
        }

        if let Some((_, new_app)) = best_new {
            let install_location = if new_app.install_location.trim().is_empty() {
                infer_install_location_from_files(file_changes, opts, pre_apps, Some(&new_app.name))
            } else {
                new_app.install_location.clone()
            };
            return ResolvedAppMeta {
                app_id: if new_app.registry_path.trim().is_empty() {
                    format!("app::{}", new_app.name)
                } else {
                    new_app.registry_path.clone()
                },
                app_name: new_app.name.clone(),
                publisher: new_app.publisher.clone(),
                version: new_app.version.clone(),
                install_location,
                uninstall_key_name: new_app.key_name.clone(),
            };
        }
    }

    // 2) 未检测到新 Uninstall 注册表项时，构造稳定回退标识。
    let fallback_name = fallback_app_name(opts, None);
    let stem = opts
        .installer_path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "installer".to_owned());

    let inferred_loc =
        infer_install_location_from_files(file_changes, opts, pre_apps, Some(&fallback_name));
    ResolvedAppMeta {
        app_id: format!("installer::{stem}"),
        app_name: fallback_name,
        publisher: String::new(),
        version: String::new(),
        install_location: inferred_loc,
        uninstall_key_name: String::new(),
    }
}

fn read_uninstall_candidate_meta(
    user_ctx: &crate::ipc::protocol::UserContext,
    candidate: &DetectedUninstallKey,
) -> ResolvedAppMeta {
    let mut meta = ResolvedAppMeta {
        app_id: candidate.full_path.clone(),
        app_name: String::new(),
        publisher: String::new(),
        version: String::new(),
        install_location: String::new(),
        uninstall_key_name: candidate.key_name.clone(),
    };

    if let Ok(key) = open_reg_key_with_ctx(
        user_ctx,
        candidate.hive,
        candidate.view,
        &candidate.key_path,
        false,
        false,
    ) {
        meta.app_name = key
            .get_string("DisplayName")
            .unwrap_or_default()
            .trim()
            .to_owned();
        meta.publisher = key
            .get_string("Publisher")
            .unwrap_or_default()
            .trim()
            .to_owned();
        meta.version = key
            .get_string("DisplayVersion")
            .unwrap_or_default()
            .trim()
            .to_owned();
        meta.install_location = key
            .get_string("InstallLocation")
            .unwrap_or_default()
            .trim()
            .to_owned();
    }

    meta
}

fn fallback_app_name(opts: &TraceOptions, key_name: Option<&str>) -> String {
    if let Some(hint) = opts
        .app_name_hint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return hint.to_owned();
    }
    if let Some(k) = key_name.map(str::trim).filter(|s| !s.is_empty()) {
        return k.to_owned();
    }
    opts.installer_path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "已追踪安装应用".to_owned())
}

fn is_noisy_trace_registry_path(key_path: &str) -> bool {
    let lower = key_path.trim().replace('/', "\\").to_ascii_lowercase();
    const NOISY_SUBSTRINGS: &[&str] = &[
        r"\muicache",
        r"\explorer\recentdocs",
        r"\bagmru",
        r"\shell\bags",
        r"\windows search",
        r"\sessioninfo\",
        r"\explorer\userassist",
        r"\explorer\typedpaths",
        r"\explorer\comdlg32\",
        r"\explorer\featureusage",
        r"\cloudstore\",
        r"\bam\state\usersettings",
        r"\dam\state\usersettings",
    ];
    NOISY_SUBSTRINGS.iter().any(|pat| lower.contains(pat))
}

fn resolve_system32_msiexec() -> String {
    if let Some(sys_root) = std::env::var_os("SystemRoot").or_else(|| std::env::var_os("windir")) {
        let candidate = PathBuf::from(sys_root).join("System32").join("msiexec.exe");
        if candidate.is_file() {
            return candidate.to_string_lossy().into_owned();
        }
    }
    "msiexec.exe".to_owned()
}

fn infer_install_location_from_files(
    file_changes: &[TraceFileChange],
    opts: &TraceOptions,
    pre_apps: &[InstalledApp],
    app_name_hint: Option<&str>,
) -> String {
    let blacklist = crate::safety::KnownFoldersBlacklist::capture_current();
    let whitelist = crate::safety::CoreWhitelist::new_builtin();
    let pre_locs: HashSet<String> = pre_apps
        .iter()
        .filter(|a| !a.install_location.trim().is_empty())
        .map(|a| normalize_str_lower(&a.install_location))
        .collect();

    let mut hint_tokens: Vec<String> = Vec::new();
    if let Some(stem) = opts.installer_path.file_stem().and_then(|s| s.to_str()) {
        for tok in stem.split(|c: char| !c.is_alphanumeric()) {
            let t = tok.to_ascii_lowercase();
            if t.len() >= 3
                && !matches!(
                    t.as_str(),
                    "setup" | "install" | "installer" | "win64" | "win32" | "x64" | "x86"
                )
            {
                hint_tokens.push(t);
            }
        }
    }
    if let Some(h) = app_name_hint {
        for tok in h.split(|c: char| !c.is_alphanumeric()) {
            let t = tok.to_ascii_lowercase();
            if t.len() >= 3 {
                hint_tokens.push(t);
            }
        }
    }

    let is_candidate_dir_safe = |dir: &Path| -> bool {
        let norm_lower = normalize_path_lower(dir);
        if norm_lower.is_empty() || pre_locs.contains(&norm_lower) {
            return false;
        }
        if crate::leftovers::is_unsafe_substring_anchor(dir) {
            return false;
        }
        if crate::safety::verify_path_against_guards(dir, &blacklist, &whitelist).is_err() {
            return false;
        }
        let leaf = dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        !matches!(
            leaf.as_str(),
            "downloads"
                | "download"
                | "下载"
                | "desktop"
                | "桌面"
                | "documents"
                | "文档"
                | "pictures"
                | "music"
                | "videos"
                | "temp"
                | "tmp"
                | "work"
                | "tools"
                | "software"
                | "programs"
                | "start menu"
                | "windows"
                | "system32"
        )
    };

    let score_dir = |dir: &Path, has_exe: bool| -> i32 {
        let lower = normalize_path_lower(dir);
        let mut score = if has_exe { 50 } else { 10 };
        if lower.contains(r"\program files\")
            || lower.contains(r"\program files (x86)\")
            || lower.contains(r"\appdata\local\programs\")
            || lower.contains(r"\programdata\")
        {
            score += 40;
        }
        let leaf = dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if hint_tokens.iter().any(|t| leaf.contains(t.as_str())) {
            score += 60;
        }
        score
    };

    // 优先寻找位于标准安装根或命中安装器名称特征、且新建了 `.exe` 的安全目录。
    let mut best: Option<(i32, String)> = None;
    for ch in file_changes {
        if !ch.is_dir
            && ch.action == TraceFileAction::Created
            && ch.exists_after_trace
            && ch
                .path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
            && let Some(parent) = ch.path.parent()
            && is_candidate_dir_safe(parent)
        {
            let sc = score_dir(parent, true);
            if best.as_ref().is_none_or(|(b, _)| sc > *b) {
                best = Some((sc, parent.to_string_lossy().into_owned()));
            }
        }
    }
    if let Some((_, dir)) = best {
        return dir;
    }

    // 次优：找最匹配新建的安全目录（仅接受位于标准安装根或命中特征词的目录，绝不误认任意无关目录）。
    for ch in file_changes {
        if ch.is_dir
            && ch.action == TraceFileAction::Created
            && ch.exists_after_trace
            && is_candidate_dir_safe(&ch.path)
        {
            let sc = score_dir(&ch.path, false);
            if sc >= 50 && best.as_ref().is_none_or(|(b, _)| sc > *b) {
                best = Some((sc, ch.path.to_string_lossy().into_owned()));
            }
        }
    }
    best.map(|(_, dir)| dir).unwrap_or_default()
}

/// 将任意 `app_id`（例如含反斜杠与大括号的注册表路径）转义为无碰撞的安全文件名主干。
pub fn sanitize_app_id(app_id: &str) -> String {
    let trimmed = app_id.trim();
    let lower = trimmed.to_ascii_lowercase();
    let hash = fnv1a_32_bytes(lower.as_bytes());

    let mut clean = String::with_capacity(trimmed.len().min(64));
    let mut prev_underscore = false;
    for ch in trimmed.chars() {
        let valid = ch.is_ascii_alphanumeric() || matches!(ch, '-' | '.' | '_');
        let mapped = if valid {
            prev_underscore = false;
            ch
        } else {
            if prev_underscore {
                continue;
            }
            prev_underscore = true;
            '_'
        };
        clean.push(mapped);
        if clean.len() >= 64 {
            break;
        }
    }
    let trimmed_clean = clean.trim_matches(|c| c == '_' || c == '.');
    let stem = if trimmed_clean.is_empty() {
        "traced_app"
    } else {
        trimmed_clean
    };
    format!("{stem}__{hash:08x}")
}

fn fnv1a_32_bytes(bytes: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &b in bytes {
        hash ^= b as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// 返回默认的安装追踪持久化目录：`cache::data_dir().join("traces")`。
pub fn traces_dir() -> PathBuf {
    cache::data_dir().join("traces")
}

/// 将 [`TraceLog`] 原子保存到默认目录 `traces_dir()` 下，返回最终 `.json` 路径。
pub fn save_trace_log(log: &TraceLog) -> Result<PathBuf, TraceError> {
    save_trace_log_in(&traces_dir(), log)
}

/// 将 [`TraceLog`] 原子保存到指定目录 `dir` 下，返回最终 `.json` 路径。
pub fn save_trace_log_in(dir: &Path, log: &TraceLog) -> Result<PathBuf, TraceError> {
    fs::create_dir_all(dir)?;
    let safe = if log.safe_app_id.trim().is_empty() {
        sanitize_app_id(&log.app_id)
    } else {
        log.safe_app_id.clone()
    };
    let final_path = dir.join(format!("{safe}.json"));
    let tmp_path = dir.join(format!(".{safe}.tmp.{}", std::process::id()));

    let json = serde_json::to_vec_pretty(log)
        .map_err(|e| TraceError::Serialization(format!("序列化 TraceLog 失败：{e}")))?;
    fs::write(&tmp_path, json)?;
    if let Err(err) = fs::rename(&tmp_path, &final_path) {
        let _ = fs::remove_file(&final_path);
        fs::rename(&tmp_path, &final_path).inspect_err(|_| {
            let _ = fs::remove_file(&tmp_path);
        })?;
        let _ = err;
    }
    Ok(final_path)
}

/// 从默认 `traces_dir()` 读取与指定 [`InstalledApp`] 匹配的最新追踪档案。
pub fn load_trace_for_app(app: &InstalledApp) -> Option<TraceLog> {
    load_trace_for_app_in(&traces_dir(), app)
}

/// 从指定目录 `dir` 读取与 [`InstalledApp`] 匹配的追踪档案。
pub fn load_trace_for_app_in(dir: &Path, app: &InstalledApp) -> Option<TraceLog> {
    // 1) 直接命中 `registry_path` 文件名快速路径
    if !app.registry_path.trim().is_empty() {
        let direct = dir.join(format!("{}.json", sanitize_app_id(&app.registry_path)));
        if let Some(log) = read_trace_log_file(&direct) {
            return Some(log);
        }
    }
    if !app.trace_id.trim().is_empty() {
        let direct_trace = dir.join(format!("{}.json", app.trace_id.trim()));
        if let Some(log) = read_trace_log_file(&direct_trace) {
            return Some(log);
        }
    }

    // 2) 全量扫描目录匹配 `trace_id` / `app_id` / `uninstall_key_name` / `install_location`
    let logs = list_all_traces_in(dir).ok()?;
    find_matching_trace_for_app(&logs, app).cloned()
}

fn find_matching_trace_for_app<'a>(
    logs: &'a [TraceLog],
    app: &InstalledApp,
) -> Option<&'a TraceLog> {
    let mut best: Option<&TraceLog> = None;
    for log in logs {
        if trace_matches_app(log, app)
            && best
                .as_ref()
                .is_none_or(|b| log.finished_at_unix >= b.finished_at_unix)
        {
            best = Some(log);
        }
    }
    best
}

/// 从默认 `traces_dir()` 返回全部已追踪档案的轻量化摘要（按完成时间降序）。
pub fn list_trace_summaries() -> Result<Vec<TraceSummary>, TraceError> {
    list_trace_summaries_in(&traces_dir())
}

/// 从指定目录 `dir` 读取全部已追踪档案的轻量化摘要（按完成时间降序）。
pub fn list_trace_summaries_in(dir: &Path) -> Result<Vec<TraceSummary>, TraceError> {
    Ok(list_all_traces_with_paths_in(dir)?
        .into_iter()
        .map(|(path, log)| log.to_summary(path))
        .collect())
}

/// 基于默认 `traces_dir()` 批量为软件清单写入 `AppFlags::TRACED_INSTALL` 与 `trace_id`。
///
/// 返回本次成功匹配并标注的软件数量。
pub fn annotate_traced_apps(apps: &mut [InstalledApp]) -> usize {
    annotate_traced_apps_in(&traces_dir(), apps)
}

/// 基于指定追踪归档目录 `dir` 批量为软件清单写入 `AppFlags::TRACED_INSTALL` 与 `trace_id`。
pub fn annotate_traced_apps_in(dir: &Path, apps: &mut [InstalledApp]) -> usize {
    let Ok(logs) = list_all_traces_in(dir) else {
        return 0;
    };
    if logs.is_empty() {
        for app in apps.iter_mut() {
            app.set_traced(false, None);
        }
        return 0;
    }
    let mut count = 0usize;
    for app in apps.iter_mut() {
        if let Some(matched) = find_matching_trace_for_app(&logs, app) {
            app.set_traced(true, Some(&matched.trace_id));
            count += 1;
        } else {
            app.set_traced(false, None);
        }
    }
    count
}

/// 从默认 `traces_dir()` 返回已存在 `TraceLog` 的规范化 `app_id` 列表。
pub fn list_traced_app_ids() -> Result<Vec<String>, TraceError> {
    list_traced_app_ids_in(&traces_dir())
}

/// 从指定目录 `dir` 读取全部追踪档案中的 `app_id` 列表。
pub fn list_traced_app_ids_in(dir: &Path) -> Result<Vec<String>, TraceError> {
    let logs = list_all_traces_in(dir)?;
    Ok(logs.into_iter().map(|l| l.app_id).collect())
}

/// 读取默认 `traces_dir()` 中全部追踪档案（按完成时间降序排序）。
pub fn list_all_traces() -> Result<Vec<TraceLog>, TraceError> {
    list_all_traces_in(&traces_dir())
}

/// 读取指定目录 `dir` 中全部有效的 `*.json` 追踪档案（按完成时间降序排序）。
pub fn list_all_traces_in(dir: &Path) -> Result<Vec<TraceLog>, TraceError> {
    Ok(list_all_traces_with_paths_in(dir)?
        .into_iter()
        .map(|(_, log)| log)
        .collect())
}

fn list_all_traces_with_paths_in(dir: &Path) -> Result<Vec<(PathBuf, TraceLog)>, TraceError> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut entries = Vec::new();
    for entry in fs::read_dir(dir)? {
        let Ok(entry) = entry else {
            continue;
        };
        let path = entry.path();
        if path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("json"))
            && let Some(log) = read_trace_log_file(&path)
        {
            entries.push((path, log));
        }
    }
    entries.sort_by_key(|a| std::cmp::Reverse(a.1.finished_at_unix));
    Ok(entries)
}

/// 判断给定 [`InstalledApp`] 是否属于已知追踪记录集合（供列表「已追踪」角标与筛选使用）。
pub fn is_app_traced(app: &InstalledApp, traced_logs: &[TraceLog]) -> bool {
    traced_logs.iter().any(|log| trace_matches_app(log, app))
}

fn trace_matches_app(log: &TraceLog, app: &InstalledApp) -> bool {
    if !app.trace_id.trim().is_empty() && log.trace_id.eq_ignore_ascii_case(app.trace_id.trim()) {
        return true;
    }
    if !app.registry_path.trim().is_empty() && log.app_id.eq_ignore_ascii_case(&app.registry_path) {
        return true;
    }
    // 支持 32 位镜像视图差异或测试后缀路径：如 `\Uninstall\<key_name>` 相同且展示名或安装目录吻合
    if !app.key_name.trim().is_empty()
        && !log.uninstall_key_name.trim().is_empty()
        && log.uninstall_key_name.eq_ignore_ascii_case(&app.key_name)
    {
        if !app.name.trim().is_empty() && log.app_name.eq_ignore_ascii_case(app.name.trim()) {
            return true;
        }
        if !app.install_location.trim().is_empty()
            && normalize_str_lower(&log.install_location)
                == normalize_str_lower(&app.install_location)
        {
            return true;
        }
    }
    // 若双方都带有明确的注册表 Uninstall 键名或路径且明确冲突，禁止仅凭相同 install_location 误关联到其它软件。
    if !app.key_name.trim().is_empty()
        && !log.uninstall_key_name.trim().is_empty()
        && !log
            .uninstall_key_name
            .eq_ignore_ascii_case(app.key_name.trim())
    {
        return false;
    }
    let log_has_real_reg_id = !log.app_id.trim().is_empty()
        && !log.app_id.starts_with("installer::")
        && !log.app_id.starts_with("app::");
    if !app.registry_path.trim().is_empty()
        && log_has_real_reg_id
        && !log.app_id.eq_ignore_ascii_case(app.registry_path.trim())
    {
        return false;
    }

    let app_loc = normalize_str_lower(&app.install_location);
    let log_loc = normalize_str_lower(&log.install_location);
    !app_loc.is_empty()
        && !log_loc.is_empty()
        && app_loc == log_loc
        && !crate::leftovers::is_unsafe_substring_anchor(Path::new(&app.install_location))
}

fn read_trace_log_file(path: &Path) -> Option<TraceLog> {
    let bytes = fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn format_unix_utc_iso(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Howard Hinnant 算法：将自 1970-01-01 起的天数转换为公历 `(year, month, day)`。
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

#[allow(dead_code)]
fn _keep_c_void_unused(_: *const c_void) {}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use windows_registry::CURRENT_USER;

    use super::*;

    static NEXT_ID: AtomicU64 = AtomicU64::new(1);

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "fast_uninstall_p3_1_tracker_{tag}_{}_{}",
                std::process::id(),
                seq
            ));
            let _ = fs::create_dir_all(&p);
            Self(p)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct RegTreeGuard(String);

    impl RegTreeGuard {
        fn new(tag: &str) -> Self {
            let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            Self(format!(
                "Software\\FastUninstallerTest\\p3_1_tr_{tag}_{}_{}",
                std::process::id(),
                seq
            ))
        }
    }

    impl Drop for RegTreeGuard {
        fn drop(&mut self) {
            let _ = CURRENT_USER.remove_tree(&self.0);
        }
    }

    #[test]
    fn noise_filter_covers_required_categories_and_temp_flag() {
        let guard = TempDirGuard::new("noise");
        let own_data = guard.0.join("OwnData");
        let sim_temp = guard.0.join("UserTemp");

        let cfg = NoiseFilterConfig {
            filter_tool_data_dir: true,
            filter_temp_by_default: true,
            filter_system_and_browser_noise: true,
            tool_data_dirs: vec![own_data.clone()],
            temp_dirs: vec![sim_temp.clone()],
            exempt_prefixes: Vec::new(),
            rules: default_noise_rules(),
        };

        let samples = vec![
            (
                own_data.join("traces").join("app.json"),
                NoiseCategory::ToolOwnData,
                false,
                true,
            ),
            (
                sim_temp.join("uninst_unpack.tmp"),
                NoiseCategory::TempDirectory,
                true,
                true,
            ),
            (
                PathBuf::from(
                    r"C:\Users\Alice\AppData\Local\Google\Chrome\User Data\Default\Code Cache\js\1",
                ),
                NoiseCategory::BrowserCache,
                false,
                true,
            ),
            (
                PathBuf::from(
                    r"C:\Users\Alice\AppData\Local\Microsoft\Edge\User Data\Default\GPUCache\data_0",
                ),
                NoiseCategory::BrowserCache,
                false,
                true,
            ),
            (
                PathBuf::from(
                    r"C:\Users\Alice\AppData\Roaming\Mozilla\Firefox\Profiles\xyz.default\cache2\entries\a",
                ),
                NoiseCategory::BrowserCache,
                false,
                true,
            ),
            (
                PathBuf::from(r"C:\Windows\Prefetch\SETUP.EXE-12AB34CD.pf"),
                NoiseCategory::WindowsPrefetch,
                false,
                true,
            ),
            (
                PathBuf::from(r"C:\Windows\SoftwareDistribution\Download\update.cab"),
                NoiseCategory::WindowsUpdate,
                false,
                true,
            ),
            (
                PathBuf::from(r"D:\System Volume Information\tracking.log"),
                NoiseCategory::SystemVolume,
                false,
                true,
            ),
            (
                PathBuf::from(r"C:\$Recycle.Bin\S-1-5-21\file.bin"),
                NoiseCategory::SystemVolume,
                false,
                true,
            ),
            (
                PathBuf::from(r"C:\ProgramData\TraceLogs\boot_01.etl"),
                NoiseCategory::EtlTelemetry,
                false,
                true,
            ),
            (
                PathBuf::from(r"C:\ProgramData\Microsoft\Windows Defender\Scans\mpcache"),
                NoiseCategory::Defender,
                false,
                true,
            ),
            (
                PathBuf::from(r"C:\Users\Alice\AppData\Local\Microsoft\OneDrive\logs\sync.log"),
                NoiseCategory::OneDrive,
                false,
                true,
            ),
            (
                PathBuf::from(
                    r"C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb",
                ),
                NoiseCategory::WindowsSearch,
                false,
                true,
            ),
        ];

        for (path, expected_cat, expected_temp, expected_filtered) in samples {
            let res = classify_path_noise(&path, &cfg)
                .unwrap_or_else(|| panic!("应命中噪音过滤规则：{}", path.display()));
            assert_eq!(
                res.category,
                expected_cat,
                "路径分类不一致：{}",
                path.display()
            );
            assert_eq!(
                res.is_temp,
                expected_temp,
                "临时标记不一致：{}",
                path.display()
            );
            assert_eq!(
                res.filtered,
                expected_filtered,
                "过滤标志不一致：{}",
                path.display()
            );
        }

        // 正常应用目录不应被误过滤（包含 EdgeWebView 等系统组件目录应放行到 SafetyEngine 裁决）
        assert!(
            classify_path_noise(
                Path::new(r"C:\Program Files\MyVendor\CoolApp\app.exe"),
                &cfg
            )
            .is_none()
        );
        assert!(
            classify_path_noise(
                Path::new(
                    r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\msedgewebview2.exe"
                ),
                &cfg
            )
            .is_none()
        );

        // 验证当关闭 `filter_temp_by_default` 时，临时目录仍标记 `is_temp = true` 且 `filtered = false`
        let mut keep_temp_cfg = cfg.clone();
        keep_temp_cfg.filter_temp_by_default = false;
        let temp_keep = classify_path_noise(&sim_temp.join("setup.log"), &keep_temp_cfg)
            .expect("关闭默认过滤后仍应识别 temp 规则");
        assert!(temp_keep.is_temp);
        assert!(!temp_keep.filtered);
    }

    #[test]
    fn sha256_and_sanitize_app_id_and_persistence_work_in_isolated_temp_dir() {
        let guard = TempDirGuard::new("persist");
        let sample_bin = guard.0.join("demo_setup.exe");
        fs::write(&sample_bin, b"abc").expect("write sample");

        // SHA-256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
        let digest = compute_file_sha256(&sample_bin).expect("compute sha256");
        assert_eq!(
            digest,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        let id_x64 = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{11111111-2222-3333-4444-555555555555}";
        let safe_id = sanitize_app_id(id_x64);
        assert!(!safe_id.contains('\\'));
        assert!(!safe_id.contains(':'));

        let traces_root = guard.0.join("traces");
        let log = TraceLog {
            schema_version: TRACE_LOG_SCHEMA_VERSION,
            trace_id: "tr_100".to_owned(),
            app_id: id_x64.to_owned(),
            safe_app_id: safe_id.clone(),
            app_name: "Demo Player".to_owned(),
            publisher: "Acme".to_owned(),
            version: "1.2.3".to_owned(),
            install_location: r"C:\Program Files\Acme\Demo Player".to_owned(),
            uninstall_key_name: "{11111111-2222-3333-4444-555555555555}".to_owned(),
            started_at_unix: 1_700_000_000,
            finished_at_unix: 1_700_000_042,
            started_at_iso: format_unix_utc_iso(1_700_000_000),
            finished_at_iso: format_unix_utc_iso(1_700_000_042),
            installer_path: sample_bin,
            installer_args: "/S".to_owned(),
            installer_size_bytes: 3,
            installer_sha256: Some(digest),
            installer_exit_code: Some(0),
            peak_processes: 2,
            elapsed_ms: 4200,
            integrity: TraceIntegrity::Complete,
            integrity_notes: Vec::new(),
            volume_statuses: Vec::new(),
            file_changes: Vec::new(),
            filtered_noise_count: 5,
            unresolved_deleted_count: 0,
            reg_changes: Vec::new(),
        };

        let saved_path = save_trace_log_in(&traces_root, &log).expect("save trace log");
        assert!(saved_path.exists());

        let app = InstalledApp {
            key_name: "{11111111-2222-3333-4444-555555555555}".to_owned(),
            registry_path: id_x64.to_owned(),
            name: "Demo Player".to_owned(),
            install_location: r"C:\Program Files\Acme\Demo Player".to_owned(),
            ..Default::default()
        };

        let loaded = load_trace_for_app_in(&traces_root, &app).expect("load trace for app");
        assert_eq!(loaded.trace_id, "tr_100");
        assert_eq!(loaded.app_name, "Demo Player");

        let ids = list_traced_app_ids_in(&traces_root).expect("list traced ids");
        assert_eq!(ids, vec![id_x64.to_owned()]);
        assert!(is_app_traced(&app, &[loaded]));
    }

    #[test]
    fn start_and_finish_trace_isolated_simulation_captures_uninstall_id_and_filters_noise() {
        let dir_guard = TempDirGuard::new("e2e_sim");
        let reg_guard = RegTreeGuard::new("e2e_sim");

        let fake_installer = dir_guard.0.join("CoolEditorSetup.exe");
        fs::write(&fake_installer, b"fake-pe-installer").expect("write installer");

        let sim_pf = dir_guard.0.join("SimProgramFiles");
        let sim_own_data = dir_guard.0.join("ToolOwnData");
        let sim_temp = dir_guard.0.join("SimTemp");
        fs::create_dir_all(&sim_pf).expect("mkdir sim_pf");
        fs::create_dir_all(&sim_own_data).expect("mkdir sim_own_data");
        fs::create_dir_all(&sim_temp).expect("mkdir sim_temp");

        let traces_out = sim_own_data.join("traces");
        let mut noise_cfg = NoiseFilterConfig {
            filter_tool_data_dir: true,
            filter_temp_by_default: true,
            filter_system_and_browser_noise: true,
            tool_data_dirs: vec![sim_own_data.clone()],
            temp_dirs: vec![sim_temp.clone()],
            exempt_prefixes: vec![sim_pf.clone()],
            rules: default_noise_rules(),
        };
        noise_cfg.push_custom_rule(
            "custom.ignore_pdb",
            NoiseMatcher::Extension(".pdb".to_owned()),
            false,
            "自定义过滤调试符号",
        );

        let opts = TraceOptions {
            installer_path: fake_installer.clone(),
            installer_args: "/SILENT".to_owned(),
            working_dir: None,
            app_name_hint: Some("Cool Editor".to_owned()),
            timeout: None,
            cancel: None,
            allow_elevation_via_worker: false,
            wait_msi_idle_ms: 0,
            max_usn_records_per_volume: 1000,
            enable_usn: false,
            enable_dir_watcher: false,
            registry_config: RegistrySnapshotConfig::isolated_test(&reg_guard.0),
            dir_fallback_config: DirSnapshotConfig {
                roots: Some(vec![sim_pf.clone(), sim_temp.clone(), sim_own_data.clone()]),
                max_entries_per_root: 1000,
            },
            noise_filter: noise_cfg,
            traces_dir_override: Some(traces_out.clone()),
            enrich_from_system_apps: false,
        };

        let session = start_trace(opts, None).expect("start_trace");

        // 模拟安装器活动：
        // 1) 写入应用自身目录与程序、顺带 VC++ 运行库
        let app_dir = sim_pf.join("CoolVendor").join("CoolEditor");
        fs::create_dir_all(&app_dir).expect("mkdir app");
        fs::write(app_dir.join("CoolEditor.exe"), b"MZ-app").expect("write exe");
        fs::write(app_dir.join("vcruntime140.dll"), b"MZ-vcredist").expect("write dll");
        fs::write(app_dir.join("debug.pdb"), b"pdb").expect("write pdb");
        // 2) 写入应被噪音过滤器拦截的临时/自身/ETL 文件
        fs::write(sim_temp.join("installer_tmp.dat"), b"tmp").expect("write tmp");
        fs::write(sim_pf.join("trace_noise.etl"), b"etl").expect("write etl");
        // 3) 写入隔离注册表中的 Uninstall 键与 Run 值
        let uninstall_path = format!(
            "{}\\HKLM64\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\CoolEditor",
            reg_guard.0
        );
        let uninst = CURRENT_USER.create(&uninstall_path).expect("create uninst");
        uninst
            .set_string("DisplayName", "Cool Editor Pro")
            .expect("DisplayName");
        uninst
            .set_string("Publisher", "CoolVendor")
            .expect("Publisher");
        uninst
            .set_string("DisplayVersion", "3.0.1")
            .expect("DisplayVersion");
        uninst
            .set_string("InstallLocation", app_dir.to_string_lossy())
            .expect("InstallLocation");

        let log = finish_trace(session, None, None).expect("finish_trace");

        assert_eq!(log.integrity, TraceIntegrity::PartialUnsupported);
        assert_eq!(log.app_name, "Cool Editor Pro");
        assert_eq!(log.publisher, "CoolVendor");
        assert_eq!(log.version, "3.0.1");
        assert_eq!(log.uninstall_key_name, "CoolEditor");
        assert!(log.installer_sha256.is_some());
        assert!(log.filtered_noise_count >= 3, "应至少过滤 tmp/etl/pdb 噪音");
        assert!(
            log.file_changes
                .iter()
                .any(|f| f.path.ends_with("CoolEditor.exe")),
            "应保留新建应用主程序"
        );
        assert!(
            log.file_changes
                .iter()
                .any(|f| f.path.ends_with("vcruntime140.dll")),
            "共享运行库文件应进入 TraceLog 并交由 SafetyEngine 裁决，不由噪音过滤吞掉"
        );
        assert!(
            !log.file_changes
                .iter()
                .any(|f| f.file_name == "installer_tmp.dat"
                    || f.file_name == "trace_noise.etl"
                    || f.file_name == "debug.pdb"),
            "被噪音规则过滤的条目不应出现在 file_changes 中"
        );
        assert!(
            traces_out
                .join(format!("{}.json", log.safe_app_id))
                .exists()
        );
    }

    #[test]
    fn read_directory_changes_watcher_captures_deep_nested_files_during_trace() {
        let dir = TempDirGuard::new("deep_watch");
        let reg_guard = RegTreeGuard::new("deep_watch");

        let sim_root = dir.0.join("sim_root");
        let traces_out = dir.0.join("traces");
        fs::create_dir_all(&sim_root).expect("mkdir sim_root");
        let fake_installer = dir.0.join("setup_deep.exe");
        fs::write(&fake_installer, b"MZ-deep").expect("write installer");

        let opts = TraceOptions {
            installer_path: fake_installer,
            installer_args: String::new(),
            working_dir: None,
            app_name_hint: Some("DeepWatchApp".to_owned()),
            timeout: None,
            cancel: None,
            allow_elevation_via_worker: false,
            wait_msi_idle_ms: 0,
            max_usn_records_per_volume: 1000,
            enable_usn: false,
            enable_dir_watcher: true,
            registry_config: RegistrySnapshotConfig::isolated_test(&reg_guard.0),
            dir_fallback_config: DirSnapshotConfig {
                roots: Some(vec![sim_root.clone()]),
                max_entries_per_root: 1000,
            },
            noise_filter: NoiseFilterConfig {
                exempt_prefixes: vec![sim_root.clone()],
                rules: default_noise_rules(),
                ..Default::default()
            },
            traces_dir_override: Some(traces_out),
            enrich_from_system_apps: false,
        };

        let session = start_trace(opts, None).expect("start_trace");

        // 写入超过两级深度的嵌套文件（仅靠两级 DirSnapshot 无法直接扫出，需由 ReadDirectoryChangesW 实时捕获）
        let deep_dir = sim_root
            .join("Vendor")
            .join("Suite")
            .join("Modules")
            .join("v2")
            .join("bin");
        fs::create_dir_all(&deep_dir).expect("mkdir deep");
        let deep_file = deep_dir.join("plugin_host.dll");
        fs::write(&deep_file, b"MZ-deep-plugin").expect("write deep file");
        std::thread::sleep(std::time::Duration::from_millis(120));

        let log = finish_trace(session, None, None).expect("finish_trace");
        let found = log
            .file_changes
            .iter()
            .find(|f| f.path == deep_file)
            .expect("ReadDirectoryChangesW 应捕获 5 级深嵌套子目录文件");
        assert_eq!(found.action, TraceFileAction::Created);
        assert!(found.exists_after_trace);
        assert_eq!(found.source, TraceChangeSource::DirectoryWatcher);
    }

    #[test]
    fn worker_ipc_usn_success_and_access_denied_fallback_to_dir_watcher() {
        use crate::ipc::pipe::{NamedPipeServer, PipeStream};
        use crate::ipc::protocol::{
            IpcUsnFileEvent, IpcUsnFileId, IpcVolumeUsnCursor, IpcVolumeUsnDelta,
            IpcVolumeUsnState, PROTOCOL_VERSION, Request, RequestEnvelope, Response,
            ResponseEnvelope, UserContext, read_frame, write_frame,
        };

        let dir = TempDirGuard::new("worker_usn_ipc");
        let reg_guard = RegTreeGuard::new("worker_usn_ipc");
        let sim_root = dir.0.join("ProgramFilesMock");
        let traces_out = dir.0.join("traces");
        fs::create_dir_all(&sim_root).expect("mkdir sim_root");
        let fake_installer = dir.0.join("setup_worker_ipc.exe");
        fs::write(&fake_installer, b"MZ-worker").expect("write installer");
        let user_ctx = UserContext::capture_current().unwrap_or_default();
        let drive = extract_drive_prefix(&std::env::temp_dir());

        // 1) 场景 A：Worker IPC 成功返回 USN 游标与 USN 增量文件记录
        let pipe_name_a = format!(
            r"\\.\pipe\FastUninstallerTest_usn_ok_{}_{}",
            std::process::id(),
            TRACE_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let mut server_a =
            NamedPipeServer::create(&pipe_name_a, &user_ctx.user_sid).expect("create pipe a");
        let drive_a = drive.clone();
        let server_thread_a = std::thread::spawn(move || {
            let mut pipe = server_a
                .accept(None, Duration::from_secs(5))
                .expect("accept a");
            let req1: RequestEnvelope = read_frame(&mut pipe).expect("read QueryUsnCursors");
            assert!(matches!(req1.payload, Request::QueryUsnCursors));
            write_frame(
                &mut pipe,
                &ResponseEnvelope {
                    version: PROTOCOL_VERSION,
                    id: req1.id,
                    payload: Response::UsnCursorsResult {
                        volumes: vec![IpcVolumeUsnCursor {
                            drive: drive_a.clone(),
                            filesystem: "NTFS".to_owned(),
                            state: IpcVolumeUsnState::Active,
                            journal_id: 777,
                            first_usn: 0,
                            next_usn: 100,
                            note: String::new(),
                        }],
                    },
                },
            )
            .expect("write cursors a");

            let req2: RequestEnvelope = read_frame(&mut pipe).expect("read ReadUsnDelta");
            assert!(matches!(req2.payload, Request::ReadUsnDelta { .. }));
            let simulated_path = std::env::temp_dir().join("MockUsnApp").join("mock_usn.exe");
            write_frame(
                &mut pipe,
                &ResponseEnvelope {
                    version: PROTOCOL_VERSION,
                    id: req2.id,
                    payload: Response::UsnDeltaResult {
                        volumes: vec![IpcVolumeUsnDelta {
                            drive: drive_a,
                            filesystem: "NTFS".to_owned(),
                            state: IpcVolumeUsnState::Active,
                            raw_records_read: 1,
                            end_usn: 200,
                            truncated: false,
                            note: String::new(),
                            events: vec![IpcUsnFileEvent {
                                path: Some(simulated_path.display().to_string()),
                                file_name: "mock_usn.exe".to_owned(),
                                file_ref: IpcUsnFileId::Id64(42),
                                parent_ref: IpcUsnFileId::Id64(1),
                                is_dir: false,
                                created: true,
                                modified: false,
                                deleted: false,
                                reason_mask: 0x0000_0100,
                            }],
                        }],
                    },
                },
            )
            .expect("write delta a");

            let req3: RequestEnvelope = read_frame(&mut pipe).expect("read Shutdown a");
            assert_eq!(req3.payload, Request::Shutdown);
            write_frame(
                &mut pipe,
                &ResponseEnvelope {
                    version: PROTOCOL_VERSION,
                    id: req3.id,
                    payload: Response::Ack,
                },
            )
            .expect("write ack a");
        });

        let client_pipe_a =
            PipeStream::connect(&pipe_name_a, Duration::from_secs(5)).expect("connect pipe a");
        let worker_client = ElevatedClient::new();
        worker_client.install_test_session(client_pipe_a);

        let opts_a = TraceOptions {
            installer_path: fake_installer.clone(),
            installer_args: String::new(),
            working_dir: None,
            app_name_hint: Some("WorkerUsnApp".to_owned()),
            timeout: None,
            cancel: None,
            allow_elevation_via_worker: true,
            wait_msi_idle_ms: 0,
            max_usn_records_per_volume: 1000,
            enable_usn: true,
            enable_dir_watcher: false,
            registry_config: RegistrySnapshotConfig::isolated_test(&reg_guard.0),
            dir_fallback_config: DirSnapshotConfig {
                roots: Some(vec![sim_root.clone()]),
                max_entries_per_root: 1000,
            },
            noise_filter: NoiseFilterConfig {
                exempt_prefixes: vec![std::env::temp_dir()],
                rules: Vec::new(),
                ..Default::default()
            },
            traces_dir_override: Some(traces_out.clone()),
            enrich_from_system_apps: false,
        };
        let session_a = start_trace(opts_a, Some(&worker_client)).expect("start_trace worker");
        let log_a =
            finish_trace(session_a, None, Some(&worker_client)).expect("finish_trace worker");
        worker_client.shutdown().expect("shutdown a");
        server_thread_a.join().expect("join mock worker a");

        assert_eq!(log_a.integrity, TraceIntegrity::Complete);
        let usn_ev = log_a
            .file_changes
            .iter()
            .find(|f| f.file_name == "mock_usn.exe")
            .expect("应保留 Worker IPC 返回的 USN 事件");
        assert_eq!(usn_ev.source, TraceChangeSource::UsnJournal);

        // 2) 场景 B：Worker IPC 返回 AccessDenied 时，自动降级为 Degraded + ReadDirectoryChangesW/快照捕获
        let pipe_name_b = format!(
            r"\\.\pipe\FastUninstallerTest_usn_denied_{}_{}",
            std::process::id(),
            TRACE_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let mut server_b =
            NamedPipeServer::create(&pipe_name_b, &user_ctx.user_sid).expect("create pipe b");
        let drive_b = drive;
        let server_thread_b = std::thread::spawn(move || {
            let mut pipe = server_b
                .accept(None, Duration::from_secs(5))
                .expect("accept b");
            let req1: RequestEnvelope = read_frame(&mut pipe).expect("read QueryUsnCursors b");
            write_frame(
                &mut pipe,
                &ResponseEnvelope {
                    version: PROTOCOL_VERSION,
                    id: req1.id,
                    payload: Response::UsnCursorsResult {
                        volumes: vec![IpcVolumeUsnCursor {
                            drive: drive_b,
                            filesystem: "NTFS".to_owned(),
                            state: IpcVolumeUsnState::AccessDenied,
                            journal_id: 0,
                            first_usn: 0,
                            next_usn: 0,
                            note: "拒绝访问（测试模拟非提权）".to_owned(),
                        }],
                    },
                },
            )
            .expect("write cursors b");

            let req2: RequestEnvelope = read_frame(&mut pipe).expect("read Shutdown b");
            assert_eq!(req2.payload, Request::Shutdown);
            write_frame(
                &mut pipe,
                &ResponseEnvelope {
                    version: PROTOCOL_VERSION,
                    id: req2.id,
                    payload: Response::Ack,
                },
            )
            .expect("write ack b");
        });

        let client_pipe_b =
            PipeStream::connect(&pipe_name_b, Duration::from_secs(5)).expect("connect pipe b");
        let worker_client_b = ElevatedClient::new();
        worker_client_b.install_test_session(client_pipe_b);

        let opts_b = TraceOptions {
            installer_path: fake_installer,
            installer_args: String::new(),
            working_dir: None,
            app_name_hint: Some("FallbackWatchApp".to_owned()),
            timeout: None,
            cancel: None,
            allow_elevation_via_worker: true,
            wait_msi_idle_ms: 0,
            max_usn_records_per_volume: 1000,
            enable_usn: true,
            enable_dir_watcher: true,
            registry_config: RegistrySnapshotConfig::isolated_test(&reg_guard.0),
            dir_fallback_config: DirSnapshotConfig {
                roots: Some(vec![sim_root.clone()]),
                max_entries_per_root: 1000,
            },
            noise_filter: NoiseFilterConfig {
                exempt_prefixes: vec![sim_root.clone()],
                rules: Vec::new(),
                ..Default::default()
            },
            traces_dir_override: Some(traces_out),
            enrich_from_system_apps: false,
        };
        let session_b = start_trace(opts_b, Some(&worker_client_b)).expect("start_trace b");
        let nested_dir = sim_root.join("FallbackApp").join("sub1").join("sub2");
        fs::create_dir_all(&nested_dir).expect("mkdir nested");
        let fallback_file = nested_dir.join("captured_by_watcher.bin");
        fs::write(&fallback_file, b"fallback-data").expect("write fallback file");
        std::thread::sleep(std::time::Duration::from_millis(120));

        let log_b = finish_trace(session_b, None, Some(&worker_client_b)).expect("finish_trace b");
        worker_client_b.shutdown().expect("shutdown b");
        server_thread_b.join().expect("join mock worker b");

        assert_eq!(log_b.integrity, TraceIntegrity::Degraded);
        assert!(
            log_b.file_changes.iter().any(|f| f.path == fallback_file),
            "USN 拒绝访问时必须自动降级由 ReadDirectoryChangesW/目录快照捕获嵌套新增文件"
        );
    }

    #[test]
    fn list_trace_summaries_and_annotate_traced_apps_set_flags_and_trace_id() {
        let dir = TempDirGuard::new("annotate_apps");
        let reg_guard = RegTreeGuard::new("annotate_apps");
        let sim_pf = dir.0.join("ProgramFiles");
        let traces_out = dir.0.join("traces");
        fs::create_dir_all(&sim_pf).expect("mkdir pf");
        let fake_installer = dir.0.join("setup_annotate.exe");
        fs::write(&fake_installer, b"MZ-ann").expect("write installer");

        let opts = TraceOptions {
            installer_path: fake_installer,
            installer_args: String::new(),
            working_dir: None,
            app_name_hint: Some("Annotated App".to_owned()),
            timeout: None,
            cancel: None,
            allow_elevation_via_worker: false,
            wait_msi_idle_ms: 0,
            max_usn_records_per_volume: 1000,
            enable_usn: false,
            enable_dir_watcher: false,
            registry_config: RegistrySnapshotConfig::isolated_test(&reg_guard.0),
            dir_fallback_config: DirSnapshotConfig {
                roots: Some(vec![sim_pf.clone()]),
                max_entries_per_root: 100,
            },
            noise_filter: NoiseFilterConfig::default(),
            traces_dir_override: Some(traces_out.clone()),
            enrich_from_system_apps: false,
        };

        let session = start_trace(opts, None).expect("start");
        let app_dir = sim_pf.join("AnnotatedApp");
        fs::create_dir_all(&app_dir).expect("mkdir app");
        let uninstall_path = format!(
            "{}\\HKLM64\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\AnnotatedAppKey",
            reg_guard.0
        );
        let uninst = CURRENT_USER.create(&uninstall_path).expect("create uninst");
        uninst.set_string("DisplayName", "Annotated App").unwrap();
        uninst
            .set_string("InstallLocation", app_dir.to_string_lossy())
            .unwrap();

        let log = finish_trace(session, None, None).expect("finish");
        let summaries = list_trace_summaries_in(&traces_out).expect("summaries");
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].trace_id, log.trace_id);

        let mut apps = vec![
            InstalledApp {
                name: "Annotated App".to_owned(),
                key_name: "AnnotatedAppKey".to_owned(),
                registry_path: log.app_id.clone(),
                install_location: app_dir.to_string_lossy().into_owned(),
                ..Default::default()
            },
            InstalledApp {
                name: "Unrelated App".to_owned(),
                key_name: "UnrelatedKey".to_owned(),
                registry_path: r"HKLM64\...\UnrelatedKey".to_owned(),
                ..Default::default()
            },
        ];

        let matched = annotate_traced_apps_in(&traces_out, &mut apps);
        assert_eq!(matched, 1);
        assert!(apps[0].is_traced());
        assert_eq!(apps[0].trace_id, log.trace_id);
        assert!(!apps[1].is_traced());
        assert!(apps[1].trace_id.is_empty());
    }
}
