//! 残留扫描引擎（只读 dry-run，不执行任何删除或修改）。
//!
//! 给定一个 [`InstalledApp`] 与扫描上下文 [`ScanContext`]，本模块并行扫描：
//! - [`files`]：热点目录（`AppData`、`ProgramData`、`Program Files`、`Common Files`、`Temp` 等）及 `InstallLocation`
//! - [`shortcuts`]：桌面、开始菜单 `Programs`、快速启动栏与任务栏固定项中的 `.lnk` / `.url`
//! - [`registry`]：`HKCU` / `HKLM`（64 与 32 位视图）下的软件键、自有 `Uninstall` 键、`App Paths`、`Run` / `RunOnce`
//!
//! 输出的 [`LeftoverItem`] 默认将 `confidence` 与 `data_nature` 设为 `Unknown`，
//! 留待后续安全引擎（P1-4）做路径前缀树排他校验与个人数据分级。

pub(crate) mod com_util;
#[cfg(debug_assertions)]
pub mod debug_fixtures;
pub mod env_path;
pub mod files;
pub mod firewall;
pub mod mft;
pub mod registry;
pub mod services;
pub mod shortcuts;
pub mod tasks;

#[cfg(debug_assertions)]
pub use debug_fixtures::{
    DebugTestObjectsReport, cleanup_debug_test_objects, create_debug_test_objects,
    default_debug_fixture_dir,
};
pub use env_path::EnvPathTarget;
pub use mft::{
    CompactMftIndex, DEFAULT_MAX_PATH_DEPTH, EverythingDiagnosticStatus, MAX_MFT_INDEX_ENTRIES,
    MftEntry, MftError, MftIncrementalStats, MftLeftoverScanOutput, MftMemoryBreakdown,
    MftPathMatch, MftRefreshReport, MftSessionIndex, MftSessionSummary, VolumeMftMeta,
    VolumeMftStatus, check_everything_cli_available, classify_volume_for_mft,
    mft_matches_to_leftover_items, search_mft_leftovers, search_mft_leftovers_and_evaluate,
    search_mft_leftovers_via_worker_or_local, search_mft_leftovers_with_terms,
    worker_exec_mft_build_or_refresh, worker_exec_mft_discover_portable_dirs,
    worker_exec_mft_query_leftovers, worker_exec_mft_release,
};
pub use registry::{packed_guid_to_standard, standard_guid_to_packed};
pub use services::{ParsedServiceImage, parse_service_image_path};
pub use shortcuts::{ResolvedShortcutInfo, resolve_lnk_info, resolve_lnk_target};

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use thiserror::Error;
use windows::Win32::Foundation::{HANDLE, MAX_PATH};
use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows::Win32::Storage::FileSystem::GetFullPathNameW;
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::UI::Shell::{
    FOLDERID_CommonPrograms, FOLDERID_ProgramData, FOLDERID_ProgramFiles,
    FOLDERID_ProgramFilesCommon, FOLDERID_ProgramFilesCommonX64, FOLDERID_ProgramFilesCommonX86,
    FOLDERID_ProgramFilesX64, FOLDERID_ProgramFilesX86, FOLDERID_Programs, FOLDERID_PublicDesktop,
    KF_FLAG_DEFAULT, SHGetKnownFolderPath,
};
use windows::core::{GUID, HSTRING, PWSTR};

use crate::ipc::protocol::{RegistryHive, RegistryView, UserContext};
use crate::model::{
    Confidence, DataNature, Evidence, InstalledApp, LeftoverItem, LeftoverKind, LeftoverLocation,
};
use crate::quarantine::reg_hive::{
    check_reg_key_exists, check_reg_value_exists, read_reg_value_string_lossy,
};
use crate::safety::path_guard::normalize_path as safety_normalize_path;
use crate::safety::{CoreWhitelist, KnownFoldersBlacklist, detect_mixed_install_dir};
use crate::trace::{
    RegistryChangeAction, TraceFileAction, TraceLog, load_trace_for_app, load_trace_for_app_in,
};
use crate::uninstall::{expand_env, split_command};

/// 通用停用词表（全小写）：不得作为独立匹配词，也不得作为仅凭名称命中的目录/键名。
pub const COMMON_STOPWORDS: &[&str] = &[
    "microsoft",
    "windows",
    "win32",
    "win64",
    "wow6432node",
    "common",
    "common files",
    "update",
    "updater",
    "updates",
    "setup",
    "install",
    "installer",
    "uninstall",
    "uninstaller",
    "program",
    "programs",
    "program files",
    "program data",
    "programdata",
    "appdata",
    "local",
    "locallow",
    "roaming",
    "temp",
    "tmp",
    "data",
    "software",
    "application",
    "applications",
    "app",
    "apps",
    "tool",
    "tools",
    "file",
    "files",
    "client",
    "server",
    "service",
    "services",
    "system",
    "systems",
    "user",
    "users",
    "public",
    "default",
    "desktop",
    "documents",
    "downloads",
    "start menu",
    "startup",
    "bin",
    "lib",
    "libs",
    "src",
    "cache",
    "caches",
    "log",
    "logs",
    "config",
    "configs",
    "settings",
    "backup",
    "backups",
    "runtime",
    "redistributable",
    "redist",
    "package",
    "packages",
    "package cache",
    "driver",
    "drivers",
    "shared",
    "helper",
    "core",
    "base",
    "main",
    "current",
    "version",
    "release",
    "stable",
    "beta",
    "alpha",
    "x64",
    "x86",
    "amd64",
    "arm64",
    "win",
    "64-bit",
    "32-bit",
    "64bit",
    "32bit",
    "edition",
    "standard",
    "professional",
    "enterprise",
    "community",
    "home",
    "free",
    "pro",
    "inc",
    "ltd",
    "corp",
    "corporation",
    "llc",
    "gmbh",
    "company",
    "limited",
    "group",
    "holdings",
    "technologies",
    "technology",
    "international",
    "studio",
    "browser",
    "reader",
    "editor",
    "player",
    "office",
    "security",
    "antivirus",
    "viewer",
    "manager",
    "cleaner",
    "launcher",
    "engine",
    "微软",
    "系统",
    "更新",
    "安装",
    "卸载",
    "程序",
    "软件",
    "应用",
    "工具",
    "文件",
    "数据",
    "客户端",
    "服务端",
    "视频",
    "音乐",
    "会议",
    "网盘",
    "云盘",
    "输入法",
    "浏览器",
    "播放器",
    "安全",
    "助手",
    "管家",
    "词典",
    "邮箱",
    "服务",
    "目录",
    "公共",
    "默认",
    "桌面",
    "文档",
    "下载",
    "缓存",
    "日志",
    "配置",
    "设置",
    "有限公司",
    "股份有限公司",
    "科技有限公司",
    "科技",
    "网络",
    "信息",
];

/// 通用卸载器或系统宿主可执行文件名（全小写），不作为软件特征 `exe_names`。
const GENERIC_EXE_NAMES: &[&str] = &[
    "uninstall.exe",
    "uninstaller.exe",
    "uninst.exe",
    "uninst000.exe",
    "remove.exe",
    "setup.exe",
    "install.exe",
    "installer.exe",
    "update.exe",
    "updater.exe",
    "maintenancetool.exe",
    "helper.exe",
    "crashreporter.exe",
    "bootstrapper.exe",
    "arpproducticon.exe",
    "msiexec.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "sdbinst.exe",
    "explorer.exe",
    "control.exe",
    "conhost.exe",
    "svchost.exe",
    "taskkill.exe",
    "net.exe",
    "sc.exe",
    "schtasks.exe",
    "reg.exe",
    "wmic.exe",
];

/// 残留扫描相关错误类型。
#[derive(Debug, Error)]
pub enum LeftoverError {
    /// 采集当前桌面用户上下文失败。
    #[error("采集当前用户上下文失败：{0}")]
    UserContext(String),

    /// 调用 Win32 目录枚举或 COM 接口失败。
    #[error("Windows 扫描调用失败（{context}）：{message}")]
    Win32 {
        /// 发生错误的调用上下文描述。
        context: &'static str,
        /// 详细错误消息。
        message: String,
    },
}

/// 从 [`InstalledApp`] 衍生出的匹配词集合与规范化安装目录。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MatchTerms {
    /// 从 `DisplayName` 清洗并衍生出的软件名称词。
    pub app_terms: Vec<String>,
    /// 从 `Publisher` 去除公司后缀后得到的发布者名称词。
    pub publisher_terms: Vec<String>,
    /// 从 `UninstallString` / `QuietUninstallString` / `DisplayIcon` 提取的主程序 `.exe` 文件名。
    pub exe_names: Vec<String>,
    /// 从 `InstallLocation` 提取的末级目录名（过滤通用目录名与停用词）。
    pub install_dir_names: Vec<String>,
    /// 规范化后的安装目录路径（若 `InstallLocation` 非空且有效）。
    pub normalized_install_location: Option<PathBuf>,
}

impl MatchTerms {
    /// 判断是否未提取出任何有效的匹配条件。
    pub fn is_empty(&self) -> bool {
        self.app_terms.is_empty()
            && self.publisher_terms.is_empty()
            && self.exe_names.is_empty()
            && self.install_dir_names.is_empty()
            && self.normalized_install_location.is_none()
    }
}

/// 快捷方式扫描目录配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShortcutSearchDir {
    /// 待扫描的快捷方式根目录路径。
    pub path: PathBuf,
    /// 是否递归遍历子目录（例如开始菜单 `Programs`）。
    pub recursive: bool,
    /// 最大递归深度（`1` 表示仅扫描当前目录第一层）。
    pub max_depth: usize,
}

impl ShortcutSearchDir {
    /// 构造仅扫描首层的快捷方式目录配置。
    pub fn shallow(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            recursive: false,
            max_depth: 1,
        }
    }

    /// 构造递归扫描（限制最大深度）的快捷方式目录配置。
    pub fn recursive(path: impl Into<PathBuf>, max_depth: usize) -> Self {
        Self {
            path: path.into(),
            recursive: true,
            max_depth: max_depth.max(1),
        }
    }
}

/// 注册表扫描根路径覆盖项（主要用于单测将扫描完全隔离在 `HKCU\Software\FastUninstallerTest\<id>` 下）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryRootOverride {
    /// 结果归属的注册表根键标识（`HKCU` 或 `HKLM`）。
    pub hive: RegistryHive,
    /// 结果归属的注册表视图标识。
    pub view: RegistryView,
    /// 实际执行只读打开操作时使用的物理根键（单测中可统一设为 `RegistryHive::Hkcu`）。
    pub physical_hive: RegistryHive,
    /// `Software\<Publisher>\<App>` 与 `Software\<App>` 的基准路径。
    pub software_base: String,
    /// `Uninstall` 子键所在的基准路径。
    pub uninstall_base: String,
    /// `App Paths` 所在的基准路径。
    pub app_paths_base: String,
    /// `Run` 与 `RunOnce` 键路径列表。
    pub run_bases: Vec<String>,
}

/// 扩展注册表（文件关联、右键菜单、COM、MSI、SharedDLLs、MUI/兼容缓存）扫描根路径覆盖项。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtendedRegistryOverride {
    /// 逻辑归属根键标识（`HKCU` 或 `HKLM`）。
    pub hive: RegistryHive,
    /// 逻辑归属视图标识。
    pub view: RegistryView,
    /// 物理访问根键（单测统一设 `RegistryHive::Hkcu`）。
    pub physical_hive: RegistryHive,
    /// `Classes` 根路径列表（含 `SOFTWARE\Classes`、`SOFTWARE\Classes\WOW6432Node` 等）。
    pub classes_bases: Vec<String>,
    /// `Explorer\FileExts` 键路径。
    pub file_exts_base: Option<String>,
    /// `RegisteredApplications` 键路径。
    pub registered_apps_base: Option<String>,
    /// `SharedDLLs` 键路径。
    pub shared_dlls_base: Option<String>,
    /// `MUICache` 键路径列表。
    pub mui_cache_bases: Vec<String>,
    /// `AppCompatFlags` 缓存键路径列表（`Compatibility Assistant\Store`、`Layers`）。
    pub app_compat_bases: Vec<String>,
    /// MSI `Installer` 根路径列表（例如 `SOFTWARE\Classes\Installer` 或 `SOFTWARE\Microsoft\Installer`）。
    pub msi_classes_installer_bases: Vec<String>,
    /// MSI `CurrentVersion\Installer\UserData` 根路径。
    pub msi_userdata_base: Option<String>,
    /// MSI `CurrentVersion\Installer\Folders` 键路径。
    pub msi_folders_base: Option<String>,
}

/// 残留扫描所需的目录、权限与全量软件上下文。
#[derive(Debug, Clone, Default)]
pub struct ScanContext {
    /// 当前桌面用户上下文（SID 与核心 Known Folders）。
    pub user_ctx: UserContext,
    /// 当前用户 Roaming `AppData` 路径。
    pub roaming_appdata: Option<PathBuf>,
    /// 当前用户 `LocalAppData` 路径。
    pub local_appdata: Option<PathBuf>,
    /// 当前用户 `LocalAppData\Low` 路径。
    pub local_appdata_low: Option<PathBuf>,
    /// 系统公共 `%ProgramData%` 路径。
    pub program_data: Option<PathBuf>,
    /// 64 位 `Program Files` 路径。
    pub program_files: Option<PathBuf>,
    /// 32 位 `Program Files (x86)` 路径。
    pub program_files_x86: Option<PathBuf>,
    /// 64 位 `Common Files` 路径。
    pub common_files: Option<PathBuf>,
    /// 32 位 `Common Files (x86)` 路径。
    pub common_files_x86: Option<PathBuf>,
    /// 当前用户 `%Temp%` 目录路径。
    pub temp_dir: Option<PathBuf>,
    /// 当前用户主目录 `%UserProfile%`（仅用于点号配置目录 `.config\<app>` / `.<app>`）。
    pub user_profile: Option<PathBuf>,
    /// 待扫描快捷方式目录列表（桌面、开始菜单 `Programs`、Quick Launch、TaskBar 固定项）。
    pub shortcut_dirs: Vec<ShortcutSearchDir>,
    /// 注册表根路径覆盖（`None` 时扫描系统真实 `HKCU`/`HKLM`；`Some` 时仅扫描覆盖列表）。
    pub registry_roots_override: Option<Vec<RegistryRootOverride>>,
    /// 扩展注册表扫描路径覆盖（单测隔离专用；`None` 且 `registry_roots_override` 为 `None` 时扫系统真实路径）。
    pub extended_registry_override: Option<Vec<ExtendedRegistryOverride>>,
    /// 是否扫描系统级对象（Windows 服务、计划任务、防火墙规则、`PATH` 环境变量及全局扩展注册表）。
    pub scan_system_objects: bool,
    /// MSI 原卸载器是否已执行完毕（仅在此后或 `Uninstall\{GUID}` 已失效时扫描 MSI Installer 残留）。
    pub msi_uninstaller_finished: bool,
    /// 当前进程是否已获得管理员提权令牌。
    pub is_elevated: bool,
    /// 机器上当前已安装的全部软件清单（供后续 P1-4 安全排他校验使用）。
    pub installed_apps: Vec<InstalledApp>,
    /// 可选显式注入的 Install & Trace 安装追踪日志（优先级高于磁盘读取）。
    pub trace_log: Option<TraceLog>,
    /// 可选追踪档案存储目录覆盖（单测隔离用，`None` 时读取 `cache::data_dir()/traces`）。
    pub traces_dir_override: Option<PathBuf>,
    /// 当 `trace_log` 为 `None` 时是否从磁盘索引读取追踪档案（生产默认 `true`，`empty_for_test` 为 `false`）。
    pub load_persisted_trace: bool,
}

impl ScanContext {
    /// 采集当前系统环境与当前用户目录，构建完整的扫描上下文。
    pub fn capture_current(installed_apps: Vec<InstalledApp>) -> Result<Self, LeftoverError> {
        let user_ctx = UserContext::capture_current()
            .map_err(|e| LeftoverError::UserContext(e.to_string()))?;
        Ok(Self::from_user_context(user_ctx, installed_apps))
    }

    /// 根据显式传入的 [`UserContext`] 构建默认系统扫描上下文（为提权 Worker 场景预留）。
    pub fn from_user_context(user_ctx: UserContext, installed_apps: Vec<InstalledApp>) -> Self {
        let roaming_appdata = non_empty_path(&user_ctx.appdata);
        let local_appdata = non_empty_path(&user_ctx.local_appdata);
        let local_appdata_low = non_empty_path(&user_ctx.local_appdata_low);
        let user_profile = non_empty_path(&user_ctx.user_profile);

        let program_data =
            known_folder_opt(&FOLDERID_ProgramData).or_else(|| env_path_opt("ProgramData"));
        let program_files = known_folder_opt(&FOLDERID_ProgramFilesX64)
            .or_else(|| known_folder_opt(&FOLDERID_ProgramFiles))
            .or_else(|| env_path_opt("ProgramW6432"))
            .or_else(|| env_path_opt("ProgramFiles"));
        let program_files_x86 = known_folder_opt(&FOLDERID_ProgramFilesX86)
            .or_else(|| env_path_opt("ProgramFiles(x86)"));
        let common_files = known_folder_opt(&FOLDERID_ProgramFilesCommonX64)
            .or_else(|| known_folder_opt(&FOLDERID_ProgramFilesCommon))
            .or_else(|| env_path_opt("CommonProgramW6432"))
            .or_else(|| env_path_opt("CommonProgramFiles"));
        let common_files_x86 = known_folder_opt(&FOLDERID_ProgramFilesCommonX86)
            .or_else(|| env_path_opt("CommonProgramFiles(x86)"));

        let temp_dir = local_appdata
            .as_ref()
            .map(|p| p.join("Temp"))
            .filter(|p| p.is_dir())
            .or_else(|| Some(std::env::temp_dir()));

        let mut shortcut_dirs = Vec::new();
        if let Some(desktop) = non_empty_path(&user_ctx.desktop) {
            shortcut_dirs.push(ShortcutSearchDir::shallow(desktop));
        }
        if let Some(pub_desktop) = known_folder_opt(&FOLDERID_PublicDesktop) {
            shortcut_dirs.push(ShortcutSearchDir::shallow(pub_desktop));
        }
        if let Some(user_programs) = known_folder_opt(&FOLDERID_Programs)
            .or_else(|| non_empty_path(&user_ctx.start_menu).map(|p| p.join("Programs")))
        {
            shortcut_dirs.push(ShortcutSearchDir::recursive(user_programs, 8));
        }
        if let Some(common_programs) = known_folder_opt(&FOLDERID_CommonPrograms) {
            shortcut_dirs.push(ShortcutSearchDir::recursive(common_programs, 8));
        }
        if let Some(roaming) = &roaming_appdata {
            let quick_launch = roaming
                .join("Microsoft")
                .join("Internet Explorer")
                .join("Quick Launch");
            shortcut_dirs.push(ShortcutSearchDir::shallow(&quick_launch));
            shortcut_dirs.push(ShortcutSearchDir::shallow(
                quick_launch.join("User Pinned").join("TaskBar"),
            ));
        }

        Self {
            user_ctx,
            roaming_appdata,
            local_appdata,
            local_appdata_low,
            program_data,
            program_files,
            program_files_x86,
            common_files,
            common_files_x86,
            temp_dir,
            user_profile,
            shortcut_dirs,
            registry_roots_override: None,
            extended_registry_override: None,
            scan_system_objects: true,
            msi_uninstaller_finished: false,
            is_elevated: is_current_process_elevated(),
            installed_apps,
            trace_log: None,
            traces_dir_override: None,
            load_persisted_trace: true,
        }
    }

    /// 创建全空扫描上下文（单元测试专用，确保只扫描显式注入的临时目录与测试注册表键）。
    pub fn empty_for_test() -> Self {
        Self {
            registry_roots_override: Some(Vec::new()),
            extended_registry_override: Some(Vec::new()),
            scan_system_objects: false,
            msi_uninstaller_finished: false,
            load_persisted_trace: false,
            ..Default::default()
        }
    }
}

/// 一次残留预览扫描的汇总报告。
#[derive(Debug, Clone)]
pub struct ScanReport {
    /// 去重合并后的全部候选残留项目（`confidence` 与 `data_nature` 均为 `Unknown`）。
    pub items: Vec<LeftoverItem>,
    /// 本次残留扫描总耗时（文件 + 快捷方式 + 注册表 + 去重）。
    pub elapsed: Duration,
    /// 文件系统热点目录并行扫描耗时。
    pub file_scan_elapsed: Duration,
    /// 扫描过程中被跳过或受限的原因记录（如权限不足、无有效匹配词等）。
    pub skipped_reasons: Vec<String>,
}

/// 执行只读残留扫描（文件系统 + 快捷方式 + 注册表），返回去重后的 [`ScanReport`]。
///
/// 本函数严格只读，绝不执行任何文件删除、移动或注册表修改。
pub fn scan_leftovers(app: &InstalledApp, ctx: &ScanContext) -> ScanReport {
    let total_start = Instant::now();
    let terms = match_terms(app);
    let traced_res = collect_traced_leftovers(app, ctx);

    if terms.is_empty() && app.key_name.trim().is_empty() {
        if traced_res.is_empty() {
            return ScanReport {
                items: Vec::new(),
                elapsed: total_start.elapsed(),
                file_scan_elapsed: Duration::ZERO,
                skipped_reasons: vec!["未能从软件元数据提取有效匹配词，已跳过扫描".to_owned()],
            };
        }
        return ScanReport {
            items: deduplicate_items(traced_res),
            elapsed: total_start.elapsed(),
            file_scan_elapsed: Duration::ZERO,
            skipped_reasons: Vec::new(),
        };
    }

    let (file_res, (shortcut_res, (reg_res, (svc_res, (task_res, (fw_res, env_res)))))) =
        rayon::join(
            || files::scan_files(app, &terms, ctx),
            || {
                rayon::join(
                    || shortcuts::scan_shortcuts(app, &terms, ctx),
                    || {
                        rayon::join(
                            || registry::scan_registry(app, &terms, ctx),
                            || {
                                rayon::join(
                                    || services::scan_services(app, &terms, ctx),
                                    || {
                                        rayon::join(
                                            || tasks::scan_tasks(app, &terms, ctx),
                                            || {
                                                rayon::join(
                                                    || firewall::scan_firewall(app, &terms, ctx),
                                                    || env_path::scan_env_path(app, &terms, ctx),
                                                )
                                            },
                                        )
                                    },
                                )
                            },
                        )
                    },
                )
            },
        );

    let mut skipped_reasons = Vec::new();
    skipped_reasons.extend(file_res.skipped_reasons);
    skipped_reasons.extend(shortcut_res.skipped_reasons);
    skipped_reasons.extend(reg_res.skipped_reasons);
    skipped_reasons.extend(svc_res.skipped_reasons);
    skipped_reasons.extend(task_res.skipped_reasons);
    skipped_reasons.extend(fw_res.skipped_reasons);
    skipped_reasons.extend(env_res.skipped_reasons);

    let total_cap = file_res.items.len()
        + shortcut_res.items.len()
        + reg_res.items.len()
        + svc_res.items.len()
        + task_res.items.len()
        + fw_res.items.len()
        + env_res.items.len()
        + traced_res.len();
    let mut all_items = Vec::with_capacity(total_cap);
    // 将 TraceLog 来源项置于最前，并在去重时确保 TracedInstall 占据首位证据。
    all_items.extend(traced_res);
    all_items.extend(file_res.items);
    all_items.extend(shortcut_res.items);
    all_items.extend(reg_res.items);
    all_items.extend(svc_res.items);
    all_items.extend(task_res.items);
    all_items.extend(fw_res.items);
    all_items.extend(env_res.items);

    let items = deduplicate_items(all_items);

    ScanReport {
        items,
        elapsed: total_start.elapsed(),
        file_scan_elapsed: file_res.elapsed,
        skipped_reasons,
    }
}

/// 从 [`InstalledApp`] 的显示名称、发布者、安装目录与卸载命令/图标提取匹配特征词。
pub fn match_terms(app: &InstalledApp) -> MatchTerms {
    let normalized_install_location = normalize_path(&app.install_location);
    let publisher_terms = extract_publisher_terms(&app.publisher);

    let mut app_terms = Vec::new();
    let raw_name = app.name.trim();
    if !raw_name.is_empty() {
        let cleaned = clean_display_name(raw_name);
        push_unique_valid_term(&mut app_terms, &cleaned);

        // 若程序名以发布者前缀开头（例如 "Mozilla Firefox" / "Microsoft Edge"），补充剥离前缀后的短名称。
        for pub_term in &publisher_terms {
            if let Some(stripped) = strip_leading_vendor_prefix(&cleaned, pub_term) {
                push_unique_valid_term(&mut app_terms, stripped);
            }
        }
        if let Some(stripped) = strip_leading_vendor_prefix(&cleaned, "Microsoft") {
            push_unique_valid_term(&mut app_terms, stripped);
        }
    }

    let mut install_dir_names = Vec::new();
    if let Some(ref install_dir) = normalized_install_location {
        extract_install_dir_names(install_dir, &mut install_dir_names);
    }

    let mut exe_names = Vec::new();
    extract_exe_from_command(&app.uninstall_string, &mut exe_names);
    extract_exe_from_command(&app.quiet_uninstall_string, &mut exe_names);
    extract_exe_from_icon(&app.display_icon, &mut exe_names);

    MatchTerms {
        app_terms,
        publisher_terms,
        exe_names,
        install_dir_names,
        normalized_install_location,
    }
}

/// 根据类型与规范化位置生成稳定的候选残留项 ID，并构造默认状态（`Unknown`）的 [`LeftoverItem`]。
pub(crate) fn make_leftover_item(
    kind: LeftoverKind,
    location: LeftoverLocation,
    size_bytes: u64,
    evidence: Vec<Evidence>,
) -> LeftoverItem {
    let id = build_stable_item_id(kind, &location);
    LeftoverItem {
        id,
        kind,
        location,
        size_bytes,
        evidence,
        confidence: Confidence::Unknown,
        data_nature: DataNature::Unknown,
    }
}

fn build_stable_item_id(kind: LeftoverKind, location: &LeftoverLocation) -> String {
    let prefix = match kind {
        LeftoverKind::File => "file",
        LeftoverKind::Dir => "dir",
        LeftoverKind::RegKey => "regk",
        LeftoverKind::RegValue => "regv",
        LeftoverKind::Shortcut => "lnk",
        LeftoverKind::Service => "svc",
        LeftoverKind::ScheduledTask => "task",
        LeftoverKind::FirewallRule => "fw",
        LeftoverKind::EnvPathSegment => "envp",
        LeftoverKind::SharedDllDecrement => "sdll",
        LeftoverKind::FileAssoc => "fass",
        LeftoverKind::ContextMenu => "ctxm",
        LeftoverKind::ComObject => "com",
        LeftoverKind::MsiResidue => "msi",
        LeftoverKind::MuiAndCompat => "mui",
    };
    let dedup_key = location_dedup_key(location);
    let hash = fnv1a_128(format!("{prefix}:{dedup_key}").as_bytes());
    format!("{prefix}_{hash:016x}")
}

fn fnv1a_128(bytes: &[u8]) -> u128 {
    const OFFSET_BASIS: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    const PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;
    let mut hash = OFFSET_BASIS;
    for &b in bytes {
        hash ^= b as u128;
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

fn location_dedup_key(location: &LeftoverLocation) -> String {
    match location {
        LeftoverLocation::Path(p) => {
            let norm = normalize_path_buf(p);
            format!("path:{}", norm.to_string_lossy().to_lowercase())
        }
        LeftoverLocation::Registry {
            hive,
            view,
            key_path,
            value_name,
        } => {
            let h = match hive {
                RegistryHive::Hklm => "hklm",
                RegistryHive::Hkcu => "hkcu",
            };
            let v = match view {
                RegistryView::Native64 => "64",
                RegistryView::Wow6432 => "32",
                RegistryView::Default => "def",
            };
            let k = key_path.trim().trim_matches('\\').to_lowercase();
            match value_name {
                Some(val) => format!("reg:{h}:{v}:{k}::{}", val.to_lowercase()),
                None => format!("reg:{h}:{v}:{k}"),
            }
        }
        LeftoverLocation::Service { name, .. } => {
            format!("svc:{}", name.trim().to_lowercase())
        }
        LeftoverLocation::ScheduledTask { task_path, .. } => {
            format!("task:{}", task_path.trim().to_lowercase())
        }
        LeftoverLocation::FirewallRule {
            name,
            direction,
            application_name,
            protocol,
            ..
        } => format!(
            "fw:{}::{}::{}::{:?}",
            name.trim().to_lowercase(),
            direction.trim().to_lowercase(),
            application_name.trim().to_lowercase(),
            protocol
        ),
        LeftoverLocation::EnvPathSegment {
            hive,
            key_path,
            value_name,
            segment,
        } => {
            let h = match hive {
                RegistryHive::Hklm => "hklm",
                RegistryHive::Hkcu => "hkcu",
            };
            format!(
                "envp:{h}:{}::{}::{}",
                key_path.trim().trim_matches('\\').to_lowercase(),
                value_name.trim().to_lowercase(),
                segment.trim().to_lowercase()
            )
        }
        LeftoverLocation::SharedDllRef {
            hive,
            view,
            key_path,
            value_name,
            ..
        } => {
            let h = match hive {
                RegistryHive::Hklm => "hklm",
                RegistryHive::Hkcu => "hkcu",
            };
            let v = match view {
                RegistryView::Native64 => "64",
                RegistryView::Wow6432 => "32",
                RegistryView::Default => "def",
            };
            format!(
                "sdll:{h}:{v}:{}::{}",
                key_path.trim().trim_matches('\\').to_lowercase(),
                value_name.trim().to_lowercase()
            )
        }
    }
}

fn deduplicate_items(items: Vec<LeftoverItem>) -> Vec<LeftoverItem> {
    let mut map: HashMap<String, usize> = HashMap::with_capacity(items.len());
    let mut out: Vec<LeftoverItem> = Vec::with_capacity(items.len());

    for item in items {
        let key = location_dedup_key(&item.location);
        if let Some(&idx) = map.get(&key) {
            let existing = &mut out[idx];
            if item.kind == LeftoverKind::Shortcut && existing.kind == LeftoverKind::File {
                existing.kind = LeftoverKind::Shortcut;
            } else if matches!(existing.kind, LeftoverKind::RegKey | LeftoverKind::RegValue)
                && !matches!(item.kind, LeftoverKind::RegKey | LeftoverKind::RegValue)
            {
                existing.kind = item.kind;
            }
            existing.size_bytes = existing.size_bytes.max(item.size_bytes);
            for ev in item.evidence {
                if !existing.evidence.contains(&ev) {
                    if matches!(ev, Evidence::TracedInstall { .. }) {
                        existing.evidence.insert(0, ev);
                    } else {
                        existing.evidence.push(ev);
                    }
                }
            }
            existing.id = build_stable_item_id(existing.kind, &existing.location);
        } else {
            let idx = out.len();
            map.insert(key, idx);
            out.push(item);
        }
    }

    out.sort_by(|a, b| {
        let ka = kind_sort_order(a.kind);
        let kb = kind_sort_order(b.kind);
        ka.cmp(&kb).then_with(|| {
            a.location
                .display_path()
                .to_lowercase()
                .cmp(&b.location.display_path().to_lowercase())
        })
    });

    out
}

fn kind_sort_order(kind: LeftoverKind) -> u8 {
    match kind {
        LeftoverKind::Dir => 0,
        LeftoverKind::File => 1,
        LeftoverKind::Shortcut => 2,
        LeftoverKind::Service => 3,
        LeftoverKind::ScheduledTask => 4,
        LeftoverKind::FirewallRule => 5,
        LeftoverKind::EnvPathSegment => 6,
        LeftoverKind::RegKey => 7,
        LeftoverKind::RegValue => 8,
        LeftoverKind::SharedDllDecrement => 9,
        LeftoverKind::FileAssoc => 10,
        LeftoverKind::ContextMenu => 11,
        LeftoverKind::ComObject => 12,
        LeftoverKind::MsiResidue => 13,
        LeftoverKind::MuiAndCompat => 14,
    }
}

/// 匹配名称（目录名、文件名或注册表子键名）的命中结果。
#[derive(Debug, Default)]
pub(crate) struct NameMatchHit {
    pub app_term: Option<String>,
    pub exe_name: Option<String>,
    pub publisher_term: Option<String>,
}

/// 将单个目录名或键名与 [`MatchTerms`] 比对（内部已拦截停用词与过短名称）。
pub(crate) fn match_name_against_terms(candidate: &str, terms: &MatchTerms) -> NameMatchHit {
    let trimmed = candidate.trim();
    if trimmed.is_empty() || is_stopword_or_too_short(trimmed) {
        return NameMatchHit::default();
    }

    let mut hit = NameMatchHit::default();

    for term in &terms.app_terms {
        if term_matches_name(trimmed, term) {
            hit.app_term = Some(term.clone());
            break;
        }
    }

    if hit.app_term.is_none() {
        for dir_term in &terms.install_dir_names {
            if term_matches_name(trimmed, dir_term) {
                hit.app_term = Some(dir_term.clone());
                break;
            }
        }
    }

    for exe in &terms.exe_names {
        let stem = Path::new(exe)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(exe);
        if is_valid_match_term(stem) && term_matches_name(trimmed, stem) {
            hit.exe_name = Some(exe.clone());
            break;
        }
    }

    for pub_term in &terms.publisher_terms {
        if publisher_matches_name(trimmed, pub_term) {
            hit.publisher_term = Some(pub_term.clone());
            break;
        }
    }

    hit
}

pub(crate) fn term_matches_name(candidate: &str, term: &str) -> bool {
    let cand = candidate.trim();
    let term = term.trim();
    if cand.is_empty() || term.is_empty() {
        return false;
    }

    let cand_lower = cand.to_lowercase();
    let term_lower = term.to_lowercase();

    if cand_lower == term_lower {
        return true;
    }

    let cand_nosep = strip_separators(&cand_lower);
    let term_nosep = strip_separators(&term_lower);
    if (term_nosep.chars().count() >= 3 || count_cjk(&term_nosep) >= 2) && cand_nosep == term_nosep
    {
        return true;
    }

    // 边界感知前缀匹配（如 "Python" -> "Python312" / "Python 3.12" / "7-Zip 23.01"）。
    // 2 字中文短词（如“微信”“腾讯”）要求后续出现分隔符或数字边界，避免无边界前缀误吞无关词。
    if let Some(rest) = cand_lower.strip_prefix(&term_lower)
        && let Some(next_ch) = rest.chars().next()
        && (matches!(next_ch, ' ' | '-' | '_' | '.' | '(' | '（')
            || next_ch.is_ascii_digit()
            || (count_cjk(&term_lower) >= 3 && is_cjk(next_ch)))
    {
        return true;
    }

    // 反向域名或包名段精确匹配（例如 "org.mozilla.firefox" 中段 "firefox"）。
    if term_lower.chars().count() >= 4 || count_cjk(&term_lower) >= 2 {
        for seg in cand_lower.split(['.', ' ', '-', '_']) {
            if seg == term_lower {
                return true;
            }
        }
    }

    false
}

pub(crate) fn publisher_matches_name(candidate: &str, publisher_term: &str) -> bool {
    let cand_lower = candidate.trim().to_lowercase();
    let pub_lower = publisher_term.trim().to_lowercase();
    if cand_lower.is_empty() || pub_lower.is_empty() {
        return false;
    }
    if cand_lower == pub_lower {
        return true;
    }
    let cand_nosep = strip_separators(&cand_lower);
    let pub_nosep = strip_separators(&pub_lower);
    (pub_nosep.chars().count() >= 3 || count_cjk(&pub_nosep) >= 2) && cand_nosep == pub_nosep
}

/// 规范化路径（展开环境变量、去除引号与 `\\?\` 前缀、折叠 `.`/`..`、去掉非根末尾 `\`）。
pub(crate) fn normalize_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim().trim_matches('"').trim();
    if trimmed.is_empty() {
        return None;
    }
    let expanded = expand_env(trimmed);
    let expanded = expanded.trim().trim_matches('"').trim();
    if expanded.is_empty() {
        return None;
    }
    Some(normalize_path_buf(Path::new(expanded)))
}

pub(crate) fn normalize_path_buf(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy().replace('/', "\\");
    let stripped = if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(local) = raw.strip_prefix(r"\\?\") {
        local.to_owned()
    } else {
        raw
    };

    let resolved = if looks_absolute_win_path(&stripped) {
        full_path_name(&stripped).unwrap_or(stripped)
    } else {
        stripped
    };

    let trimmed = trim_trailing_backslash(&resolved);
    PathBuf::from(trimmed)
}

pub(crate) fn paths_equal(a: &Path, b: &Path) -> bool {
    let an = normalize_path_buf(a).to_string_lossy().to_lowercase();
    let bn = normalize_path_buf(b).to_string_lossy().to_lowercase();
    !an.is_empty() && an == bn
}

pub(crate) fn is_path_equal_or_under(candidate: &Path, base: &Path) -> bool {
    let cand = normalize_path_buf(candidate)
        .to_string_lossy()
        .to_lowercase();
    let base_s = normalize_path_buf(base).to_string_lossy().to_lowercase();
    if cand.is_empty() || base_s.is_empty() {
        return false;
    }
    if cand == base_s {
        return true;
    }
    if let Some(rest) = cand.strip_prefix(&base_s) {
        base_s.ends_with('\\') || rest.starts_with('\\')
    } else {
        false
    }
}

/// 判断任意命令/配置文本在展开环境变量后是否引用了安装目录（带路径边界校验，拒绝裸盘符与系统根目录）。
pub(crate) fn text_references_dir(raw_text: &str, install_dir: &Path) -> bool {
    let expanded = expand_env(raw_text.trim());
    if expanded.is_empty() {
        return false;
    }
    let norm_dir = normalize_path_buf(install_dir);
    if is_unsafe_substring_anchor(&norm_dir) {
        return false;
    }

    let haystack = expanded.replace('/', "\\").to_lowercase();
    let needle = norm_dir.to_string_lossy().to_lowercase();
    if needle.len() < 4 {
        return false;
    }

    let hay_bytes = haystack.as_bytes();
    let mut search_from = 0usize;
    while let Some(rel) = haystack[search_from..].find(&needle) {
        let start = search_from + rel;
        let end = start + needle.len();
        let before_ok = start == 0
            || matches!(
                hay_bytes[start - 1],
                b' ' | b'\t' | b'"' | b'\'' | b'=' | b';' | b',' | b'(' | b'['
            );
        let after_ok = end == hay_bytes.len()
            || matches!(
                hay_bytes[end],
                b'\\' | b'"' | b'\'' | b' ' | b'\t' | b';' | b',' | b')' | b']'
            );
        if before_ok && after_ok {
            return true;
        }
        search_from = start + needle.len();
    }

    false
}

/// 防止将盘符根（如 `C:\`）或顶层系统/用户公共目录作为字符串引用锚点或递归算体积目标。
pub(crate) fn is_unsafe_substring_anchor(path: &Path) -> bool {
    let s = path.to_string_lossy().to_lowercase();
    let trimmed = s.trim_end_matches('\\');
    // 盘符根（如 C:）或单段路径
    if trimmed.len() <= 2 || !trimmed.contains('\\') {
        return true;
    }
    let lower_no_drive = trimmed.split_once('\\').map(|(_, rest)| rest).unwrap_or("");
    if matches!(
        lower_no_drive,
        "windows"
            | "windows\\system32"
            | "windows\\syswow64"
            | "program files"
            | "program files (x86)"
            | "programdata"
            | "users"
            | "program files\\common files"
            | "program files (x86)\\common files"
    ) {
        return true;
    }

    // 保护 `Users\<name>` 与 `Users\<name>\AppData\*` / `Desktop` / `Documents` / `Downloads` 本身
    let parts: Vec<&str> = lower_no_drive.split('\\').collect();
    if parts.first() == Some(&"users") {
        if parts.len() <= 2 {
            return true;
        }
        if parts.len() == 3
            && matches!(
                parts[2],
                "appdata" | "desktop" | "documents" | "downloads" | "pictures" | "music" | "videos"
            )
        {
            return true;
        }
        if parts.len() == 4
            && parts[2] == "appdata"
            && matches!(parts[3], "roaming" | "local" | "locallow")
        {
            return true;
        }
        if parts.len() == 5
            && parts[2] == "appdata"
            && parts[3] == "local"
            && matches!(parts[4], "programs" | "temp")
        {
            return true;
        }
    }

    false
}

fn looks_absolute_win_path(s: &str) -> bool {
    let bytes = s.as_bytes();
    let has_drive =
        bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\';
    has_drive || s.starts_with(r"\\")
}

fn trim_trailing_backslash(s: &str) -> &str {
    let bytes = s.as_bytes();
    if bytes.len() == 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        return s;
    }
    let trimmed = s.trim_end_matches('\\');
    if trimmed.len() == 2 && bytes.get(1) == Some(&b':') {
        // 避免把 `C:\` 截成 `C:`
        &s[..3]
    } else if trimmed.is_empty() {
        s
    } else {
        trimmed
    }
}

fn full_path_name(raw: &str) -> Option<String> {
    let wide = HSTRING::from(raw);
    let mut buf = vec![0u16; MAX_PATH as usize * 2];
    // SAFETY: `wide` 为有效的以 `\0` 结尾宽字符串，`buf` 为可写缓冲区。
    let len = unsafe { GetFullPathNameW(&wide, Some(&mut buf), None) };
    if len == 0 {
        return None;
    }
    if (len as usize) > buf.len() {
        buf.resize(len as usize, 0);
        // SAFETY: 按首次返回值扩容后的缓冲区足够容纳完整路径。
        let len2 = unsafe { GetFullPathNameW(&wide, Some(&mut buf), None) };
        if len2 == 0 || (len2 as usize) >= buf.len() {
            return None;
        }
        return Some(String::from_utf16_lossy(&buf[..len2 as usize]));
    }
    Some(String::from_utf16_lossy(&buf[..len as usize]))
}

/// 生成供 `FindFirstFileExW` 使用的 `\\?\...\*` 长路径通配模式。
pub(crate) fn to_find_pattern(dir: &Path) -> HSTRING {
    let norm = normalize_path_buf(dir);
    let s = norm.to_string_lossy();
    let prefixed = if s.starts_with(r"\\?\") {
        s.into_owned()
    } else if let Some(unc) = s.strip_prefix(r"\\") {
        format!(r"\\?\UNC\{unc}")
    } else if looks_absolute_win_path(&s) {
        format!(r"\\?\{s}")
    } else {
        s.into_owned()
    };
    let joined = if prefixed.ends_with('\\') {
        format!("{prefixed}*")
    } else {
        format!(r"{prefixed}\*")
    };
    HSTRING::from(joined.as_str())
}

pub(crate) fn clean_display_name(raw: &str) -> String {
    let mut s = remove_metadata_parens(raw.trim());

    loop {
        s = s
            .trim()
            .trim_end_matches(['-', '_', ',', ';', ':', '/'])
            .trim()
            .to_owned();
        if s.is_empty() {
            break;
        }

        // 处理形如 "AppName-x64" 或 "AppName_zh-CN" 的连字符后缀
        let mut stripped_hyphen_suffix = false;
        for suffix in [
            "-x64", "_x64", "-x86", "_x86", "-amd64", "_amd64", "-arm64", "_arm64", "-64bit",
            "_64bit", "-32bit", "_32bit", "-zh-cn", "_zh-cn", "-en-us", "_en-us",
        ] {
            if let Some(prefix) = strip_ascii_suffix_ci(&s, suffix)
                && !prefix.is_empty()
            {
                s = prefix.to_owned();
                stripped_hyphen_suffix = true;
                break;
            }
        }
        if stripped_hyphen_suffix {
            continue;
        }

        let Some((head, tail)) = rsplit_once_whitespace(&s) else {
            break;
        };
        if is_version_or_arch_or_lang_token(tail) {
            s = head.to_owned();
            continue;
        }
        break;
    }

    collapse_whitespace(&s)
}

fn remove_metadata_parens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        let ch = chars[i];
        let close = match ch {
            '(' => Some(')'),
            '[' => Some(']'),
            '（' => Some('）'),
            _ => None,
        };
        if let Some(close_ch) = close
            && let Some(rel_end) = chars[i + 1..].iter().position(|&c| c == close_ch)
        {
            let inner: String = chars[i + 1..i + 1 + rel_end].iter().collect();
            if is_metadata_paren_group(&inner) {
                if !out.ends_with(' ') && i + 1 + rel_end + 1 < chars.len() {
                    out.push(' ');
                }
                i += rel_end + 2;
                continue;
            }
        }
        out.push(ch);
        i += 1;
    }

    collapse_whitespace(&out)
}

fn is_metadata_paren_group(inner: &str) -> bool {
    let tokens: Vec<&str> = inner
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '/' | '|'))
        .map(|t| t.trim())
        .filter(|t| !t.is_empty())
        .collect();
    if tokens.is_empty() {
        return true;
    }
    tokens.iter().all(|t| is_version_or_arch_or_lang_token(t))
}

fn is_version_or_arch_or_lang_token(token: &str) -> bool {
    let t = token
        .trim_matches(['-', '_', ',', ';', ':', '.'])
        .to_ascii_lowercase();
    if t.is_empty() {
        return true;
    }
    if matches!(
        t.as_str(),
        "x64"
            | "x86"
            | "x86_64"
            | "amd64"
            | "arm64"
            | "aarch64"
            | "win64"
            | "win32"
            | "64-bit"
            | "32-bit"
            | "64bit"
            | "32bit"
            | "64位"
            | "32位"
            | "bit"
            | "zh-cn"
            | "zh-tw"
            | "zh-hk"
            | "en-us"
            | "en-gb"
            | "ja-jp"
            | "ko-kr"
            | "fr-fr"
            | "de-de"
            | "es-es"
            | "ru-ru"
            | "pt-br"
            | "it-it"
            | "multilingual"
            | "user"
            | "system"
            | "machine"
            | "msi"
            | "portable"
            | "edition"
            | "ver"
            | "version"
            | "build"
            | "lts"
    ) {
        return true;
    }

    looks_like_version_token(&t)
}

pub(crate) fn looks_like_version_token(token: &str) -> bool {
    let s = token.strip_prefix('v').unwrap_or(token);
    if s.is_empty() {
        return false;
    }
    // 例如 `23.01`、`3.12.1`、`2.1`、`14.40.33810`、`2.47.0.windows.1`
    if s.contains('.') {
        let mut parts = s.split('.');
        let first_ok = parts
            .next()
            .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
        let second_ok = parts
            .next()
            .is_some_and(|p| !p.is_empty() && p.bytes().next().is_some_and(|b| b.is_ascii_digit()));
        if first_ok && second_ok {
            return true;
        }
    }
    // 明确带 `v` 前缀的版本号，如 `v2`、`v18`；或 `r12` / `sp1`
    if token.starts_with('v') && s.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if let Some(rest) = token.strip_prefix("sp").or_else(|| token.strip_prefix('r'))
        && !rest.is_empty()
        && rest.bytes().all(|b| b.is_ascii_digit())
    {
        return true;
    }
    false
}

fn extract_publisher_terms(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    let mut base = strip_company_legal_suffixes(trimmed);
    base = strip_all_parens(&base);
    base = strip_company_legal_suffixes(&base);
    let base = collapse_whitespace(&base);

    let short = strip_business_descriptors(&base);

    let mut out = Vec::new();
    // 优先放入更简洁的品牌词（如 "Tencent"），再保留完整清洗词（如 "Tencent Technology"）。
    push_unique_valid_term(&mut out, &short);
    push_unique_valid_term(&mut out, &base);
    out
}

fn strip_company_legal_suffixes(input: &str) -> String {
    const EN_SUFFIXES: &[&str] = &[
        "co., ltd.",
        "co.,ltd.",
        "co. ltd.",
        "co.ltd.",
        "co., ltd",
        "co. ltd",
        "co ltd",
        "company limited",
        "company ltd.",
        "company ltd",
        "pty. ltd.",
        "pty ltd",
        "pte. ltd.",
        "pte ltd",
        "incorporated",
        "corporation",
        "limited",
        "inc.",
        "inc",
        "ltd.",
        "ltd",
        "corp.",
        "corp",
        "l.l.c.",
        "llc",
        "llp",
        "gmbh",
        "s.a.",
        "s.r.l.",
        "b.v.",
        "n.v.",
        "k.k.",
        "ag",
        "co.",
        "company",
    ];
    const CN_SUFFIXES: &[&str] = &[
        "信息技术股份有限公司",
        "网络科技有限公司",
        "信息科技有限公司",
        "软件科技有限公司",
        "软件股份有限公司",
        "科技有限公司",
        "股份有限公司",
        "有限责任公司",
        "信息技术有限公司",
        "软件有限公司",
        "网络有限公司",
        "科技集团",
        "有限公司",
        "集团",
    ];

    let mut s = input.trim().to_owned();
    loop {
        s = s
            .trim()
            .trim_end_matches([',', ';', '-', '，', '。'])
            .trim()
            .to_owned();
        let mut changed = false;

        for suf in CN_SUFFIXES {
            if let Some(prefix) = s.strip_suffix(suf)
                && !prefix.is_empty()
            {
                s = prefix.to_owned();
                changed = true;
                break;
            }
        }
        if changed {
            continue;
        }

        for suf in EN_SUFFIXES {
            if let Some(prefix) = strip_ascii_suffix_ci(&s, suf)
                && !prefix.is_empty()
            {
                let boundary_ok = prefix
                    .chars()
                    .last()
                    .is_some_and(|c| c.is_whitespace() || matches!(c, ',' | '.' | ')' | '）'));
                if boundary_ok {
                    s = prefix.to_owned();
                    changed = true;
                    break;
                }
            }
        }
        if !changed {
            break;
        }
    }
    s.trim()
        .trim_end_matches([',', ';', '-', '.'])
        .trim()
        .to_owned()
}

fn strip_all_parens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut depth_round = 0usize;
    let mut depth_square = 0usize;
    for ch in input.chars() {
        match ch {
            '(' | '（' => depth_round += 1,
            ')' | '）' => depth_round = depth_round.saturating_sub(1),
            '[' => depth_square += 1,
            ']' => depth_square = depth_square.saturating_sub(1),
            _ if depth_round == 0 && depth_square == 0 => out.push(ch),
            _ => {}
        }
    }
    collapse_whitespace(&out)
}

fn strip_business_descriptors(input: &str) -> String {
    const EN_DESC: &[&str] = &[
        "technologies",
        "technology",
        "software",
        "systems",
        "solutions",
        "networks",
        "network",
        "interactive",
        "entertainment",
        "digital",
        "studios",
        "studio",
        "labs",
        "holdings",
        "group",
        "international",
    ];
    const CN_DESC: &[&str] = &["科技", "软件", "网络", "信息", "电子", "工作室"];

    let mut s = input.trim().to_owned();
    loop {
        let mut changed = false;
        for desc in CN_DESC {
            if let Some(prefix) = s.strip_suffix(desc)
                && !prefix.is_empty()
            {
                s = prefix.trim().to_owned();
                changed = true;
                break;
            }
        }
        if changed {
            continue;
        }
        for desc in EN_DESC {
            if let Some(prefix) = strip_ascii_suffix_ci(&s, desc)
                && !prefix.is_empty()
                && prefix.chars().last().is_some_and(|c| c.is_whitespace())
            {
                s = prefix.trim().to_owned();
                changed = true;
                break;
            }
        }
        if !changed {
            break;
        }
    }
    s
}

fn strip_ascii_suffix_ci<'a>(s: &'a str, suffix: &str) -> Option<&'a str> {
    if s.len() < suffix.len() {
        return None;
    }
    let idx = s.len() - suffix.len();
    let tail = s.get(idx..)?;
    if tail.eq_ignore_ascii_case(suffix) {
        Some(&s[..idx])
    } else {
        None
    }
}

fn strip_leading_vendor_prefix<'a>(text: &'a str, vendor: &str) -> Option<&'a str> {
    let text_t = text.trim();
    let vendor_t = vendor.trim();
    if vendor_t.is_empty() || text_t.len() <= vendor_t.len() {
        return None;
    }
    let prefix = text_t.get(..vendor_t.len())?;
    if !prefix.eq_ignore_ascii_case(vendor_t) {
        return None;
    }
    let rest = text_t.get(vendor_t.len()..)?;
    let first = rest.chars().next()?;
    if first.is_whitespace() || matches!(first, '-' | '_' | ':') || count_cjk(vendor_t) >= 2 {
        let cleaned =
            rest.trim_start_matches(|c: char| c.is_whitespace() || matches!(c, '-' | '_' | ':'));
        if !cleaned.is_empty() {
            return Some(cleaned);
        }
    }
    None
}

fn extract_install_dir_names(install_dir: &Path, out: &mut Vec<String>) {
    let components: Vec<String> = install_dir
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(os) => {
                let s = os.to_string_lossy().trim().to_owned();
                if s.is_empty() { None } else { Some(s) }
            }
            _ => None,
        })
        .collect();

    if let Some(leaf) = components.last() {
        let leaf_lower = leaf.to_lowercase();
        let is_generic_leaf = matches!(
            leaf_lower.as_str(),
            "bin" | "app" | "current" | "x64" | "x86" | "win64" | "win32"
        ) || looks_like_version_token(&leaf_lower);

        if is_generic_leaf && components.len() >= 2 {
            let parent = &components[components.len() - 2];
            push_unique_valid_term(out, parent);
        } else {
            push_unique_valid_term(out, leaf);
        }
    }
}

fn extract_exe_from_command(raw_cmd: &str, out: &mut Vec<String>) {
    let trimmed = raw_cmd.trim();
    if trimmed.is_empty() {
        return;
    }
    let expanded = expand_env(trimmed);
    let (exe_raw, _params) = split_command(&expanded);
    let exe_clean = exe_raw.trim().trim_matches('"').trim();
    if exe_clean.is_empty() {
        return;
    }
    push_valid_exe_path(Path::new(exe_clean), out);
}

fn extract_exe_from_icon(raw_icon: &str, out: &mut Vec<String>) {
    let trimmed = raw_icon.trim();
    if trimmed.is_empty() {
        return;
    }
    let path_part = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or_default()
    } else if let Some((before_comma, after_comma)) = trimmed.rsplit_once(',') {
        let after_t = after_comma.trim();
        if after_t
            .strip_prefix(['-', '+'])
            .unwrap_or(after_t)
            .bytes()
            .all(|b| b.is_ascii_digit())
        {
            before_comma
        } else {
            trimmed
        }
    } else {
        trimmed
    };

    let expanded = expand_env(path_part.trim());
    push_valid_exe_path(Path::new(expanded.trim()), out);
}

fn push_valid_exe_path(path: &Path, out: &mut Vec<String>) {
    let path_lower = path.to_string_lossy().to_lowercase();
    if path_lower.contains(r"\windows\system32\")
        || path_lower.contains(r"\windows\syswow64\")
        || path_lower.contains(r"\windows\installer\")
    {
        return;
    }

    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let file_name = file_name.trim();
    let lower = file_name.to_ascii_lowercase();
    if !lower.ends_with(".exe") || is_generic_exe_name(&lower) {
        return;
    }
    let stem = file_name
        .strip_suffix(".exe")
        .or_else(|| file_name.strip_suffix(".EXE"))
        .unwrap_or(file_name);
    if !is_valid_match_term(stem) {
        return;
    }

    if !out.iter().any(|x| x.eq_ignore_ascii_case(file_name)) {
        out.push(file_name.to_owned());
    }
}

pub(crate) fn is_generic_exe_name(name_lower: &str) -> bool {
    if GENERIC_EXE_NAMES.contains(&name_lower) {
        return true;
    }
    if let Some(rest) = name_lower.strip_prefix("unins")
        && let Some(digits) = rest.strip_suffix(".exe")
        && !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
    {
        return true;
    }
    false
}

pub(crate) fn push_unique_valid_term(list: &mut Vec<String>, candidate: &str) {
    let cleaned = collapse_whitespace(candidate.trim());
    if !is_valid_match_term(&cleaned) {
        return;
    }
    let lower = cleaned.to_lowercase();
    if !list.iter().any(|existing| existing.to_lowercase() == lower) {
        list.push(cleaned);
    }
}

pub(crate) fn is_valid_match_term(term: &str) -> bool {
    !is_stopword_or_too_short(term)
}

fn is_stopword_or_too_short(term: &str) -> bool {
    let t = term.trim().trim_matches(['-', '_', '.', ',']);
    if t.is_empty() {
        return true;
    }
    let lower = t.to_lowercase();
    if COMMON_STOPWORDS.contains(&lower.as_str()) {
        return true;
    }

    let cjk_count = count_cjk(t);
    let alnum_count = t.chars().filter(|c| c.is_alphanumeric()).count();
    let has_alpha = t.chars().any(|c| c.is_alphabetic());

    if cjk_count > 0 {
        let ascii_alnum = t.chars().filter(|c| c.is_ascii_alphanumeric()).count();
        if cjk_count < 2 && ascii_alnum < 2 {
            return true;
        }
    } else if alnum_count < 3 || !has_alpha {
        return true;
    }

    // 若拆词后全部词元均是停用词、纯数字或过短无效词，则整体拒绝。
    let tokens: Vec<&str> = lower
        .split(|c: char| c.is_whitespace() || matches!(c, '-' | '_' | '.' | ',' | '/'))
        .filter(|tok| !tok.is_empty())
        .collect();
    !tokens.is_empty()
        && tokens.iter().all(|tok| {
            COMMON_STOPWORDS.contains(tok)
                || tok.chars().all(|c| c.is_ascii_digit())
                || (count_cjk(tok) == 0 && tok.chars().filter(|c| c.is_alphanumeric()).count() < 2)
        })
}

fn count_cjk(s: &str) -> usize {
    s.chars().filter(|&c| is_cjk(c)).count()
}

fn is_cjk(c: char) -> bool {
    ('\u{4E00}'..='\u{9FFF}').contains(&c)
        || ('\u{3400}'..='\u{4DBF}').contains(&c)
        || ('\u{F900}'..='\u{FAFF}').contains(&c)
}

fn strip_separators(s: &str) -> String {
    s.chars()
        .filter(|c| !matches!(c, ' ' | '-' | '_' | '.' | '\t'))
        .collect()
}

pub(crate) fn collapse_whitespace(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn rsplit_once_whitespace(s: &str) -> Option<(&str, &str)> {
    let trimmed = s.trim_end();
    let idx = trimmed.rfind(char::is_whitespace)?;
    let head = trimmed[..idx].trim_end();
    let tail = trimmed[idx..].trim_start();
    if head.is_empty() || tail.is_empty() {
        None
    } else {
        Some((head, tail))
    }
}

fn non_empty_path(s: &str) -> Option<PathBuf> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(PathBuf::from(t))
    }
}

fn env_path_opt(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

struct CoTaskGuard(PWSTR);

impl Drop for CoTaskGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` 由 `SHGetKnownFolderPath` 分配，必须用 `CoTaskMemFree` 释放。
            unsafe {
                CoTaskMemFree(Some(self.0.0.cast()));
            }
        }
    }
}

fn known_folder_opt(folder_id: &GUID) -> Option<PathBuf> {
    // SAFETY: `folder_id` 为有效静态 `GUID`，返回的指针立即交由 `CoTaskGuard` 管理。
    let raw = unsafe { SHGetKnownFolderPath(folder_id, KF_FLAG_DEFAULT, None) }.ok()?;
    let guard = CoTaskGuard(raw);
    // SAFETY: `SHGetKnownFolderPath` 成功返回有效以 `\0` 结尾 UTF-16 字符串。
    let path_str = unsafe { guard.0.to_string() }.ok()?;
    non_empty_path(&path_str)
}

struct TokenHandleGuard(HANDLE);

impl Drop for TokenHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            // SAFETY: `self.0` 由 `OpenProcessToken` 成功返回且尚未关闭。
            unsafe {
                let _ = windows::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }
}

fn is_current_process_elevated() -> bool {
    let mut raw_token = HANDLE::default();
    // SAFETY: `GetCurrentProcess` 返回伪句柄无需关闭，`raw_token` 立即交由 `TokenHandleGuard` 管理。
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) };
    if opened.is_err() || raw_token.is_invalid() || raw_token.0.is_null() {
        return false;
    }
    let token = TokenHandleGuard(raw_token);

    let mut elevation = TOKEN_ELEVATION::default();
    let mut ret_len = 0u32;
    // SAFETY: `token.0` 为有效查询句柄，`elevation` 栈结构大小与传入 `cbSize` 匹配。
    let ok = unsafe {
        GetTokenInformation(
            token.0,
            TokenElevation,
            Some((&mut elevation as *mut TOKEN_ELEVATION).cast()),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
    };
    ok.is_ok() && elevation.TokenIsElevated != 0
}

/// 从 Install & Trace 追踪记录提取仍存在于系统中的「新建」文件、目录与注册表候选残留，
/// 并赋予最高优先级 [`Evidence::TracedInstall`] 证据；所有产出随后仍须完整通过 P1-4 `SafetyEngine` 裁决。
fn collect_traced_leftovers(app: &InstalledApp, ctx: &ScanContext) -> Vec<LeftoverItem> {
    let loaded_trace: Option<TraceLog>;
    let trace = if let Some(explicit) = ctx.trace_log.as_ref() {
        Some(explicit)
    } else if ctx.load_persisted_trace {
        loaded_trace = match ctx.traces_dir_override.as_deref() {
            Some(dir) => load_trace_for_app_in(dir, app),
            None => load_trace_for_app(app),
        };
        loaded_trace.as_ref()
    } else {
        None
    };

    let Some(log) = trace else {
        return Vec::new();
    };

    let evidence = Evidence::TracedInstall {
        trace_id: log.trace_id.clone(),
        summary: format!(
            "安装追踪记录（{}，新建写入，{}）",
            log.finished_at_iso,
            log.integrity.label()
        ),
    };

    let whitelist = CoreWhitelist::new_builtin();
    let blacklist = KnownFoldersBlacklist::from_user_context(&ctx.user_ctx);
    let app_terms = match_terms(app);
    let install_loc_path = (!app.install_location.trim().is_empty())
        .then(|| normalize_path_buf(Path::new(app.install_location.trim())));
    let install_loc_norm = install_loc_path
        .as_ref()
        .map(|p| p.to_string_lossy().to_ascii_lowercase());

    let mut items = Vec::new();

    // 1) 文件与目录：仅纳入动作标记为 `Created` 且当前仍真实存在于磁盘上的路径。
    let mut existing_created_files = Vec::new();
    let mut existing_created_dirs_norm: Vec<(PathBuf, String)> = Vec::new();
    let mut created_paths_lower: HashSet<String> = HashSet::new();

    for ch in &log.file_changes {
        if ch.action != TraceFileAction::Created || !ch.path.exists() {
            continue;
        }
        let norm_path = normalize_path_buf(&ch.path);
        let norm_lower = norm_path.to_string_lossy().to_ascii_lowercase();
        created_paths_lower.insert(norm_lower.clone());
        if ch.is_dir {
            existing_created_dirs_norm.push((ch.path.clone(), norm_lower.clone()));
        }
        existing_created_files.push((ch, norm_path, norm_lower));
    }

    // 判定可安全折叠子项的排他新建父目录：
    // 若某新建目录本身命中核心白名单、硬黑名单、是 InstallLocation 的严格上层品牌目录，
    // 或与其他已安装软件目录冲突，则绝不吞并其子项，确保子项各自完整进入 SafetyEngine 接受审查。
    let other_app_locs_lower: Vec<String> = ctx
        .installed_apps
        .iter()
        .filter(|other| {
            !other.registry_path.eq_ignore_ascii_case(&app.registry_path)
                || !other.key_name.eq_ignore_ascii_case(&app.key_name)
        })
        .filter_map(|other| {
            let t = other.install_location.trim();
            (!t.is_empty()).then(|| {
                normalize_path_buf(Path::new(t))
                    .to_string_lossy()
                    .to_ascii_lowercase()
            })
        })
        .collect();

    let mut collapsible_dirs_lower: Vec<String> = Vec::new();
    let mut strict_parent_skip_dirs_lower: Vec<String> = Vec::new();

    for (dir_path, dir_lower) in &existing_created_dirs_norm {
        let is_strict_install_ancestor = install_loc_norm
            .as_deref()
            .is_some_and(|inst| inst != dir_lower && is_strict_path_ancestor(dir_lower, inst));
        if is_strict_install_ancestor {
            strict_parent_skip_dirs_lower.push(dir_lower.clone());
            continue;
        }

        let protected_by_guard = safety_normalize_path(dir_path).is_ok_and(|np| {
            blacklist.check_path(&np).is_some() || whitelist.check_path(&np).is_some()
        });
        if protected_by_guard {
            continue;
        }

        let is_install_dir = install_loc_norm
            .as_deref()
            .is_some_and(|inst| inst == dir_lower);
        if !is_install_dir && is_unsafe_substring_anchor(dir_path) {
            continue;
        }

        let overlaps_other_app = other_app_locs_lower.iter().any(|other| {
            other == dir_lower
                || is_strict_path_ancestor(dir_lower, other)
                || is_strict_path_ancestor(other, dir_lower)
        });
        if overlaps_other_app {
            continue;
        }

        let has_protected_descendant = existing_created_files.iter().any(|(ch, _, c_lower)| {
            is_strict_path_ancestor(dir_lower, c_lower)
                && safety_normalize_path(&ch.path).is_ok_and(|np| {
                    blacklist.check_path(&np).is_some() || whitelist.check_path(&np).is_some()
                })
        });
        if has_protected_descendant {
            strict_parent_skip_dirs_lower.push(dir_lower.clone());
            continue;
        }

        // 禁止折叠混装/通用容器目录，也禁止折叠磁盘上包含“非本次追踪新建文件/子目录”的非主安装目录，
        // 避免整目录删除误伤同一目录下安装后新增的或原本存在的其他文件。
        if !is_install_dir {
            if detect_mixed_install_dir(dir_path, &app_terms).is_some() {
                strict_parent_skip_dirs_lower.push(dir_lower.clone());
                continue;
            }
            let has_traced_child = existing_created_files
                .iter()
                .any(|(_, _, c_lower)| is_strict_path_ancestor(dir_lower, c_lower));
            if has_traced_child && let Ok(rd) = std::fs::read_dir(dir_path) {
                let has_untraced_entry = rd.filter_map(Result::ok).any(|entry| {
                    let child_lower = normalize_path_buf(&entry.path())
                        .to_string_lossy()
                        .to_ascii_lowercase();
                    !created_paths_lower.contains(&child_lower)
                });
                if has_untraced_entry {
                    strict_parent_skip_dirs_lower.push(dir_lower.clone());
                    continue;
                }
            }
        }

        collapsible_dirs_lower.push(dir_lower.clone());
    }

    for (ch, norm_path, norm_lower) in &existing_created_files {
        if ch.is_dir
            && strict_parent_skip_dirs_lower
                .iter()
                .any(|p| p == norm_lower)
        {
            continue;
        }

        let is_shortcut = !ch.is_dir
            && norm_path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| {
                    ext.eq_ignore_ascii_case("lnk") || ext.eq_ignore_ascii_case("url")
                });

        let child_protected = safety_normalize_path(&ch.path).is_ok_and(|np| {
            blacklist.check_path(&np).is_some() || whitelist.check_path(&np).is_some()
        });

        let is_install_dir = install_loc_norm
            .as_deref()
            .is_some_and(|inst| inst == norm_lower);

        let has_collapsible_parent = !is_shortcut
            && !child_protected
            && !is_install_dir
            && collapsible_dirs_lower
                .iter()
                .any(|p| is_strict_path_ancestor(p, norm_lower));
        if has_collapsible_parent {
            continue;
        }

        let kind = if ch.is_dir {
            LeftoverKind::Dir
        } else if is_shortcut {
            LeftoverKind::Shortcut
        } else {
            LeftoverKind::File
        };
        let size_bytes = if ch.is_dir {
            files::compute_dir_size(&ch.path)
        } else {
            std::fs::metadata(&ch.path).map_or(ch.size_bytes, |m| m.len())
        };

        let mut ev = vec![evidence.clone()];
        if is_shortcut
            && let Some(ref inst) = install_loc_path
            && !is_unsafe_substring_anchor(inst)
            && norm_path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("lnk"))
            && let Ok(Some(target)) = shortcuts::resolve_lnk_target(&ch.path)
            && is_path_equal_or_under(&normalize_path_buf(&target), inst)
        {
            ev.push(Evidence::ShortcutTargetsInstallDir {
                target: target.to_string_lossy().into_owned(),
            });
        }

        items.push(make_leftover_item(
            kind,
            LeftoverLocation::Path(ch.path.clone()),
            size_bytes,
            ev,
        ));
    }

    // 2) 注册表项：仅纳入动作标记为 `AddedKey` / `AddedValue` 且当前仍存在于注册表中的条目。
    let mut existing_added_keys: Vec<(RegistryHive, RegistryView, String, String)> = Vec::new();
    for ch in &log.reg_changes {
        if ch.action != RegistryChangeAction::AddedKey {
            continue;
        }
        let exists =
            check_reg_key_exists(&ctx.user_ctx, ch.hive, ch.view, &ch.key_path).unwrap_or(false);
        if !exists {
            continue;
        }
        let norm_k = ch.key_path.trim().trim_matches('\\').to_ascii_lowercase();
        existing_added_keys.push((ch.hive, ch.view, ch.key_path.clone(), norm_k));
    }

    let hotspot_or_system_container_keys_lower: Vec<String> = log
        .reg_changes
        .iter()
        .filter(|r| r.is_hotspot)
        .map(|r| r.key_path.trim().trim_matches('\\').to_ascii_lowercase())
        .collect();

    let is_reg_container_to_preserve =
        |norm_k: &str, has_added_child: bool, key_protected: bool| -> bool {
            let depth_segments = norm_k.split('\\').filter(|s| !s.is_empty()).count();
            if depth_segments <= 2 && has_added_child && !key_protected {
                return true;
            }
            let leaf_lower = norm_k.rsplit('\\').next().unwrap_or(norm_k);
            let is_system_container_leaf = matches!(
                leaf_lower,
                "microsoft"
                    | "windows"
                    | "currentversion"
                    | "software"
                    | "classes"
                    | "policies"
                    | "wow6432node"
                    | "system"
                    | "currentcontrolset"
                    | "services"
                    | "run"
                    | "runonce"
                    | "uninstall"
                    | "app paths"
            );
            let is_hotspot_ancestor = hotspot_or_system_container_keys_lower
                .iter()
                .any(|hk| is_strict_path_ancestor(norm_k, hk));
            is_system_container_leaf || is_hotspot_ancestor
        };

    let mut collapsible_reg_keys: Vec<(RegistryHive, RegistryView, String)> = Vec::new();
    for (hive, view, raw_k, norm_k) in &existing_added_keys {
        let protected = whitelist.check_registry(*hive, raw_k).is_some();
        let has_added_child = existing_added_keys.iter().any(|(ch_h, ch_v, _, ch_k)| {
            *ch_h == *hive && *ch_v == *view && is_strict_path_ancestor(norm_k, ch_k)
        });
        if !protected && !is_reg_container_to_preserve(norm_k, has_added_child, protected) {
            collapsible_reg_keys.push((*hive, *view, norm_k.clone()));
        }
    }

    let mut emitted_reg_keys: Vec<(RegistryHive, RegistryView, String)> = Vec::new();
    for (hive, view, raw_k, norm_k) in &existing_added_keys {
        let key_protected = whitelist.check_registry(*hive, raw_k).is_some();
        let has_added_child = existing_added_keys.iter().any(|(ch_h, ch_v, _, ch_k)| {
            *ch_h == *hive && *ch_v == *view && is_strict_path_ancestor(norm_k, ch_k)
        });
        if is_reg_container_to_preserve(norm_k, has_added_child, key_protected) {
            // 系统/热点/厂商容器父键跳过直接删除，保留下级具体产品子键或值交由安全引擎判定。
            continue;
        }
        let covered_by_parent = !key_protected
            && collapsible_reg_keys.iter().any(|(ph, pv, pk)| {
                *ph == *hive && *pv == *view && is_strict_path_ancestor(pk, norm_k)
            });
        if covered_by_parent {
            continue;
        }
        emitted_reg_keys.push((*hive, *view, norm_k.clone()));
        items.push(make_leftover_item(
            LeftoverKind::RegKey,
            LeftoverLocation::Registry {
                hive: *hive,
                view: *view,
                key_path: raw_k.clone(),
                value_name: None,
            },
            0,
            vec![evidence.clone()],
        ));
    }

    for ch in &log.reg_changes {
        if ch.action != RegistryChangeAction::AddedValue {
            continue;
        }
        let Some(val_name) = ch.value_name.as_deref() else {
            continue;
        };
        let norm_k = ch.key_path.trim().trim_matches('\\').to_ascii_lowercase();
        let parent_already_emitted = !ch.is_hotspot
            && emitted_reg_keys.iter().any(|(eh, ev_v, ek)| {
                *eh == ch.hive
                    && *ev_v == ch.view
                    && (*ek == norm_k || is_strict_path_ancestor(ek, &norm_k))
            });
        if parent_already_emitted {
            continue;
        }
        let exists =
            check_reg_value_exists(&ctx.user_ctx, ch.hive, ch.view, &ch.key_path, val_name)
                .unwrap_or(false);
        if !exists {
            continue;
        }
        let mut ev = vec![evidence.clone()];
        if let Some(ref inst) = install_loc_path
            && !is_unsafe_substring_anchor(inst)
            && let Some(val_str) =
                read_reg_value_string_lossy(&ctx.user_ctx, ch.hive, ch.view, &ch.key_path, val_name)
            && text_references_dir(&val_str, inst)
        {
            ev.push(Evidence::ValueReferencesInstallDir {
                value_name: val_name.to_owned(),
            });
        }
        items.push(make_leftover_item(
            LeftoverKind::RegValue,
            LeftoverLocation::Registry {
                hive: ch.hive,
                view: ch.view,
                key_path: ch.key_path.clone(),
                value_name: Some(val_name.to_owned()),
            },
            0,
            ev,
        ));
    }

    items
}

fn is_strict_path_ancestor(ancestor_lower: &str, child_lower: &str) -> bool {
    if ancestor_lower.is_empty() || child_lower.len() <= ancestor_lower.len() {
        return false;
    }
    child_lower.starts_with(ancestor_lower)
        && child_lower.as_bytes().get(ancestor_lower.len()) == Some(&b'\\')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Scope;

    #[test]
    fn match_terms_handles_typical_names_and_publisher() {
        let firefox = InstalledApp {
            name: "Mozilla Firefox (x64 zh-CN)".into(),
            publisher: "Mozilla Corporation".into(),
            install_location: r"C:\Program Files\Mozilla Firefox".into(),
            display_icon: r"C:\Program Files\Mozilla Firefox\firefox.exe,0".into(),
            uninstall_string: r#""C:\Program Files\Mozilla Firefox\uninstall\helper.exe""#.into(),
            ..Default::default()
        };
        let ft = match_terms(&firefox);
        assert!(
            ft.app_terms.iter().any(|t| t == "Mozilla Firefox"),
            "{ft:?}"
        );
        assert!(ft.app_terms.iter().any(|t| t == "Firefox"), "{ft:?}");
        assert_eq!(ft.publisher_terms, vec!["Mozilla"]);
        assert_eq!(ft.install_dir_names, vec!["Mozilla Firefox"]);
        assert_eq!(ft.exe_names, vec!["firefox.exe"]);

        let seven_zip = InstalledApp {
            name: "7-Zip 23.01 (x64)".into(),
            publisher: "Igor Pavlov".into(),
            uninstall_string: r#""C:\Program Files\7-Zip\Uninstall.exe""#.into(),
            display_icon: r"C:\Program Files\7-Zip\7zFM.exe".into(),
            ..Default::default()
        };
        let zt = match_terms(&seven_zip);
        assert_eq!(zt.app_terms, vec!["7-Zip"]);
        assert_eq!(zt.exe_names, vec!["7zFM.exe"]);

        let qq = InstalledApp {
            name: "腾讯QQ".into(),
            publisher: "Tencent Technology(Shenzhen) Company Limited".into(),
            ..Default::default()
        };
        let qt = match_terms(&qq);
        assert_eq!(qt.app_terms, vec!["腾讯QQ"]);
        assert!(
            qt.publisher_terms.iter().any(|t| t == "Tencent"),
            "publisher_terms={:?}",
            qt.publisher_terms
        );

        let python = InstalledApp {
            name: "Python 3.12.1 (64-bit)".into(),
            publisher: "Python Software Foundation".into(),
            ..Default::default()
        };
        let pt = match_terms(&python);
        assert_eq!(pt.app_terms, vec!["Python"]);
    }

    #[test]
    fn match_terms_filters_stopwords_short_terms_and_generic_uninstallers() {
        let noisy = InstalledApp {
            name: "Microsoft Common Update Tool v1.0".into(),
            publisher: "Microsoft Corporation".into(),
            uninstall_string: r#""C:\Program Files\Common\unins000.exe" /SILENT"#.into(),
            quiet_uninstall_string: r"msiexec.exe /x {1234} /qn".into(),
            display_icon: r"C:\Windows\System32\rundll32.exe".into(),
            install_location: r"C:\Program Files\Common".into(),
            ..Default::default()
        };
        let mt = match_terms(&noisy);
        assert!(mt.publisher_terms.is_empty(), "{mt:?}");
        assert!(mt.exe_names.is_empty(), "{mt:?}");
        assert!(mt.install_dir_names.is_empty(), "{mt:?}");

        let short_en = InstalledApp {
            name: "Go".into(),
            publisher: "AB Inc.".into(),
            uninstall_string: r"C:\Tools\setup.exe".into(),
            ..Default::default()
        };
        let st = match_terms(&short_en);
        assert!(st.app_terms.is_empty(), "{st:?}");
        assert!(st.publisher_terms.is_empty(), "{st:?}");
        assert!(st.exe_names.is_empty(), "{st:?}");
    }

    #[test]
    fn boundary_matching_avoids_false_positives() {
        let git_terms = MatchTerms {
            app_terms: vec!["Git".into()],
            publisher_terms: vec!["Tencent".into()],
            ..Default::default()
        };
        assert!(
            match_name_against_terms("Git", &git_terms)
                .app_term
                .is_some()
        );
        assert!(
            match_name_against_terms("Git-2.47", &git_terms)
                .app_term
                .is_some()
        );
        assert!(
            match_name_against_terms("Git for Windows", &git_terms)
                .app_term
                .is_some()
        );
        assert!(
            match_name_against_terms("GitHub", &git_terms)
                .app_term
                .is_none()
        );
        assert!(
            match_name_against_terms("Common", &git_terms)
                .app_term
                .is_none()
        );
        assert!(
            match_name_against_terms("Update", &git_terms)
                .app_term
                .is_none()
        );
        assert!(
            match_name_against_terms("Microsoft", &git_terms)
                .app_term
                .is_none()
        );
        assert!(
            match_name_against_terms("Data", &git_terms)
                .app_term
                .is_none()
        );
        assert!(
            match_name_against_terms("Tencent", &git_terms)
                .publisher_term
                .is_some()
        );
        assert!(
            match_name_against_terms("TencentMeeting", &git_terms)
                .publisher_term
                .is_none()
        );
    }

    #[test]
    fn real_apps_preview_scan_benchmark() {
        let reg_scan = crate::registry::scan_installed_apps();
        let ctx =
            ScanContext::capture_current(reg_scan.apps.clone()).expect("采集真实扫描上下文失败");

        let mut candidates: Vec<&InstalledApp> = reg_scan
            .apps
            .iter()
            .filter(|a| {
                a.category() == crate::model::AppCategory::Apps
                    && !a.install_location.trim().is_empty()
            })
            .take(3)
            .collect();

        if candidates.len() < 3 {
            for app in reg_scan
                .apps
                .iter()
                .filter(|a| a.category() == crate::model::AppCategory::Apps)
            {
                if !candidates
                    .iter()
                    .any(|c| c.registry_path == app.registry_path)
                {
                    candidates.push(app);
                    if candidates.len() == 3 {
                        break;
                    }
                }
            }
        }

        assert!(
            !candidates.is_empty(),
            "本机应至少有 1 个可用于只读预览测试的应用"
        );
        println!(
            "=== 本机真实软件只读残留预览基准测试（共选取 {} 个软件，is_elevated={}） ===",
            candidates.len(),
            ctx.is_elevated
        );

        for app in candidates {
            let scope_str = app
                .scope
                .map(|s| s.to_string())
                .unwrap_or_else(|| Scope::User.to_string());
            let report = scan_leftovers(app, &ctx);
            let dir_cnt = report
                .items
                .iter()
                .filter(|i| i.kind == LeftoverKind::Dir)
                .count();
            let file_cnt = report
                .items
                .iter()
                .filter(|i| i.kind == LeftoverKind::File)
                .count();
            let lnk_cnt = report
                .items
                .iter()
                .filter(|i| i.kind == LeftoverKind::Shortcut)
                .count();
            let regk_cnt = report
                .items
                .iter()
                .filter(|i| i.kind == LeftoverKind::RegKey)
                .count();
            let regv_cnt = report
                .items
                .iter()
                .filter(|i| i.kind == LeftoverKind::RegValue)
                .count();

            println!(
                "- [{}] {} | 总候选={} (Dir={}, File={}, Shortcut={}, RegKey={}, RegValue={}) | file_scan={:?}, total={:?}",
                scope_str,
                app.display_name(),
                report.items.len(),
                dir_cnt,
                file_cnt,
                lnk_cnt,
                regk_cnt,
                regv_cnt,
                report.file_scan_elapsed,
                report.elapsed
            );
            for item in report.items.iter().take(5) {
                let ev_desc = item
                    .evidence
                    .iter()
                    .map(|e| e.description())
                    .collect::<Vec<_>>()
                    .join("；");
                println!(
                    "    * [{}] {} ({} bytes) -> {}",
                    item.kind.label(),
                    item.location.display_path(),
                    item.size_bytes,
                    ev_desc
                );
            }
        }
    }

    #[test]
    fn trace_to_leftovers_safety_and_cleanup_end_to_end_isolated() {
        use std::fs;
        use std::sync::atomic::{AtomicU64, Ordering};
        use windows_registry::CURRENT_USER;

        use crate::quarantine::{CleanupOptions, CleanupPlan, DeleteMode, execute_cleanup};
        use crate::safety::{SafetyContext, evaluate_leftovers};
        use crate::trace::{
            DirSnapshotConfig, NoiseFilterConfig, RegistrySnapshotConfig, TraceOptions,
            run_install_and_trace,
        };

        static E2E_SEQ: AtomicU64 = AtomicU64::new(1);

        struct E2eDirGuard(PathBuf);
        impl E2eDirGuard {
            fn new() -> Self {
                let p = std::env::temp_dir().join(format!(
                    "fu_p3_1_e2e_{}_{}",
                    std::process::id(),
                    E2E_SEQ.fetch_add(1, Ordering::Relaxed)
                ));
                fs::create_dir_all(&p).expect("create e2e dir");
                Self(p)
            }
        }
        impl Drop for E2eDirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        struct E2eRegGuard(String);
        impl E2eRegGuard {
            fn new() -> Self {
                Self(format!(
                    "Software\\FastUninstallerTest\\p3_1_e2e_{}_{}",
                    std::process::id(),
                    E2E_SEQ.fetch_add(1, Ordering::Relaxed)
                ))
            }
        }
        impl Drop for E2eRegGuard {
            fn drop(&mut self) {
                let _ = CURRENT_USER.remove_tree(&self.0);
            }
        }

        let dir = E2eDirGuard::new();
        let reg_guard = E2eRegGuard::new();

        let sim_pf = dir.0.join("SimProgramFiles");
        let sim_desktop = dir.0.join("SimDesktop");
        let sim_docs = dir.0.join("SimDocuments");
        let traces_out = dir.0.join("Traces");
        let quarantine_root = dir.0.join("Quarantine");
        fs::create_dir_all(&sim_pf).unwrap();
        fs::create_dir_all(&sim_desktop).unwrap();
        fs::create_dir_all(&sim_docs).unwrap();

        let install_dir = sim_pf.join("DemoVendor").join("DemoTracer");
        let shared_rt_dir = sim_pf.join("Microsoft").join("VCRuntime");
        let docs_save_dir = sim_docs.join("DemoTracer");
        let app_exe = install_dir.join("DemoTracer.exe");
        let cfg_file = install_dir.join("config").join("settings.ini");
        let vc_dll = shared_rt_dir.join("vcruntime140.dll");
        let save_file = docs_save_dir.join("player.sav");
        let shortcut_file = sim_desktop.join("DemoTracer.url");

        let uninst_key_sub = format!(
            "{}\\HKLM64\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\DemoTracer",
            reg_guard.0
        );
        let custom_reg_sub = format!("{}\\HKCU\\Software\\DemoVendor\\DemoTracer", reg_guard.0);
        let run_reg_sub = format!(
            "{}\\HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            reg_guard.0
        );

        let script_path = dir.0.join("mock_installer.cmd");
        let script = format!(
            "@echo off\r\n\
             mkdir \"{install_dir}\"\r\n\
             mkdir \"{install_cfg}\"\r\n\
             mkdir \"{shared_rt_dir}\"\r\n\
             mkdir \"{docs_save_dir}\"\r\n\
             echo MZ-demo>\"{app_exe}\"\r\n\
             echo [main]>\"{cfg_file}\"\r\n\
             echo MZ-vcredist>\"{vc_dll}\"\r\n\
             echo SAVE-DATA>\"{save_file}\"\r\n\
             echo [InternetShortcut]>\"{shortcut_file}\"\r\n\
             reg add \"HKCU\\{uninst_key_sub}\" /v DisplayName /t REG_SZ /d \"Demo Tracer\" /f >nul\r\n\
             reg add \"HKCU\\{uninst_key_sub}\" /v Publisher /t REG_SZ /d \"DemoVendor\" /f >nul\r\n\
             reg add \"HKCU\\{uninst_key_sub}\" /v InstallLocation /t REG_SZ /d \"{install_dir}\" /f >nul\r\n\
             reg add \"HKCU\\{custom_reg_sub}\" /v Mode /t REG_SZ /d \"Fast\" /f >nul\r\n\
             reg add \"HKCU\\{run_reg_sub}\" /v DemoTracerAuto /t REG_SZ /d \"{app_exe}\" /f >nul\r\n",
            install_dir = install_dir.display(),
            install_cfg = install_dir.join("config").display(),
            shared_rt_dir = shared_rt_dir.display(),
            docs_save_dir = docs_save_dir.display(),
            app_exe = app_exe.display(),
            cfg_file = cfg_file.display(),
            vc_dll = vc_dll.display(),
            save_file = save_file.display(),
            shortcut_file = shortcut_file.display(),
        );
        fs::write(&script_path, script).expect("write installer cmd");

        let cmd_exe = std::env::var_os("ComSpec")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\cmd.exe"));

        let opts = TraceOptions {
            installer_path: cmd_exe,
            installer_args: format!("/c \"{}\"", script_path.display()),
            working_dir: Some(dir.0.clone()),
            app_name_hint: Some("Demo Tracer".to_owned()),
            enable_usn: false,
            enable_dir_watcher: true,
            wait_msi_idle_ms: 0,
            registry_config: RegistrySnapshotConfig::isolated_test(&reg_guard.0),
            dir_fallback_config: DirSnapshotConfig {
                roots: Some(vec![sim_pf.clone(), sim_desktop.clone(), sim_docs.clone()]),
                max_entries_per_root: 1000,
            },
            noise_filter: NoiseFilterConfig {
                exempt_prefixes: vec![sim_pf.clone(), sim_desktop.clone(), sim_docs.clone()],
                ..Default::default()
            },
            traces_dir_override: Some(traces_out.clone()),
            enrich_from_system_apps: false,
            ..Default::default()
        };

        let log = run_install_and_trace(opts, None).expect("run_install_and_trace");
        assert_eq!(log.app_name, "Demo Tracer");
        assert!(
            traces_out
                .join(format!("{}.json", log.safe_app_id))
                .exists()
        );

        // 构造目标软件与隔离扫描上下文（自动从 traces_out 加载持久化 .json 档案）
        let mut app = InstalledApp {
            key_name: "DemoTracer".to_owned(),
            registry_path: log.app_id.clone(),
            name: "Demo Tracer".to_owned(),
            publisher: "DemoVendor".to_owned(),
            install_location: install_dir.to_string_lossy().into_owned(),
            ..Default::default()
        };
        app.set_traced(true, Some(&log.trace_id));

        let mut scan_ctx = ScanContext::empty_for_test();
        scan_ctx.user_ctx.documents = sim_docs.to_string_lossy().into_owned();
        scan_ctx.traces_dir_override = Some(traces_out);
        scan_ctx.load_persisted_trace = true;

        let report = scan_leftovers(&app, &scan_ctx);
        assert!(
            report.items.iter().all(|i| {
                i.evidence
                    .iter()
                    .any(|e| matches!(e, Evidence::TracedInstall { trace_id, .. } if trace_id == &log.trace_id))
            }),
            "追踪档案产出项应携带 Evidence::TracedInstall 且引用当前 trace_id"
        );
        assert!(
            report.items.iter().any(|i| i
                .location
                .display_path()
                .eq_ignore_ascii_case(&vc_dll.to_string_lossy())
                || i.location
                    .display_path()
                    .eq_ignore_ascii_case(&shared_rt_dir.to_string_lossy())),
            "共享 VCRuntime 组件应送入 SafetyEngine 接受审查"
        );

        let safety_ctx = SafetyContext::from_scan_context(&app, &scan_ctx);
        let evaluated = evaluate_leftovers(report.items, &safety_ctx);

        // 1) 主安装目录、快捷方式与 Run 值应被 TracedInstall 判为高置信度安全残留
        assert!(
            evaluated.high_program_residue.iter().any(|ev| {
                matches!(
                    &ev.item.location,
                    LeftoverLocation::Path(p) if *p == install_dir
                )
            }),
            "追踪新建的应用主安装目录应以 High 置信度进入 high_program_residue"
        );
        assert!(
            evaluated.high_program_residue.iter().any(|ev| {
                matches!(
                    &ev.item.location,
                    LeftoverLocation::Path(p) if *p == shortcut_file
                )
            }),
            "追踪新建的快捷方式应进入 high_program_residue"
        );
        assert!(
            evaluated.high_program_residue.iter().any(|ev| {
                matches!(
                    &ev.item.location,
                    LeftoverLocation::Registry {
                        key_path,
                        value_name: Some(v),
                        ..
                    } if key_path.eq_ignore_ascii_case(&run_reg_sub) && v == "DemoTracerAuto"
                )
            }),
            "追踪新建的 HKCU Run 启动项值应进入 high_program_residue"
        );

        // 2) 附带的 VCRuntime 必须被 CoreWhitelist 拦截到 Blocked
        assert!(
            evaluated.blocked.iter().any(|ev| {
                ev.item
                    .location
                    .display_path()
                    .to_ascii_lowercase()
                    .contains("vcruntime")
            }),
            "VCRuntime 共享运行库必须被 SafetyEngine 拦截为 Blocked"
        );

        // 3) 用户 Documents 下的 .sav 个人数据（无论折叠目录或文件自身）必须受到保护且不可进入 high_program_residue 默认勾选
        assert!(
            evaluated.personal_data.iter().any(|ev| {
                ev.item.data_nature == DataNature::PersonalData
                    && !ev.verdict.default_checked
                    && matches!(
                        &ev.item.location,
                        LeftoverLocation::Path(p) if *p == docs_save_dir || *p == save_file
                    )
            }) || evaluated.blocked.iter().any(|ev| {
                matches!(
                    &ev.item.location,
                    LeftoverLocation::Path(p) if *p == docs_save_dir || *p == save_file
                )
            }),
            "用户文档下的存档目录/文件必须作为 PersonalData 或受保护目录受到防误删保护"
        );
        assert!(
            !evaluated.high_program_residue.iter().any(|ev| {
                matches!(
                    &ev.item.location,
                    LeftoverLocation::Path(p) if *p == docs_save_dir || *p == save_file
                )
            }),
            "个人数据目录/文件绝不能进入 high_program_residue 自动勾选"
        );

        // 4) 对 high_program_residue 执行真实隔离清理，确认精确删除残留且不误删 VCRuntime 与用户存档
        let selected_ids: Vec<String> = evaluated
            .high_program_residue
            .iter()
            .filter(|e| e.verdict.default_checked)
            .map(|e| e.item.id.clone())
            .collect();
        let approved = evaluated
            .approve_by_ids(&selected_ids)
            .expect("approve high_program_residue ids");
        let plan = CleanupPlan::from_approved(app, approved);
        let cleanup_opts = CleanupOptions {
            dry_run: false,
            delete_mode: DeleteMode::Quarantine,
            quarantine_root: Some(quarantine_root),
            user_ctx: Some(scan_ctx.user_ctx.clone()),
            ..Default::default()
        };
        let tx = execute_cleanup(plan, &cleanup_opts, None).expect("execute_cleanup");
        assert!(tx.succeeded_count > 0);
        assert!(!install_dir.exists(), "应用残留目录应已被精准清理隔离");
        assert!(!shortcut_file.exists(), "桌面快捷方式残留应已被清理隔离");
        assert!(
            vc_dll.exists(),
            "受白名单保护的 vcruntime140.dll 必须保持完好"
        );
        assert!(save_file.exists(), "用户文档存档文件必须保持完好未被删除");
    }
}
