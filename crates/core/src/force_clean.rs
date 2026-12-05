//! 按文件夹 / `.exe` 强制清理、PE `VersionInfo` 虚拟锚点构造与路径最长前缀反查模块（P2-3）。
//!
//! 本模块提供四大核心能力：
//! 1. **最长前缀定位（[`locate_installed_app_by_path`]）**：
//!    对拖入或 `--locate` 传入的路径（支持 `.lnk` 快捷方式目标解析、`\\?\` 剥离与环境变量展开）
//!    与全部已安装软件的 `InstallLocation`、有效过滤后的 `DisplayIcon` 目录及 `UninstallString` 目录做
//!    不区分大小写的路径分量最长前缀匹配，多层嵌套时确保命中更精确的深层软件，且严格排除系统公共目录。
//! 2. **PE `VersionInfo` 与虚拟软件锚点构造（[`build_virtual_app_for_target`]）**：
//!    使用只读、大小受限的 `pelite` 解析主 `.exe`（或目录内自动遴选的主程序）的 `ProductName` /
//!    `CompanyName` / `FileDescription` / `FileVersion`，结合文件夹名称推断匹配词并生成虚拟 [`InstalledApp`]。
//! 3. **入口前置安全校验（[`validate_force_clean_target`]）**：
//!    强制经过 P1-4 `SafetyEngine` 的 KnownFolders/盘符根硬黑名单、核心白名单、跨软件 `PathPrefixTrie`、
//!    混装目录探测与同厂商共享目录保护，在扫描和清理之前即清晰拦截危险目标。
//! 4. **全链路预检与扫描编排（[`prepare_force_clean`]）**：
//!    串联定位建议 → 前置安全校验 → `leftovers::scan_leftovers`（含 P2-2 系统级对象）→
//!    `SafetyEngine` 五分组裁决，输出 [`LeftoverSession`] 供 UI/CLI 通过 `workflow::execute_checked_cleanup`
//!    落盘自管事务隔离区并支持 100% 一键还原。

use std::borrow::Cow;
use std::fs;
use std::path::{Path, PathBuf};

use thiserror::Error;

use crate::enrich::parse_display_icon;
use crate::leftovers::files::enumerate_dir;
use crate::leftovers::{
    COMMON_STOPWORDS, MatchTerms, ScanContext, clean_display_name, collapse_whitespace,
    is_generic_exe_name, is_valid_match_term, looks_like_version_token, resolve_lnk_target,
    scan_leftovers,
};
use crate::model::{
    AppCategory, Confidence, DataNature, Evidence, InstalledApp, LeftoverItem, LeftoverKind,
    LeftoverLocation, Scope, SourceKind,
};
use crate::safety::{
    CoreWhitelist, KnownFoldersBlacklist, NormalizedPath, SafetyContext, detect_mixed_install_dir,
    evaluate_leftovers, normalize_path, ordinal_eq,
};
use crate::uninstall::{
    PeFingerprint, expand_env, extract_pe_fingerprint, extract_pe_fingerprint_from_bytes,
    split_command,
};
use crate::workflow::{LeftoverSession, scan_and_evaluate};

/// 强制清理构造出的虚拟 [`InstalledApp::key_name`] 固定前缀（用于识别强制清理锚点）。
pub const FORCE_CLEAN_KEY_PREFIX: &str = "force_clean:";

/// 目录主程序探测时单层最多检查的目录项数量上限。
const MAX_PRIMARY_EXE_SCAN_ENTRIES: usize = 512;

/// 绝对禁止作为定位前缀匹配或强制清理目标的系统宿主可执行文件名（全小写）。
const SYSTEM_HOST_EXES: &[&str] = &[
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
    "reg.exe",
    "sc.exe",
    "schtasks.exe",
    "taskkill.exe",
    "wmic.exe",
    "conhost.exe",
    "svchost.exe",
];

/// 从 `DisplayIcon` 提取安装目录时需排除的纯资源库/驱动扩展名（全小写）。
const RESOURCE_BINARY_EXTS: &[&str] = &["dll", "ocx", "cpl", "mun", "sys", "drv", "tsp", "acm"];

/// 常见多软件共享容器目录名（全小写），不得视作单一软件名。
const GENERIC_CONTAINER_NAMES: &[&str] = &[
    "tools",
    "mytools",
    "my tools",
    "apps",
    "myapps",
    "my apps",
    "software",
    "softwares",
    "program",
    "programs",
    "portable",
    "portables",
    "green",
    "games",
    "my games",
    "utils",
    "utilities",
    "util",
    "common",
    "shared",
    "share",
    "bin",
    "opt",
    "data",
    "download",
    "downloads",
    "desktop",
    "documents",
    "pictures",
    "music",
    "videos",
    "images",
    "work",
    "workspace",
    "workspaces",
    "dev",
    "projects",
    "misc",
    "temp",
    "tmp",
    "root",
    "files",
    "scripts",
    "backup",
    "backups",
    "archive",
    "archives",
    "public",
    "new folder",
    "下载",
    "桌面",
    "文档",
    "图片",
    "音乐",
    "视频",
    "工作",
    "工具",
    "软件",
    "便携",
    "绿色软件",
    "游戏",
    "新建文件夹",
];

/// PE `ProductName` / `FileDescription` 中的常见无效占位词（全小写）。
const GENERIC_PE_PRODUCT_NAMES: &[&str] = &[
    "todo",
    "unknown",
    "application",
    "app",
    "program",
    "setup",
    "installer",
    "uninstaller",
    "launcher",
    "bootstrapper",
    "executable",
    "windows",
    "microsoft® windows® operating system",
    "microsoft windows operating system",
];

/// 判断一个 [`InstalledApp`] 是否为强制清理入口构造的虚拟锚点。
pub fn is_force_clean_anchor(app: &InstalledApp) -> bool {
    app.key_name.starts_with(FORCE_CLEAN_KEY_PREFIX)
        || app.source_badges.iter().any(|b| b == "强制清理")
}

/// 强制清理构建与预检过程中的错误类型。
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ForceCleanError {
    /// 目标路径为空、相对路径、包含 `..` 或格式非法。
    #[error("目标路径无效：{0}")]
    InvalidPath(String),

    /// 无法打开或解析 `.lnk` 快捷方式，或快捷方式未指向有效目标。
    #[error("无法解析快捷方式目标：{0}")]
    ShortcutResolve(String),

    /// 目标文件或文件夹在磁盘上不存在。
    #[error("目标路径不存在：{0}")]
    TargetNotFound(String),

    /// 传入文件既不是目录，也不是 `.exe` 或 `.lnk`。
    #[error("仅支持清理文件夹、.exe 可执行文件或 .lnk 快捷方式：{0}")]
    UnsupportedTargetType(String),
}

/// 入口前置安全校验阻断分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ForceCleanBlockKind {
    /// 路径格式非法、相对路径、包含 `..` 或 `.lnk` 无法解析。
    InvalidPath,
    /// 命中 KnownFolders / 盘符根目录 / `Windows` / `Program Files` / 用户目录等硬黑名单。
    Blacklist,
    /// 命中内置核心保护白名单（系统基建、运行库、WebView2、驱动组件等）。
    Whitelist,
    /// 命中跨软件路径前缀树（目标目录包含其他已安装软件或与之重合）。
    ConflictWithInstalledApps,
    /// 检测到多软件混装目录（含多个带 `.exe` 的无关子目录或根目录平铺多个无关 `.exe`）。
    MixedInstallDir,
    /// 命中同厂商公共父目录保护。
    SharedPublisherDir,
}

impl ForceCleanBlockKind {
    /// 返回阻断类别的简体中文短标签。
    pub fn label(self) -> &'static str {
        match self {
            ForceCleanBlockKind::InvalidPath => "路径无效",
            ForceCleanBlockKind::Blacklist => "受保护系统/用户目录",
            ForceCleanBlockKind::Whitelist => "核心保护白名单",
            ForceCleanBlockKind::ConflictWithInstalledApps => "包含其他已安装软件",
            ForceCleanBlockKind::MixedInstallDir => "多软件混装目录",
            ForceCleanBlockKind::SharedPublisherDir => "同厂商公共父目录",
        }
    }
}

/// 强制清理入口前置安全校验失败时的阻止原因。
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct ForceCleanBlockedReason {
    /// 阻断类别。
    pub kind: ForceCleanBlockKind,
    /// 面向用户与界面红字警告展示的简体中文阻断原因。
    pub message: String,
    /// 若因与其他已安装软件冲突被阻止，列出相关软件名。
    pub conflicting_apps: Vec<String>,
}

impl ForceCleanBlockedReason {
    pub fn new(kind: ForceCleanBlockKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            conflicting_apps: Vec::new(),
        }
    }
}

/// 路径反查命中已安装软件时的来源字段类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LocateMatchSource {
    /// 命中 `InstallLocation`。
    InstallLocation,
    /// 命中 `DisplayIcon` 所在目录。
    DisplayIconDir,
    /// 命中 `UninstallString` 所在目录。
    UninstallStringDir,
    /// 命中 `QuietUninstallString` 所在目录。
    QuietUninstallStringDir,
}

impl LocateMatchSource {
    /// 返回来源字段的简体中文标签。
    pub fn label(self) -> &'static str {
        match self {
            LocateMatchSource::InstallLocation => "InstallLocation",
            LocateMatchSource::DisplayIconDir => "DisplayIcon 所在目录",
            LocateMatchSource::UninstallStringDir => "UninstallString 所在目录",
            LocateMatchSource::QuietUninstallStringDir => "QuietUninstallString 所在目录",
        }
    }

    fn priority(self) -> u8 {
        match self {
            LocateMatchSource::InstallLocation => 4,
            LocateMatchSource::DisplayIconDir => 3,
            LocateMatchSource::UninstallStringDir => 2,
            LocateMatchSource::QuietUninstallStringDir => 1,
        }
    }
}

/// 路径最长前缀反查定位到的已安装软件详情。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocateMatch {
    /// 命中的软件在输入 `apps` 切片中的下标。
    pub app_index: usize,
    /// 命中的已安装软件记录副本。
    pub app: InstalledApp,
    /// 命中的软件元数据来源字段。
    pub matched_source: LocateMatchSource,
    /// 命中的基准目录（规范化后）。
    pub matched_dir: PathBuf,
    /// 命中基准目录的路径分量深度（越深越精确）。
    pub matched_depth: usize,
    /// 经过环境变量展开、规范化（以及 `.lnk` 目标解析）后的最终路径。
    pub resolved_target: PathBuf,
    /// 若输入为 `.lnk` 快捷方式，记录规范化后的原 `.lnk` 路径。
    pub shortcut_path: Option<PathBuf>,
}

/// 从 PE 文件 `.rsrc` 资源段提取的只读版本信息。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeVersionInfo {
    /// 产品名称（`ProductName`）。
    pub product_name: Option<String>,
    /// 发布者 / 公司名称（`CompanyName`）。
    pub company_name: Option<String>,
    /// 文件描述（`FileDescription`）。
    pub file_description: Option<String>,
    /// 文件版本号（`FileVersion`，优先取 `StringFileInfo`，缺失时回退固定结构 `dwFileVersion`）。
    pub file_version: Option<String>,
    /// 产品版本号（`ProductVersion`）。
    pub product_version: Option<String>,
    /// 内部名称（`InternalName`）。
    pub internal_name: Option<String>,
    /// 原始文件名（`OriginalFilename`）。
    pub original_filename: Option<String>,
}

impl PeVersionInfo {
    fn from_fingerprint(fp: PeFingerprint) -> Self {
        Self {
            product_name: fp.product_name,
            company_name: fp.company_name,
            file_description: fp.file_description,
            file_version: fp.file_version,
            product_version: fp.product_version,
            internal_name: fp.internal_name,
            original_filename: fp.original_filename,
        }
    }

    /// 判断是否未提取出任何非空版本文本字段。
    pub fn is_empty(&self) -> bool {
        self.product_name.is_none()
            && self.company_name.is_none()
            && self.file_description.is_none()
            && self.file_version.is_none()
            && self.product_version.is_none()
            && self.internal_name.is_none()
            && self.original_filename.is_none()
    }
}

/// 强制清理完整预检、虚拟锚点构造与全链路扫描裁决结果。
#[derive(Debug, Clone)]
pub struct ForceCleanInspectResult {
    /// 调用方传入的原始路径。
    pub raw_target: PathBuf,
    /// 规范化与 `.lnk` 解析后的目标路径（若有效）。
    pub resolved_target: Option<PathBuf>,
    /// 若输入为 `.lnk` 快捷方式，记录解析前的 `.lnk` 路径。
    pub shortcut_path: Option<PathBuf>,
    /// 解析出的目标锚点目录（`InstallLocation` 候选）。
    pub target_dir: Option<PathBuf>,
    /// 若在当前已安装列表中命中相应软件，返回最长前缀匹配详情供界面提示定位。
    pub located_match: Option<LocateMatch>,
    /// 输入 `.exe` 或从目录中选出的主 `.exe` 路径。
    pub main_exe: Option<PathBuf>,
    /// 主 `.exe` 的 PE `VersionInfo` 提取结果。
    pub pe_version_info: Option<PeVersionInfo>,
    /// 构造出的虚拟 `InstalledApp`（标记为强制清理锚点）。
    pub virtual_app: Option<InstalledApp>,
    /// 入口前置安全校验结果：`Ok(合法目录)` 或 `Err(中文阻止原因)`。
    pub precheck: Result<PathBuf, ForceCleanBlockedReason>,
    /// 若安全校验通过，包含全链路残留扫描 + 5 分组裁决后的交互会话。
    pub session: Option<LeftoverSession>,
}

/// 根据磁盘路径（支持 `.lnk` 快捷方式、`.exe` 或文件夹）在已安装软件中执行最长前缀反查定位。
///
/// - 规范化输入路径（展开环境变量、剥离 `\\?\` / `\\?\UNC\` 与引号、大小写不敏感按路径分量比对）；
/// - 若输入为 `.lnk` 文件，先复用 [`resolve_lnk_target`] 解析快捷方式目标后再匹配；
/// - 依次比对每款软件的 `InstallLocation`、有效过滤后的 `DisplayIcon` 所在目录、
///   `UninstallString` / `QuietUninstallString` 所在目录；
/// - 严格排除盘符根目录、`Windows` / `System32` / `SysWOW64` / `Program Files` / `Users` / `AppData`
///   等通用系统及用户根目录，避免错误抢占；
/// - 存在多层嵌套安装目录时（如 `D:\Apps\Suite` 与 `D:\Apps\Suite\Plugin`），保证命中路径更深、更精确的软件。
pub fn locate_installed_app_by_path(
    target_path: &Path,
    apps: &[InstalledApp],
) -> Option<LocateMatch> {
    let blacklist = KnownFoldersBlacklist::capture_current();
    locate_installed_app_by_path_with_blacklist(target_path, apps, &blacklist)
}

/// 使用显式传入 [`KnownFoldersBlacklist`] 的纯最长前缀定位入口（便于单元测试隔离本机环境）。
pub fn locate_installed_app_by_path_with_blacklist(
    target_path: &Path,
    apps: &[InstalledApp],
    blacklist: &KnownFoldersBlacklist,
) -> Option<LocateMatch> {
    let resolved = resolve_input_target(target_path).ok()?;
    locate_with_resolved(&resolved, apps, blacklist)
}

fn locate_with_resolved(
    resolved: &ResolvedInput,
    apps: &[InstalledApp],
    blacklist: &KnownFoldersBlacklist,
) -> Option<LocateMatch> {
    let target_norm = &resolved.resolved_norm;

    let mut best: Option<(LocateRank, LocateMatch)> = None;

    for (app_index, app) in apps.iter().enumerate() {
        let candidates = extract_locate_candidates(app, blacklist);
        if candidates.is_empty() {
            continue;
        }
        let cat_prio = locate_category_priority(app);
        let scope_prio = locate_scope_priority(app.scope);

        for cand in candidates {
            if !target_norm.starts_with_components(&cand.dir) {
                continue;
            }
            let depth = cand.dir.components().len();
            let exact_file_bonus =
                u8::from(cand.exact_file.as_ref().is_some_and(|f| f == target_norm));
            let rank = LocateRank {
                depth,
                exact_file_bonus,
                source_priority: cand.source.priority(),
                category_priority: cat_prio,
                scope_priority: scope_prio,
                name_tie_break: app.display_name().to_lowercase(),
            };

            let should_replace = match &best {
                None => true,
                Some((best_rank, _)) => rank.is_better_than(best_rank),
            };
            if should_replace {
                let candidate_match = LocateMatch {
                    app_index,
                    app: app.clone(),
                    matched_source: cand.source,
                    matched_dir: cand.dir.to_path_buf(),
                    matched_depth: depth,
                    resolved_target: target_norm.to_path_buf(),
                    shortcut_path: resolved.shortcut_path.clone(),
                };
                best = Some((rank, candidate_match));
            }
        }
    }

    best.map(|(_, m)| m)
}

/// 从内存 PE 字节流安全解析 `VersionInfo`（供纯单测与受限内存读取使用；越界、非 PE 或畸形资源均不会崩溃）。
pub fn extract_pe_version_info_from_bytes(bytes: &[u8]) -> Option<PeVersionInfo> {
    extract_pe_fingerprint_from_bytes(bytes).map(PeVersionInfo::from_fingerprint)
}

/// 从磁盘 PE 文件（`.exe`）有界读取头部与 `.rsrc` 资源段提取 `VersionInfo`（绝不读取整文件大体积载荷）。
pub fn extract_pe_version_info(path: &Path) -> Option<PeVersionInfo> {
    extract_pe_fingerprint(path).map(PeVersionInfo::from_fingerprint)
}

/// 从目标目录路径推断简洁的软件名称（剥离 `bin`/`app`/`x64` 等末尾通用目录与版本号、便携后缀）。
pub fn infer_app_name_from_dir_name(dir: &Path) -> Option<String> {
    let norm = normalize_path_with_env(dir).ok()?;
    if norm.is_root() || is_structural_system_or_known_root(&norm) {
        return None;
    }

    let comps = norm.components();
    if comps.len() < 2 {
        return None;
    }

    // 自底向上跳过 `bin` / `app` / `current` / `x64` / 版本目录等末级通用外壳层，但绝不回退进系统/容器根目录。
    let mut idx = comps.len() - 1;
    while idx >= 1 {
        let seg = &comps[idx];
        let seg_lower = seg.trim().to_ascii_lowercase();
        let is_generic_sub = matches!(
            seg_lower.as_str(),
            "bin"
                | "app"
                | "current"
                | "x64"
                | "x86"
                | "win64"
                | "win32"
                | "amd64"
                | "arm64"
                | "release"
                | "debug"
        ) || looks_like_version_token(&seg_lower);

        if is_generic_sub && idx > 1 {
            // 仅当上一级目录不是系统/公共根目录时才继续向上取名字
            let parent_is_system = is_protected_parent_segment(&comps[idx - 1]);
            if !parent_is_system {
                idx -= 1;
                continue;
            }
        }
        break;
    }

    let raw_leaf = comps[idx].trim();
    if raw_leaf.is_empty() {
        return None;
    }
    let cleaned = strip_portable_and_version_tokens(raw_leaf);
    let candidate = if !cleaned.is_empty() {
        cleaned
    } else {
        collapse_whitespace(raw_leaf)
    };
    let lower = candidate.to_lowercase();
    if COMMON_STOPWORDS.contains(&lower.as_str())
        || GENERIC_CONTAINER_NAMES.contains(&lower.as_str())
    {
        return None;
    }
    if candidate.is_empty() {
        None
    } else {
        Some(candidate)
    }
}

/// 在目标目录（及其 `bin`/`app` 子目录）中遴选最可能的主 `.exe` 可执行文件。
///
/// 优先跳过通用卸载器/更新器（`unins*.exe`、`setup.exe`、`update.exe` 等），
/// 优先选择名称与目录名相近或位于根目录且体积较大的 `.exe`。
pub fn select_primary_exe_in_dir(dir: &Path) -> Option<PathBuf> {
    if !dir.is_dir() {
        return None;
    }
    let dir_hint = infer_app_name_from_dir_name(dir)
        .or_else(|| dir.file_name().and_then(|n| n.to_str()).map(str::to_owned))
        .unwrap_or_default()
        .to_lowercase();

    let mut candidates: Vec<(i32, u64, PathBuf)> = Vec::new();
    collect_exe_candidates_in_layer(dir, true, &dir_hint, &mut candidates);

    // 若根目录无有效非通用 .exe，再浅层检查 `bin` / `app` 子目录
    let has_non_generic_root = candidates.iter().any(|(score, _, _)| *score >= 0);
    if !has_non_generic_root {
        for sub in ["bin", "app"] {
            let sub_dir = dir.join(sub);
            if sub_dir.is_dir() {
                collect_exe_candidates_in_layer(&sub_dir, false, &dir_hint, &mut candidates);
            }
        }
    }

    candidates.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.2.cmp(&b.2))
    });

    candidates.into_iter().next().map(|(_, _, p)| p)
}

/// 针对指定路径（`.exe`、`.lnk` 或文件夹）读取 PE `VersionInfo` 并构造强制清理用的虚拟 [`InstalledApp`]。
pub fn build_virtual_app_for_target(target_path: &Path) -> Result<InstalledApp, ForceCleanError> {
    let details = build_virtual_app_details(target_path)?;
    Ok(details.virtual_app)
}

/// 对强制清理目标文件夹（或目标文件所在目录）执行入口前置安全校验。
///
/// 严格执行 P1-4 `SafetyEngine` 全部核心门槛：
/// 1. 路径规范化校验（拒绝空路径、相对路径、设备命名空间及 `..`）；
/// 2. KnownFolders + 盘符根目录 + `Windows` / `Program Files` / `ProgramData` / `Users` / `AppData` 硬黑名单；
/// 3. 内置核心保护白名单（含路径与目标软件元数据）；
/// 4. 跨软件 `PathPrefixTrie` 排他校验（禁止选择包含其他已安装软件的公共父目录或重合目录）；
/// 5. 多软件混装目录启发式检测与同厂商公共父目录保护。
pub fn validate_force_clean_target(
    target_path: &Path,
    ctx: &SafetyContext,
) -> Result<PathBuf, ForceCleanBlockedReason> {
    let resolved = match resolve_input_target(target_path) {
        Ok(r) => r,
        Err(err) => {
            return Err(ForceCleanBlockedReason::new(
                ForceCleanBlockKind::InvalidPath,
                err.to_string(),
            ));
        }
    };
    if is_single_file_exe_in_non_dedicated_dir(&resolved.resolved_norm, Some(&ctx.blacklist)) {
        return validate_single_file_target(&resolved, ctx);
    }
    validate_resolved_target(&resolved, ctx)
}

fn validate_single_file_target(
    resolved: &ResolvedInput,
    ctx: &SafetyContext,
) -> Result<PathBuf, ForceCleanBlockedReason> {
    let norm_input = &resolved.resolved_norm;

    // 1) 硬黑名单与系统核心目录树（单文件模式绝不允许删除 Windows / System32 / Program Files 等系统目录下的文件）
    if let Some(hit) = ctx.blacklist.check_path(norm_input) {
        return Err(ForceCleanBlockedReason::new(
            ForceCleanBlockKind::Blacklist,
            format!(
                "命中受保护目录硬黑名单（{}）：{}，禁止强制清理",
                hit.label,
                norm_input.as_str()
            ),
        ));
    }
    if let Some(sys_label) = protected_system_tree_for_single_file(norm_input) {
        return Err(ForceCleanBlockedReason::new(
            ForceCleanBlockKind::Blacklist,
            format!(
                "目标文件位于受保护系统核心目录（{sys_label}）：{}，禁止强制清理",
                norm_input.as_str()
            ),
        ));
    }

    // 2) 核心白名单（文件路径与虚拟应用元数据）
    if let Some(hit) = ctx.whitelist.check_path(norm_input) {
        return Err(ForceCleanBlockedReason::new(
            ForceCleanBlockKind::Whitelist,
            hit.reason,
        ));
    }
    if let Some(hit) = ctx.whitelist.check_app_metadata(&ctx.target_app) {
        return Err(ForceCleanBlockedReason::new(
            ForceCleanBlockKind::Whitelist,
            hit.reason,
        ));
    }

    // 3) 跨软件路径前缀树排他校验（禁止强制清理已注册软件目录内的可执行文件）
    if let Some(conflict) = ctx.trie.conflicts(norm_input.as_path()) {
        return Err(ForceCleanBlockedReason {
            kind: ForceCleanBlockKind::ConflictWithInstalledApps,
            message: conflict.describe(),
            conflicting_apps: conflict.conflicting_apps,
        });
    }

    Ok(norm_input.to_path_buf())
}

fn validate_resolved_target(
    resolved: &ResolvedInput,
    ctx: &SafetyContext,
) -> Result<PathBuf, ForceCleanBlockedReason> {
    let norm_input = &resolved.resolved_norm;
    let norm_dir = resolve_target_dir_norm(norm_input)?;

    // 1) 硬黑名单（KnownFolders + 盘符根/UNC 根 + 跨盘符结构化系统根目录兜底）
    if let Some(hit) = ctx.blacklist.check_path(&norm_dir) {
        return Err(ForceCleanBlockedReason::new(
            ForceCleanBlockKind::Blacklist,
            format!(
                "命中受保护目录硬黑名单（{}）：{}，禁止强制清理该目录",
                hit.label,
                norm_dir.as_str()
            ),
        ));
    }
    if let Some(struct_label) = structural_system_root_label(&norm_dir) {
        return Err(ForceCleanBlockedReason::new(
            ForceCleanBlockKind::Blacklist,
            format!(
                "命中受保护系统/用户核心目录（{struct_label}）：{}，禁止强制清理该目录",
                norm_dir.as_str()
            ),
        ));
    }

    // 2) 核心保护白名单（输入文件、目标目录及虚拟/目标应用元数据）
    if norm_input != &norm_dir
        && let Some(hit) = ctx.whitelist.check_path(norm_input)
    {
        return Err(ForceCleanBlockedReason::new(
            ForceCleanBlockKind::Whitelist,
            hit.reason,
        ));
    }
    if let Some(hit) = ctx.whitelist.check_path(&norm_dir) {
        return Err(ForceCleanBlockedReason::new(
            ForceCleanBlockKind::Whitelist,
            hit.reason,
        ));
    }
    if let Some(hit) = ctx.whitelist.check_app_metadata(&ctx.target_app) {
        return Err(ForceCleanBlockedReason::new(
            ForceCleanBlockKind::Whitelist,
            hit.reason,
        ));
    }

    // 3) 跨软件路径前缀树排他校验（禁止选中包含其他已安装软件的父目录或重合目录）
    if let Some(conflict) = ctx.trie.conflicts(norm_dir.as_path()) {
        return Err(ForceCleanBlockedReason {
            kind: ForceCleanBlockKind::ConflictWithInstalledApps,
            message: conflict.describe(),
            conflicting_apps: conflict.conflicting_apps,
        });
    }

    // 4) 多软件混装目录探测：
    //    - 先用 ctx.target_terms 检验；
    //    - 若无任何 .exe / 卸载器确认该目录属于单一应用，且目录本身未以自身有效 PE 确认身份，
    //      额外用空词表防绕过复检一次，防止“仅靠目录名自身”绕过 3 子目录 / 4 根目录 exe 混装探测。
    if let Some(mixed) = detect_mixed_install_dir(norm_dir.as_path(), &ctx.target_terms) {
        return Err(ForceCleanBlockedReason::new(
            ForceCleanBlockKind::MixedInstallDir,
            mixed.describe(),
        ));
    }
    if should_double_check_mixed_without_dir_name(&norm_dir, ctx)
        && let Some(mixed) =
            detect_mixed_install_dir(norm_dir.as_path(), &crate::leftovers::MatchTerms::default())
    {
        return Err(ForceCleanBlockedReason::new(
            ForceCleanBlockKind::MixedInstallDir,
            mixed.describe(),
        ));
    }

    // 5) 同厂商公共父目录保护（例如仅命中发布者名称但目录下存在其他子目录或同厂商其他软件）
    if ctx.is_shared_publisher_dir(&norm_dir) {
        let leaf = norm_dir.leaf_name().unwrap_or(norm_dir.as_str());
        return Err(ForceCleanBlockedReason::new(
            ForceCleanBlockKind::SharedPublisherDir,
            format!(
                "目录 \"{leaf}\" 属于同厂商公共父目录，其下可能包含同厂商其他软件文件，禁止作为强制清理目标"
            ),
        ));
    }

    Ok(norm_dir.to_path_buf())
}

/// 轻量预检强制清理目标（只执行定位反查 + 安全拦截 + PE `VersionInfo` 虚拟锚点预览，不扫描全盘残留）。
pub fn inspect_force_clean_preview(
    raw_target: &Path,
    apps: &[InstalledApp],
    scan_ctx: &ScanContext,
) -> ForceCleanInspectResult {
    inspect_force_clean_impl(raw_target, apps, scan_ctx, false)
}

/// 完整强制清理预检与全链路扫描入口（供 UI 与 CLI 复用）。
///
/// 执行流程：
/// 1. 使用 [`locate_installed_app_by_path`] 对 `raw_target` 做定位建议（同时支持 `.lnk` 解析）；
/// 2. 在触盘枚举 PE 前先执行基础目录黑名单/白名单/前缀树快速拦截（避免扫描 `C:\` 或 `C:\Windows`）；
/// 3. 调用 [`build_virtual_app_for_target`] 解析目标文件/目录并提取 PE `VersionInfo` 构造虚拟 [`InstalledApp`]；
/// 4. 使用 [`SafetyContext::from_scan_context`] 构建完整上下文并通过 [`validate_force_clean_target`] 校验；
/// 5. 通过 [`scan_and_evaluate`] 执行全链路残留扫描（含 P2-2 系统级对象）与 5 分组裁决，返回 [`LeftoverSession`]。
pub fn prepare_force_clean(
    raw_target: &Path,
    apps: &[InstalledApp],
    scan_ctx: &ScanContext,
) -> ForceCleanInspectResult {
    inspect_force_clean_impl(raw_target, apps, scan_ctx, true)
}

fn inspect_force_clean_impl(
    raw_target: &Path,
    apps: &[InstalledApp],
    scan_ctx: &ScanContext,
    run_scan: bool,
) -> ForceCleanInspectResult {
    let locate_apps = if apps.is_empty() {
        &scan_ctx.installed_apps
    } else {
        apps
    };
    let effective_scan_ctx: Cow<'_, ScanContext> =
        if scan_ctx.installed_apps.is_empty() && !apps.is_empty() {
            let mut cloned = scan_ctx.clone();
            cloned.installed_apps = apps.to_vec();
            Cow::Owned(cloned)
        } else {
            Cow::Borrowed(scan_ctx)
        };

    let resolved = match resolve_input_target(raw_target) {
        Ok(r) => r,
        Err(err) => {
            return ForceCleanInspectResult {
                raw_target: raw_target.to_path_buf(),
                resolved_target: None,
                shortcut_path: None,
                target_dir: None,
                located_match: None,
                main_exe: None,
                pe_version_info: None,
                virtual_app: None,
                precheck: Err(ForceCleanBlockedReason::new(
                    ForceCleanBlockKind::InvalidPath,
                    err.to_string(),
                )),
                session: None,
            };
        }
    };

    // 构建与 effective_scan_ctx 一致的黑名单用于定位过滤
    let mut locate_bl = KnownFoldersBlacklist::from_user_context(&effective_scan_ctx.user_ctx);
    merge_scan_ctx_roots_into_blacklist(&mut locate_bl, &effective_scan_ctx);
    let located_match = locate_with_resolved(&resolved, locate_apps, &locate_bl);

    // 判断是否为位于非专属/混装/通用容器目录（例如 D:\下载\rufus.exe、D:\Work\tool.exe）的单文件 .exe：
    // 此类目标绝不将父目录提升为 InstallLocation，仅校验与清理该单文件本体及其专属 AppData/注册表残留。
    let single_file_candidate =
        is_single_file_exe_in_non_dedicated_dir(&resolved.resolved_norm, Some(&locate_bl));

    if !single_file_candidate {
        let early_dir = match resolve_target_dir_norm(&resolved.resolved_norm) {
            Ok(d) => d,
            Err(reason) => {
                return ForceCleanInspectResult {
                    raw_target: raw_target.to_path_buf(),
                    resolved_target: Some(resolved.resolved_norm.to_path_buf()),
                    shortcut_path: resolved.shortcut_path,
                    target_dir: None,
                    located_match,
                    main_exe: None,
                    pe_version_info: None,
                    virtual_app: None,
                    precheck: Err(reason),
                    session: None,
                };
            }
        };

        // 先做 O(1) 词汇层面黑名单/白名单/前缀树预检，命中受保护根目录时直接阻断而不扫描其内容。
        let prelim_app = InstalledApp {
            key_name: format!("{FORCE_CLEAN_KEY_PREFIX}prelim"),
            install_location: early_dir.as_str().to_owned(),
            source_kind: SourceKind::Portable,
            source_badges: vec!["强制清理".to_owned()],
            ..Default::default()
        };
        let prelim_safety = SafetyContext::from_scan_context(&prelim_app, &effective_scan_ctx);
        if let Err(blocked) = prelim_hard_gates(&resolved.resolved_norm, &early_dir, &prelim_safety)
        {
            return ForceCleanInspectResult {
                raw_target: raw_target.to_path_buf(),
                resolved_target: Some(resolved.resolved_norm.to_path_buf()),
                shortcut_path: resolved.shortcut_path,
                target_dir: Some(early_dir.to_path_buf()),
                located_match,
                main_exe: None,
                pe_version_info: None,
                virtual_app: None,
                precheck: Err(blocked),
                session: None,
            };
        }
    } else {
        // 单文件模式仍先对文件自身执行白名单/系统目录/跨软件前缀树硬拦截，防止读取受保护系统二进制。
        let prelim_app = InstalledApp {
            key_name: format!("{FORCE_CLEAN_KEY_PREFIX}prelim_single"),
            source_kind: SourceKind::Portable,
            source_badges: vec!["强制清理".to_owned()],
            ..Default::default()
        };
        let prelim_safety = SafetyContext::from_scan_context(&prelim_app, &effective_scan_ctx);
        if let Err(blocked) = validate_single_file_target(&resolved, &prelim_safety) {
            return ForceCleanInspectResult {
                raw_target: raw_target.to_path_buf(),
                resolved_target: Some(resolved.resolved_norm.to_path_buf()),
                shortcut_path: resolved.shortcut_path,
                target_dir: None,
                located_match,
                main_exe: Some(resolved.resolved_norm.to_path_buf()),
                pe_version_info: None,
                virtual_app: None,
                precheck: Err(blocked),
                session: None,
            };
        }
    }

    // 构造虚拟 InstalledApp（提取 PE VersionInfo 与主 exe）
    let built = match build_virtual_app_from_resolved_with_blacklist(&resolved, Some(&locate_bl)) {
        Ok(b) => b,
        Err(err) => {
            return ForceCleanInspectResult {
                raw_target: raw_target.to_path_buf(),
                resolved_target: Some(resolved.resolved_norm.to_path_buf()),
                shortcut_path: resolved.shortcut_path,
                target_dir: None,
                located_match,
                main_exe: None,
                pe_version_info: None,
                virtual_app: None,
                precheck: Err(ForceCleanBlockedReason::new(
                    ForceCleanBlockKind::InvalidPath,
                    err.to_string(),
                )),
                session: None,
            };
        }
    };

    let safety_ctx = SafetyContext::from_scan_context(&built.virtual_app, &effective_scan_ctx);
    let precheck = if built.single_file_mode {
        validate_single_file_target(&resolved, &safety_ctx)
    } else {
        validate_resolved_target(&resolved, &safety_ctx)
    };
    if precheck.is_err() || !run_scan {
        return ForceCleanInspectResult {
            raw_target: raw_target.to_path_buf(),
            resolved_target: Some(resolved.resolved_norm.to_path_buf()),
            shortcut_path: resolved.shortcut_path,
            target_dir: built.target_dir,
            located_match,
            main_exe: built.main_exe,
            pe_version_info: built.pe_version_info,
            virtual_app: Some(built.virtual_app),
            precheck,
            session: None,
        };
    }

    let session = if built.single_file_mode {
        let mut report = scan_leftovers(&built.virtual_app, &effective_scan_ctx);
        if let Some(ref exe_path) = built.main_exe {
            let exe_norm = normalize_path(exe_path).ok();
            let already_listed = report.items.iter().any(|it| match &it.location {
                LeftoverLocation::Path(p) => {
                    exe_norm
                        .as_ref()
                        .is_some_and(|en| normalize_path(p).is_ok_and(|pn| pn == *en))
                        || ordinal_eq(&p.to_string_lossy(), &exe_path.to_string_lossy())
                }
                _ => false,
            });
            if !already_listed && exe_path.is_file() {
                let exe_name = exe_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("target.exe")
                    .to_owned();
                let size_bytes = fs::metadata(exe_path).map_or(0, |m| m.len());
                report.items.insert(
                    0,
                    LeftoverItem {
                        id: format!(
                            "fc_single_{}",
                            exe_path.to_string_lossy().to_ascii_lowercase()
                        ),
                        kind: LeftoverKind::File,
                        location: LeftoverLocation::Path(exe_path.clone()),
                        size_bytes,
                        confidence: Confidence::Unknown,
                        data_nature: DataNature::Unknown,
                        evidence: vec![Evidence::ExecutableNameMatch { exe_name }],
                    },
                );
            }
        }
        let evaluated = evaluate_leftovers(report.items, &safety_ctx);
        LeftoverSession::new(
            built.virtual_app.clone(),
            evaluated,
            report.elapsed,
            report.skipped_reasons,
        )
    } else {
        scan_and_evaluate(&built.virtual_app, &effective_scan_ctx, &safety_ctx, None)
    };

    ForceCleanInspectResult {
        raw_target: raw_target.to_path_buf(),
        resolved_target: Some(resolved.resolved_norm.to_path_buf()),
        shortcut_path: resolved.shortcut_path,
        target_dir: built.target_dir,
        located_match,
        main_exe: built.main_exe,
        pe_version_info: built.pe_version_info,
        virtual_app: Some(built.virtual_app),
        precheck,
        session: Some(session),
    }
}

// ============================================================================
// 内部实现细节
// ============================================================================

struct ResolvedInput {
    resolved_norm: NormalizedPath,
    shortcut_path: Option<PathBuf>,
}

struct BuiltVirtualApp {
    virtual_app: InstalledApp,
    target_dir: Option<PathBuf>,
    main_exe: Option<PathBuf>,
    pe_version_info: Option<PeVersionInfo>,
    single_file_mode: bool,
}

struct LocateCandidate {
    dir: NormalizedPath,
    exact_file: Option<NormalizedPath>,
    source: LocateMatchSource,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LocateRank {
    depth: usize,
    exact_file_bonus: u8,
    source_priority: u8,
    category_priority: u8,
    scope_priority: u8,
    name_tie_break: String,
}

impl LocateRank {
    fn is_better_than(&self, other: &Self) -> bool {
        (
            self.depth,
            self.exact_file_bonus,
            self.source_priority,
            self.category_priority,
            self.scope_priority,
        ) > (
            other.depth,
            other.exact_file_bonus,
            other.source_priority,
            other.category_priority,
            other.scope_priority,
        ) || ((
            self.depth,
            self.exact_file_bonus,
            self.source_priority,
            self.category_priority,
            self.scope_priority,
        ) == (
            other.depth,
            other.exact_file_bonus,
            other.source_priority,
            other.category_priority,
            other.scope_priority,
        ) && self.name_tie_break < other.name_tie_break)
    }
}

fn resolve_input_target(raw_path: &Path) -> Result<ResolvedInput, ForceCleanError> {
    let norm_input = normalize_path_with_env(raw_path)?;
    let is_lnk = norm_input
        .as_path()
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("lnk"));

    if !is_lnk {
        return Ok(ResolvedInput {
            resolved_norm: norm_input,
            shortcut_path: None,
        });
    }

    let resolved = resolve_lnk_target(norm_input.as_path())
        .map_err(|e| ForceCleanError::ShortcutResolve(e.to_string()))?
        .ok_or_else(|| {
            ForceCleanError::ShortcutResolve(format!(
                "快捷方式未包含有效的本地目标路径：{}",
                norm_input.as_str()
            ))
        })?;

    let resolved_norm = normalize_path_with_env(&resolved)?;
    Ok(ResolvedInput {
        resolved_norm,
        shortcut_path: Some(norm_input.to_path_buf()),
    })
}

fn normalize_path_with_env(raw_path: &Path) -> Result<NormalizedPath, ForceCleanError> {
    let raw_str = raw_path
        .to_str()
        .ok_or_else(|| ForceCleanError::InvalidPath("路径包含无效 UTF-16 字符".to_owned()))?;
    let trimmed = raw_str.trim().trim_matches('"').trim();
    if trimmed.is_empty() {
        return Err(ForceCleanError::InvalidPath("路径不能为空".to_owned()));
    }
    let expanded = expand_env(trimmed);
    let clean = expanded.trim().trim_matches('"').trim();
    if clean.is_empty() {
        return Err(ForceCleanError::InvalidPath("路径不能为空".to_owned()));
    }
    normalize_path(Path::new(clean)).map_err(|e| ForceCleanError::InvalidPath(e.to_string()))
}

fn resolve_target_dir_norm(
    norm_input: &NormalizedPath,
) -> Result<NormalizedPath, ForceCleanBlockedReason> {
    let p = norm_input.as_path();
    let dir_path = if p.is_file() {
        p.parent().ok_or_else(|| {
            ForceCleanBlockedReason::new(
                ForceCleanBlockKind::InvalidPath,
                format!("无法确定文件所在父目录：{}", norm_input.as_str()),
            )
        })?
    } else if p.is_dir() {
        p
    } else {
        // 路径尚不存在（例如单测传入虚拟路径，或已删安装目录）：
        // 若具备 .exe / .lnk 后缀按其父目录校验，否则按目录路径本身校验。
        let looks_like_file = p
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("exe") || e.eq_ignore_ascii_case("lnk"));
        if looks_like_file {
            p.parent().ok_or_else(|| {
                ForceCleanBlockedReason::new(
                    ForceCleanBlockKind::InvalidPath,
                    format!("无法确定文件所在父目录：{}", norm_input.as_str()),
                )
            })?
        } else {
            p
        }
    };

    normalize_path(dir_path)
        .map_err(|e| ForceCleanBlockedReason::new(ForceCleanBlockKind::InvalidPath, e.to_string()))
}

fn prelim_hard_gates(
    norm_input: &NormalizedPath,
    norm_dir: &NormalizedPath,
    ctx: &SafetyContext,
) -> Result<(), ForceCleanBlockedReason> {
    if let Some(hit) = ctx.blacklist.check_path(norm_dir) {
        return Err(ForceCleanBlockedReason::new(
            ForceCleanBlockKind::Blacklist,
            format!(
                "命中受保护目录硬黑名单（{}）：{}，禁止强制清理该目录",
                hit.label,
                norm_dir.as_str()
            ),
        ));
    }
    if let Some(struct_label) = structural_system_root_label(norm_dir) {
        return Err(ForceCleanBlockedReason::new(
            ForceCleanBlockKind::Blacklist,
            format!(
                "命中受保护系统/用户核心目录（{struct_label}）：{}，禁止强制清理该目录",
                norm_dir.as_str()
            ),
        ));
    }
    if norm_input != norm_dir
        && let Some(hit) = ctx.whitelist.check_path(norm_input)
    {
        return Err(ForceCleanBlockedReason::new(
            ForceCleanBlockKind::Whitelist,
            hit.reason,
        ));
    }
    if let Some(hit) = ctx.whitelist.check_path(norm_dir) {
        return Err(ForceCleanBlockedReason::new(
            ForceCleanBlockKind::Whitelist,
            hit.reason,
        ));
    }
    if let Some(conflict) = ctx.trie.conflicts(norm_dir.as_path()) {
        return Err(ForceCleanBlockedReason {
            kind: ForceCleanBlockKind::ConflictWithInstalledApps,
            message: conflict.describe(),
            conflicting_apps: conflict.conflicting_apps,
        });
    }
    Ok(())
}

fn build_virtual_app_details(target_path: &Path) -> Result<BuiltVirtualApp, ForceCleanError> {
    let resolved = resolve_input_target(target_path)?;
    build_virtual_app_from_resolved_with_blacklist(&resolved, None)
}

fn protected_system_tree_for_single_file(norm_file: &NormalizedPath) -> Option<&'static str> {
    let comps = norm_file.components();
    let lower_first = comps.get(1).map(|c| c.to_ascii_lowercase());
    match lower_first.as_deref() {
        Some("windows") => Some("Windows 系统目录"),
        Some("system volume information") => Some("System Volume Information"),
        Some("recovery") => Some("Windows Recovery"),
        Some("boot") => Some("系统启动目录"),
        Some("efi") => Some("EFI 系统分区目录"),
        Some("programdata") => {
            if comps.len() <= 3 {
                Some("ProgramData 根目录")
            } else {
                None
            }
        }
        Some("program files" | "program files (x86)") => {
            if comps.len() <= 3 {
                Some("Program Files 根目录")
            } else {
                None
            }
        }
        _ => None,
    }
}

fn compact_alnum_lower(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_alphanumeric() || ('\u{4E00}'..='\u{9FFF}').contains(c))
        .flat_map(char::to_lowercase)
        .collect()
}

fn dir_identity_matches_exe(parent: &Path, exe: &Path, pe_info: Option<&PeVersionInfo>) -> bool {
    let mut dir_candidates = Vec::new();
    if let Some(inferred) = infer_app_name_from_dir_name(parent) {
        dir_candidates.push(inferred);
    }
    if let Some(leaf) = parent.file_name().and_then(|n| n.to_str()) {
        let stripped = strip_portable_and_version_tokens(leaf);
        if !stripped.is_empty() {
            dir_candidates.push(stripped);
        }
        dir_candidates.push(leaf.to_owned());
    }

    let mut exe_candidates = Vec::new();
    if let Some(stem) = exe.file_stem().and_then(|s| s.to_str()) {
        let stripped = strip_portable_and_version_tokens(stem);
        if !stripped.is_empty() {
            exe_candidates.push(stripped);
        }
        exe_candidates.push(stem.to_owned());
    }
    if let Some(vi) = pe_info {
        if let Some(p) = vi.product_name.as_deref().and_then(clean_pe_text_candidate) {
            exe_candidates.push(p);
        }
        if let Some(d) = vi
            .file_description
            .as_deref()
            .and_then(clean_pe_text_candidate)
        {
            exe_candidates.push(d);
        }
    }

    for dc in &dir_candidates {
        let dc_compact = compact_alnum_lower(dc);
        if dc_compact.len() < 3 {
            continue;
        }
        for ec in &exe_candidates {
            let ec_compact = compact_alnum_lower(ec);
            if ec_compact.len() < 3 {
                continue;
            }
            if dc_compact == ec_compact
                || dc_compact.contains(&ec_compact)
                || ec_compact.contains(&dc_compact)
            {
                return true;
            }
        }
    }
    false
}

/// 判断给定 `parent` 目录是否是该 `.exe` 的专属安装/便携应用目录。
///
/// 只要父目录属于系统/已知目录、通用容器目录（如 `Downloads`/`下载`/`Work`/`Tools`）、
/// 多软件混装目录、或者目录名与 `.exe`/PE 产品名毫无关联，一律返回 `false`，
/// 禁止将父目录提升为 `InstallLocation`。
fn is_dedicated_app_dir_for_exe(
    parent: &Path,
    exe: &Path,
    pe_info: Option<&PeVersionInfo>,
    blacklist: Option<&KnownFoldersBlacklist>,
) -> bool {
    let Ok(parent_norm) = normalize_path(parent) else {
        return false;
    };
    if structural_system_root_label(&parent_norm).is_some() {
        return false;
    }
    let default_bl;
    let bl = match blacklist {
        Some(b) => b,
        None => {
            default_bl = KnownFoldersBlacklist::capture_current();
            &default_bl
        }
    };
    if bl.check_path(&parent_norm).is_some() {
        return false;
    }
    let whitelist = CoreWhitelist::new_builtin();
    if whitelist.check_path(&parent_norm).is_some() {
        return false;
    }
    let leaf_lower = parent
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if leaf_lower.is_empty()
        || GENERIC_CONTAINER_NAMES.contains(&leaf_lower.as_str())
        || COMMON_STOPWORDS.contains(&leaf_lower.as_str())
    {
        return false;
    }
    if infer_app_name_from_dir_name(parent).is_none() {
        return false;
    }
    if !dir_identity_matches_exe(parent, exe, pe_info) {
        return false;
    }

    // 用基于 .exe 和 PE 信息的临时 MatchTerms 检测该父目录是否为多软件混装目录。
    let mut provisional_terms = MatchTerms::default();
    if let Some(fname) = exe.file_name().and_then(|n| n.to_str()) {
        provisional_terms.exe_names.push(fname.to_ascii_lowercase());
    }
    if let Some(stem) = exe.file_stem().and_then(|s| s.to_str())
        && is_valid_match_term(stem)
    {
        provisional_terms.app_terms.push(stem.to_owned());
    }
    if let Some(vi) = pe_info {
        if let Some(p) = vi.product_name.as_deref().and_then(clean_pe_text_candidate) {
            provisional_terms.app_terms.push(p);
        }
        if let Some(c) = vi.company_name.as_deref().map(str::trim)
            && is_valid_match_term(c)
        {
            provisional_terms.publisher_terms.push(c.to_owned());
        }
    }
    detect_mixed_install_dir(parent, &provisional_terms).is_none()
}

fn is_single_file_exe_in_non_dedicated_dir(
    norm_input: &NormalizedPath,
    blacklist: Option<&KnownFoldersBlacklist>,
) -> bool {
    let p = norm_input.as_path();
    let Ok(meta) = fs::symlink_metadata(p) else {
        return false;
    };
    if meta.is_dir() {
        return false;
    }
    let is_exe = p
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("exe"));
    if !is_exe {
        return false;
    }
    let Some(parent) = p.parent() else {
        return true;
    };
    let pe_info = extract_pe_version_info(p);
    !is_dedicated_app_dir_for_exe(parent, p, pe_info.as_ref(), blacklist)
}

fn build_virtual_app_from_resolved_with_blacklist(
    resolved: &ResolvedInput,
    blacklist: Option<&KnownFoldersBlacklist>,
) -> Result<BuiltVirtualApp, ForceCleanError> {
    let norm = &resolved.resolved_norm;
    let p = norm.as_path();

    let (target_dir, main_exe, single_file_mode, missing_target_stem) =
        match fs::symlink_metadata(p) {
            Ok(meta) if meta.is_dir() => {
                let exe = select_primary_exe_in_dir(p);
                (Some(p.to_path_buf()), exe, false, None)
            }
            Ok(_) => {
                let is_exe = p
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("exe"));
                if !is_exe {
                    return Err(ForceCleanError::UnsupportedTargetType(
                        norm.as_str().to_owned(),
                    ));
                }
                let parent = p
                    .parent()
                    .ok_or_else(|| ForceCleanError::InvalidPath(norm.as_str().to_owned()))?;
                let pe_probe = extract_pe_version_info(p);
                if is_dedicated_app_dir_for_exe(parent, p, pe_probe.as_ref(), blacklist) {
                    (
                        Some(parent.to_path_buf()),
                        Some(p.to_path_buf()),
                        false,
                        None,
                    )
                } else {
                    // 非专属/通用容器/混装目录下的单文件 .exe：绝不提升父目录为 InstallLocation，仅以单文件锚定。
                    (None, Some(p.to_path_buf()), true, None)
                }
            }
            Err(_) => {
                // 失效 .lnk 指向的 .exe 已不存在：严禁在父目录调用 `select_primary_exe_in_dir` 错抓其他兄弟 .exe；
                // 仅当父目录经校验确为该缺失目标的专属应用目录时，才以目录锚点继续（且不挑选兄弟 .exe）。
                if resolved.shortcut_path.is_some()
                    && let Some(parent) = p.parent()
                    && parent.is_dir()
                    && is_dedicated_app_dir_for_exe(parent, p, None, blacklist)
                {
                    let stem = p
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                    (Some(parent.to_path_buf()), None, false, stem)
                } else {
                    return Err(ForceCleanError::TargetNotFound(norm.as_str().to_owned()));
                }
            }
        };

    let pe_version_info = main_exe.as_deref().and_then(extract_pe_version_info);
    let dir_inferred = target_dir.as_deref().and_then(infer_app_name_from_dir_name);
    let exe_stem = main_exe
        .as_deref()
        .and_then(|ep| ep.file_stem())
        .and_then(|s| s.to_str())
        .or(missing_target_stem.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter(|s| {
            let exe_full = format!("{}.exe", s.to_ascii_lowercase());
            !is_generic_exe_name(&exe_full) && is_valid_match_term(s)
        })
        .map(str::to_owned);

    let product_name = pe_version_info
        .as_ref()
        .and_then(|vi| vi.product_name.as_deref())
        .and_then(clean_pe_text_candidate);
    let file_description = pe_version_info
        .as_ref()
        .and_then(|vi| vi.file_description.as_deref())
        .and_then(clean_pe_text_candidate);
    let company_name = pe_version_info
        .as_ref()
        .and_then(|vi| vi.company_name.as_deref())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let version = pe_version_info
        .as_ref()
        .and_then(|vi| {
            vi.file_version
                .as_deref()
                .or(vi.product_version.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        })
        .unwrap_or_default();

    let raw_leaf = target_dir
        .as_deref()
        .and_then(|d| d.file_name())
        .or_else(|| main_exe.as_deref().and_then(|e| e.file_stem()))
        .and_then(|n| n.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("强制清理目标")
        .to_owned();

    let name = product_name
        .clone()
        .or_else(|| file_description.clone())
        .or_else(|| dir_inferred.clone())
        .or_else(|| exe_stem.clone())
        .unwrap_or(raw_leaf);

    let publisher = company_name.unwrap_or_default();
    let display_icon = main_exe
        .as_ref()
        .map(|ep| format!("{},0", ep.display()))
        .unwrap_or_default();

    let mut comment_parts = if let Some(ref td) = target_dir {
        vec![format!("强制清理锚点目录：{}", td.display())]
    } else if let Some(ref ep) = main_exe {
        vec![format!(
            "单文件强制清理目标（不涉及父目录）：{}",
            ep.display()
        )]
    } else {
        vec!["强制清理目标".to_owned()]
    };
    if let Some(desc) = &file_description {
        comment_parts.push(format!("PE 描述：{desc}"));
    }
    if let Some(dir_term) = &dir_inferred
        && !ordinal_eq(dir_term, &name)
    {
        comment_parts.push(format!("目录推断名：{dir_term}"));
    }

    let slug: String = name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || ('\u{4E00}'..='\u{9FFF}').contains(&c) {
                c
            } else {
                '_'
            }
        })
        .collect();
    let key_name = format!("{FORCE_CLEAN_KEY_PREFIX}{slug}");

    let virtual_app = InstalledApp {
        key_name,
        scope: None,
        registry_path: String::new(),
        name,
        publisher,
        version,
        install_date: String::new(),
        install_date_inferred: false,
        install_location: target_dir
            .as_ref()
            .map(|d| d.display().to_string())
            .unwrap_or_default(),
        display_icon,
        size_kb: 0,
        uninstall_string: String::new(),
        quiet_uninstall_string: String::new(),
        modify_path: String::new(),
        install_source: String::new(),
        url_info_about: String::new(),
        help_link: String::new(),
        comments: comment_parts.join(" · "),
        is_msi: false,
        flags: Default::default(),
        source_kind: SourceKind::Portable,
        source_badges: vec![if single_file_mode {
            "单文件强制清理".to_owned()
        } else {
            "强制清理".to_owned()
        }],
        package_id: String::new(),
        signature_status: Default::default(),
        signature_signer: String::new(),
        last_used_date: String::new(),
        last_used_timestamp: None,
        trace_id: String::new(),
    };

    Ok(BuiltVirtualApp {
        virtual_app,
        target_dir,
        main_exe,
        pe_version_info,
        single_file_mode,
    })
}

fn clean_pe_text_candidate(raw: &str) -> Option<String> {
    let trimmed = collapse_whitespace(raw.trim());
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_lowercase();
    if GENERIC_PE_PRODUCT_NAMES.contains(&lower.as_str()) {
        return None;
    }
    if !is_valid_match_term(&trimmed) {
        return None;
    }
    Some(trimmed)
}

fn strip_portable_and_version_tokens(raw: &str) -> String {
    let normalized_sep = raw.replace('_', " ");
    let mut s = clean_display_name(&normalized_sep);

    loop {
        let trimmed = s
            .trim()
            .trim_end_matches(['-', '_', ',', ';', ':', '/'])
            .trim()
            .to_owned();
        if trimmed.is_empty() {
            return String::new();
        }
        s = trimmed;

        let mut changed = false;
        for suffix in [
            "-portable",
            "_portable",
            " portable",
            "绿色版",
            "便携版",
            "免安装版",
            "单文件版",
        ] {
            if let Some(prefix) = strip_ascii_suffix_ci(&s, suffix)
                && !prefix.trim().is_empty()
            {
                s = prefix.trim().to_owned();
                changed = true;
                break;
            }
        }
        if changed {
            continue;
        }
        if let Some((prefix, tail)) = s.rsplit_once('-')
            && !prefix.trim().is_empty()
            && is_trailing_package_qualifier(tail)
        {
            s = prefix.trim().to_owned();
            continue;
        }
        let cleaned_again = clean_display_name(&s);
        if cleaned_again != s {
            s = cleaned_again;
            continue;
        }
        break;
    }

    let mut tokens = Vec::new();
    for tok in s.split_whitespace() {
        push_unique_valid_or_raw(&mut tokens, tok);
    }
    let joined = tokens.join(" ");
    if joined.is_empty() { s } else { joined }
}

fn is_trailing_package_qualifier(tail: &str) -> bool {
    let t = tail.trim();
    if t.is_empty() {
        return false;
    }
    if looks_like_version_token(t) {
        return true;
    }
    matches!(
        t.to_ascii_lowercase().as_str(),
        "win64"
            | "win32"
            | "x64"
            | "x86"
            | "amd64"
            | "arm64"
            | "ia32"
            | "portable"
            | "green"
            | "setup"
            | "installer"
            | "release"
            | "beta"
            | "alpha"
            | "rc"
    ) || matches!(t, "绿色版" | "便携版" | "免安装版" | "单文件版")
}

fn push_unique_valid_or_raw(tokens: &mut Vec<String>, tok: &str) {
    let t = tok.trim();
    if t.is_empty() {
        return;
    }
    let lower = t.to_lowercase();
    if matches!(
        lower.as_str(),
        "portable" | "绿色版" | "便携版" | "免安装版" | "green"
    ) {
        return;
    }
    tokens.push(t.to_owned());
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

fn collect_exe_candidates_in_layer(
    dir: &Path,
    is_root_layer: bool,
    dir_hint_lower: &str,
    out: &mut Vec<(i32, u64, PathBuf)>,
) {
    let Ok(entries) = enumerate_dir(dir) else {
        return;
    };
    for entry in entries.into_iter().take(MAX_PRIMARY_EXE_SCAN_ENTRIES) {
        if entry.is_dir || entry.is_reparse {
            continue;
        }
        let lower = entry.name.to_ascii_lowercase();
        if !lower.ends_with(".exe") {
            continue;
        }
        let full = dir.join(&entry.name);
        let stem = Path::new(&entry.name)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_lowercase();

        let is_generic = is_generic_exe_name(&lower)
            || stem.starts_with("unins")
            || stem.contains("uninstall")
            || stem.starts_with("setup")
            || stem.starts_with("update")
            || stem.starts_with("crash")
            || stem.starts_with("vc_redist")
            || stem.starts_with("vcredist")
            || stem == "dxsetup"
            || stem == "createdump";

        let mut score: i32 = if is_generic { -100 } else { 0 };
        if is_root_layer {
            score += 10;
        }
        if !is_generic && !stem.is_empty() && !dir_hint_lower.is_empty() {
            if stem == dir_hint_lower || dir_hint_lower.replace(' ', "") == stem.replace(' ', "") {
                score += 40;
            } else if dir_hint_lower.contains(&stem) || stem.contains(dir_hint_lower) {
                score += 20;
            }
        }
        out.push((score, entry.size_bytes, full));
    }
}

fn extract_locate_candidates(
    app: &InstalledApp,
    blacklist: &KnownFoldersBlacklist,
) -> Vec<LocateCandidate> {
    let mut out = Vec::new();

    // 1) InstallLocation
    if let Ok(norm) = normalize_raw_path(&app.install_location) {
        push_locate_candidate(
            norm,
            None,
            LocateMatchSource::InstallLocation,
            blacklist,
            &mut out,
        );
    }

    // 2) DisplayIcon 所在目录（过滤系统宿主进程与纯 DLL/SYS 资源库）
    if let Some(icon_src) = parse_display_icon(&app.display_icon) {
        let icon_str = icon_src.path.to_string_lossy();
        if (icon_str.contains('\\') || icon_str.contains('/'))
            && let Some(file_name) = icon_src.path.file_name().and_then(|n| n.to_str())
        {
            let lower_name = file_name.to_ascii_lowercase();
            if !is_excluded_exe_or_resource(&lower_name, true)
                && let Some(parent) = icon_src.path.parent()
                && let Ok(parent_norm) = normalize_path(parent)
            {
                let exact = normalize_path(&icon_src.path).ok();
                push_locate_candidate(
                    parent_norm,
                    exact,
                    LocateMatchSource::DisplayIconDir,
                    blacklist,
                    &mut out,
                );
            }
        }
    }

    // 3) UninstallString 与 QuietUninstallString 所在目录（过滤 msiexec/rundll32/cmd 等宿主）
    for (raw_cmd, source) in [
        (&app.uninstall_string, LocateMatchSource::UninstallStringDir),
        (
            &app.quiet_uninstall_string,
            LocateMatchSource::QuietUninstallStringDir,
        ),
    ] {
        if let Some((parent_norm, exact_file)) = extract_command_dir(raw_cmd) {
            push_locate_candidate(parent_norm, exact_file, source, blacklist, &mut out);
        }
    }

    out
}

fn normalize_raw_path(raw: &str) -> Result<NormalizedPath, ()> {
    let trimmed = raw.trim().trim_matches('"').trim();
    if trimmed.is_empty() {
        return Err(());
    }
    let expanded = expand_env(trimmed);
    let clean = expanded.trim().trim_matches('"').trim();
    if clean.is_empty() {
        return Err(());
    }
    normalize_path(Path::new(clean)).map_err(|_| ())
}

fn extract_command_dir(raw_cmd: &str) -> Option<(NormalizedPath, Option<NormalizedPath>)> {
    let trimmed = raw_cmd.trim();
    if trimmed.is_empty() {
        return None;
    }
    let expanded = expand_env(trimmed);
    let (exe_raw, _params) = split_command(&expanded);
    let exe_clean = exe_raw.trim().trim_matches('"').trim();
    if exe_clean.is_empty() || (!exe_clean.contains('\\') && !exe_clean.contains('/')) {
        return None;
    }
    let exe_path = Path::new(exe_clean);
    let file_name = exe_path.file_name()?.to_str()?;
    let lower_name = file_name.to_ascii_lowercase();
    if is_excluded_exe_or_resource(&lower_name, true) {
        return None;
    }
    let parent = exe_path.parent()?;
    let parent_norm = normalize_path(parent).ok()?;
    let exact_file = normalize_path(exe_path).ok();
    Some((parent_norm, exact_file))
}

fn is_excluded_exe_or_resource(file_name_lower: &str, exclude_resource_bins: bool) -> bool {
    if SYSTEM_HOST_EXES.contains(&file_name_lower) {
        return true;
    }
    if exclude_resource_bins
        && let Some((_, ext)) = file_name_lower.rsplit_once('.')
        && RESOURCE_BINARY_EXTS.contains(&ext)
    {
        return true;
    }
    false
}

fn push_locate_candidate(
    dir: NormalizedPath,
    exact_file: Option<NormalizedPath>,
    source: LocateMatchSource,
    blacklist: &KnownFoldersBlacklist,
    out: &mut Vec<LocateCandidate>,
) {
    if is_excluded_locate_prefix(&dir, blacklist) {
        return;
    }
    if let Some(existing) = out.iter_mut().find(|c| c.dir == dir && c.source == source) {
        if existing.exact_file.is_none() && exact_file.is_some() {
            existing.exact_file = exact_file;
        }
        return;
    }
    out.push(LocateCandidate {
        dir,
        exact_file,
        source,
    });
}

fn is_excluded_locate_prefix(dir: &NormalizedPath, blacklist: &KnownFoldersBlacklist) -> bool {
    dir.is_root()
        || blacklist.is_system_host_or_root_for_trie(dir)
        || is_structural_system_or_known_root(dir)
}

fn is_structural_system_or_known_root(dir: &NormalizedPath) -> bool {
    structural_system_root_label(dir).is_some()
}

fn structural_system_root_label(dir: &NormalizedPath) -> Option<&'static str> {
    if dir.is_drive_root() {
        return Some("盘符根目录");
    }
    if dir.is_unc_share_root() {
        return Some("网络共享根目录");
    }
    let comps = dir.components();
    if comps.len() <= 1 {
        return Some("根目录");
    }
    if ordinal_eq(&comps[1], "Windows") {
        if comps.get(2).is_some_and(|c| ordinal_eq(c, "System32")) {
            return Some("Windows\\System32 核心系统目录");
        }
        if comps.get(2).is_some_and(|c| ordinal_eq(c, "SysWOW64")) {
            return Some("Windows\\SysWOW64 核心系统目录");
        }
        return Some("Windows 系统目录及其子目录");
    }
    if comps.len() == 2 {
        if ordinal_eq(&comps[1], "Program Files") {
            return Some("Program Files 安装根目录本身");
        }
        if ordinal_eq(&comps[1], "Program Files (x86)") {
            return Some("Program Files (x86) 安装根目录本身");
        }
        if ordinal_eq(&comps[1], "ProgramData") {
            return Some("ProgramData 公共数据根目录本身");
        }
        if ordinal_eq(&comps[1], "Users") {
            return Some("Users 用户总目录本身");
        }
    }
    if comps.len() == 3
        && (ordinal_eq(&comps[1], "Program Files") || ordinal_eq(&comps[1], "Program Files (x86)"))
        && ordinal_eq(&comps[2], "Common Files")
    {
        return Some("Common Files 公共组件根目录本身");
    }
    if ordinal_eq(&comps[1], "Users") {
        if comps.len() == 3 {
            return Some("用户主目录 (%UserProfile%) 本身");
        }
        if comps.len() == 4 {
            if ordinal_eq(&comps[3], "AppData") {
                return Some("AppData 应用数据根目录本身");
            }
            if ordinal_eq(&comps[3], "Desktop") {
                return Some("用户桌面目录 (Desktop) 本身");
            }
            if ordinal_eq(&comps[3], "Documents") {
                return Some("用户文档目录 (Documents) 本身");
            }
            if ordinal_eq(&comps[3], "Downloads") {
                return Some("用户下载目录 (Downloads) 本身");
            }
            if ordinal_eq(&comps[3], "Pictures")
                || ordinal_eq(&comps[3], "Music")
                || ordinal_eq(&comps[3], "Videos")
                || ordinal_eq(&comps[3], "Saved Games")
            {
                return Some("用户个人库根目录本身");
            }
        }
        if comps.len() == 5
            && ordinal_eq(&comps[3], "AppData")
            && (ordinal_eq(&comps[4], "Roaming")
                || ordinal_eq(&comps[4], "Local")
                || ordinal_eq(&comps[4], "LocalLow"))
        {
            return Some("AppData 子根目录本身");
        }
        if comps.len() == 6 && ordinal_eq(&comps[3], "AppData") && ordinal_eq(&comps[4], "Local") {
            if ordinal_eq(&comps[5], "Programs") {
                return Some("AppData\\Local\\Programs 安装根目录本身");
            }
            if ordinal_eq(&comps[5], "Temp") {
                return Some("Temp 临时目录本身");
            }
        }
    }
    None
}

fn is_protected_parent_segment(seg: &str) -> bool {
    let lower = seg.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "windows"
            | "system32"
            | "syswow64"
            | "program files"
            | "program files (x86)"
            | "common files"
            | "programdata"
            | "users"
            | "appdata"
            | "roaming"
            | "local"
            | "locallow"
            | "programs"
            | "temp"
            | "desktop"
            | "documents"
            | "downloads"
    )
}

fn should_double_check_mixed_without_dir_name(
    norm_dir: &NormalizedPath,
    ctx: &SafetyContext,
) -> bool {
    if ctx.target_terms.exe_names.is_empty()
        && ctx.target_app.display_icon.trim().is_empty()
        && ctx.target_app.uninstall_string.trim().is_empty()
    {
        return true;
    }
    // 若选中目录下并无匹配目录名的 .exe，但有多个无关 .exe 或子目录，同样需要避免仅凭文件夹名绕过混装检测
    if let Some(leaf) = norm_dir.leaf_name() {
        let leaf_lower = leaf.to_lowercase();
        if !ctx.target_terms.exe_names.is_empty() {
            let any_exe_matches_leaf = ctx.target_terms.exe_names.iter().any(|exe| {
                let stem = Path::new(exe)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or(exe)
                    .to_lowercase();
                !stem.is_empty()
                    && (leaf_lower == stem
                        || leaf_lower.contains(&stem)
                        || stem.contains(&leaf_lower))
            });
            return !any_exe_matches_leaf;
        }
    }
    false
}

fn locate_category_priority(app: &InstalledApp) -> u8 {
    match app.category() {
        AppCategory::Apps | AppCategory::Store | AppCategory::Portable => 4,
        AppCategory::Broken => 3,
        AppCategory::SystemComponents => 2,
        AppCategory::HiddenAndUpdates => 1,
    }
}

fn locate_scope_priority(scope: Option<Scope>) -> u8 {
    match scope {
        Some(Scope::MachineX64) => 3,
        Some(Scope::MachineX86) => 2,
        Some(Scope::User) => 1,
        None => 0,
    }
}

fn merge_scan_ctx_roots_into_blacklist(
    blacklist: &mut KnownFoldersBlacklist,
    scan_ctx: &ScanContext,
) {
    let exact_fields = [
        (&scan_ctx.roaming_appdata, "AppData\\Roaming 根目录本身"),
        (&scan_ctx.local_appdata, "AppData\\Local 根目录本身"),
        (&scan_ctx.local_appdata_low, "AppData\\LocalLow 根目录本身"),
        (&scan_ctx.program_data, "ProgramData 公共数据根目录本身"),
        (&scan_ctx.program_files, "Program Files 安装根目录本身"),
        (
            &scan_ctx.program_files_x86,
            "Program Files (x86) 安装根目录本身",
        ),
        (&scan_ctx.common_files, "Common Files 公共组件根目录本身"),
        (
            &scan_ctx.common_files_x86,
            "Common Files (x86) 公共组件根目录本身",
        ),
        (&scan_ctx.user_profile, "用户主目录 (%UserProfile%) 本身"),
        (&scan_ctx.temp_dir, "临时目录 (Temp) 本身"),
    ];
    for (opt_path, label) in exact_fields {
        if let Some(p) = opt_path {
            blacklist.add_protected_exact_dir(p, label);
        }
    }
}

// 供测试直接验证：构造虚拟锚点的匹配词集合
#[cfg(test)]
fn match_terms_for_virtual_app(app: &InstalledApp) -> crate::leftovers::MatchTerms {
    crate::leftovers::match_terms(app)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use windows::Win32::Foundation::{RPC_E_CHANGED_MODE, S_FALSE, S_OK};
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize, IPersistFile,
    };
    use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
    use windows::core::{HSTRING, Interface};

    use super::*;
    use crate::leftovers::{RegistryRootOverride, ShortcutSearchDir};
    use crate::model::LeftoverLocation;
    use crate::quarantine::{CleanupOptions, DeleteMode, RestoreOptions, restore_all_in};
    use crate::safety::SafetyGroup;
    use crate::workflow::execute_checked_cleanup;

    static FC_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let unique = format!(
                "fu_p2_3_fc_{tag}_{}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0),
                FC_SEQ.fetch_add(1, Ordering::Relaxed)
            );
            let path = std::env::temp_dir().join(unique);
            fs::create_dir_all(&path).expect("创建强制清理临时测试目录失败");
            Self { path }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn create_test_lnk(lnk_path: &Path, target_path: &Path, working_dir: Option<&Path>) {
        let lnk = lnk_path.to_path_buf();
        let target = target_path.to_path_buf();
        let wd = working_dir.map(|p| p.to_path_buf());
        std::thread::spawn(move || -> Result<(), String> {
            // SAFETY: 独立测试线程初始化 STA COM。
            let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
            let should_uninit = hr == S_OK || hr == S_FALSE;
            if !should_uninit && hr != RPC_E_CHANGED_MODE {
                return Err(format!("CoInitializeEx 失败：{hr:?}"));
            }
            struct Guard(bool);
            impl Drop for Guard {
                fn drop(&mut self) {
                    if self.0 {
                        // SAFETY: 成对释放测试线程 STA COM。
                        unsafe {
                            CoUninitialize();
                        }
                    }
                }
            }
            let _g = Guard(should_uninit);

            // SAFETY: STA COM 已初始化。
            let shell_link: IShellLinkW =
                unsafe { CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER) }
                    .map_err(|e| format!("CoCreateInstance 失败：{e}"))?;
            let target_h = HSTRING::from(target.as_os_str());
            // SAFETY: `target_h` 为有效空终止宽串。
            unsafe { shell_link.SetPath(&target_h) }.map_err(|e| format!("SetPath：{e}"))?;
            if let Some(wd_p) = wd {
                let wd_h = HSTRING::from(wd_p.as_os_str());
                // SAFETY: `wd_h` 为有效空终止宽串。
                unsafe { shell_link.SetWorkingDirectory(&wd_h) }
                    .map_err(|e| format!("SetWorkingDirectory：{e}"))?;
            }
            let persist: IPersistFile = shell_link.cast().map_err(|e| format!("cast：{e}"))?;
            let lnk_h = HSTRING::from(lnk.as_os_str());
            // SAFETY: `lnk_h` 为有效路径。
            unsafe { persist.Save(&lnk_h, true) }.map_err(|e| format!("Save：{e}"))?;
            Ok(())
        })
        .join()
        .unwrap()
        .unwrap();
    }

    fn build_synthetic_pe_with_version(version_info_words: Option<&[u16]>) -> Vec<u8> {
        let rsrc_raw_offset: u32 = 0x400;
        let rsrc_rva: u32 = 0x2000;
        let mut rsrc = Vec::<u8>::new();
        let mut type_entries: Vec<(u32, Vec<u8>)> = Vec::new();
        if let Some(v_words) = version_info_words {
            let mut bytes = Vec::with_capacity(v_words.len() * 2);
            for w in v_words {
                bytes.extend_from_slice(&w.to_le_bytes());
            }
            type_entries.push((16, bytes));
        }

        let n = type_entries.len();
        let root_size = 16 + n * 8;
        let per_type_meta = (16 + 8) + (16 + 8) + 16;
        let meta_total = root_size + n * per_type_meta;
        rsrc.resize(meta_total, 0);
        rsrc[14..16].copy_from_slice(&(n as u16).to_le_bytes());

        for (i, (type_id, payload)) in type_entries.iter().enumerate() {
            let root_entry_off = 16 + i * 8;
            let id_dir_off = root_size + i * per_type_meta;
            let lang_dir_off = id_dir_off + 24;
            let data_entry_off = lang_dir_off + 24;

            rsrc[root_entry_off..root_entry_off + 4].copy_from_slice(&type_id.to_le_bytes());
            rsrc[root_entry_off + 4..root_entry_off + 8]
                .copy_from_slice(&(0x8000_0000u32 | id_dir_off as u32).to_le_bytes());

            rsrc[id_dir_off + 14..id_dir_off + 16].copy_from_slice(&1u16.to_le_bytes());
            rsrc[id_dir_off + 16..id_dir_off + 20].copy_from_slice(&1u32.to_le_bytes());
            rsrc[id_dir_off + 20..id_dir_off + 24]
                .copy_from_slice(&(0x8000_0000u32 | lang_dir_off as u32).to_le_bytes());

            rsrc[lang_dir_off + 14..lang_dir_off + 16].copy_from_slice(&1u16.to_le_bytes());
            rsrc[lang_dir_off + 16..lang_dir_off + 20].copy_from_slice(&1033u32.to_le_bytes());
            rsrc[lang_dir_off + 20..lang_dir_off + 24]
                .copy_from_slice(&(data_entry_off as u32).to_le_bytes());

            while !rsrc.len().is_multiple_of(4) {
                rsrc.push(0);
            }
            let data_off_in_rsrc = rsrc.len();
            rsrc.extend_from_slice(payload);

            let data_rva = rsrc_rva + data_off_in_rsrc as u32;
            rsrc[data_entry_off..data_entry_off + 4].copy_from_slice(&data_rva.to_le_bytes());
            rsrc[data_entry_off + 4..data_entry_off + 8]
                .copy_from_slice(&(payload.len() as u32).to_le_bytes());
            rsrc[data_entry_off + 8..data_entry_off + 12].copy_from_slice(&65001u32.to_le_bytes());
        }

        let rsrc_virtual_size = rsrc.len() as u32;
        let rsrc_raw_size = (rsrc.len().max(0x200) + 0x1FF) & !0x1FF;
        rsrc.resize(rsrc_raw_size, 0);

        let size_of_image = rsrc_rva + ((rsrc_raw_size as u32 + 0xFFF) & !0xFFF) + 0x1000;
        let mut pe = vec![0u8; (rsrc_raw_offset as usize) + rsrc_raw_size];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());

        let nt = 0x80usize;
        pe[nt..nt + 4].copy_from_slice(b"PE\0\0");
        pe[nt + 4..nt + 6].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[nt + 6..nt + 8].copy_from_slice(&1u16.to_le_bytes());
        pe[nt + 20..nt + 22].copy_from_slice(&0xF0u16.to_le_bytes());
        pe[nt + 22..nt + 24].copy_from_slice(&0x0022u16.to_le_bytes());

        let opt = nt + 24;
        pe[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes());
        pe[opt + 56..opt + 60].copy_from_slice(&size_of_image.to_le_bytes());
        pe[opt + 60..opt + 64].copy_from_slice(&rsrc_raw_offset.to_le_bytes());
        pe[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());

        if !type_entries.is_empty() {
            let dd_rsrc = opt + 112 + 2 * 8;
            pe[dd_rsrc..dd_rsrc + 4].copy_from_slice(&rsrc_rva.to_le_bytes());
            pe[dd_rsrc + 4..dd_rsrc + 8].copy_from_slice(&rsrc_virtual_size.to_le_bytes());
        }

        let sec0 = opt + 240;
        pe[sec0..sec0 + 8].copy_from_slice(b".rsrc\0\0\0");
        pe[sec0 + 8..sec0 + 12].copy_from_slice(&rsrc_virtual_size.to_le_bytes());
        pe[sec0 + 12..sec0 + 16].copy_from_slice(&rsrc_rva.to_le_bytes());
        pe[sec0 + 16..sec0 + 20].copy_from_slice(&(rsrc_raw_size as u32).to_le_bytes());
        pe[sec0 + 20..sec0 + 24].copy_from_slice(&rsrc_raw_offset.to_le_bytes());
        pe[rsrc_raw_offset as usize..rsrc_raw_offset as usize + rsrc.len()].copy_from_slice(&rsrc);
        pe
    }

    fn encode_tlv(
        key: &str,
        value_words: &[u16],
        len_in_bytes: bool,
        w_type: u16,
        children: &[u16],
    ) -> Vec<u16> {
        let mut out = vec![0u16; 3];
        out.extend(key.encode_utf16());
        out.push(0);
        while !out.len().is_multiple_of(2) {
            out.push(0);
        }
        out.extend_from_slice(value_words);
        while !out.len().is_multiple_of(2) {
            out.push(0);
        }
        out.extend_from_slice(children);
        out[0] = (out.len() * 2) as u16;
        out[1] = if len_in_bytes {
            (value_words.len() * 2) as u16
        } else {
            value_words.len() as u16
        };
        out[2] = w_type;
        out
    }

    fn build_version_info_words(pairs: &[(&str, &str)]) -> Vec<u16> {
        let mut string_nodes = Vec::new();
        for (k, v) in pairs {
            let mut v_words: Vec<u16> = v.encode_utf16().collect();
            v_words.push(0);
            let node = encode_tlv(k, &v_words, false, 1, &[]);
            while string_nodes.len() % 2 != 0 {
                string_nodes.push(0);
            }
            string_nodes.extend(node);
        }
        let table = encode_tlv("040904B0", &[], true, 1, &string_nodes);
        let sfi = encode_tlv("StringFileInfo", &[], true, 1, &table);
        encode_tlv("VS_VERSION_INFO", &[], true, 0, &sfi)
    }

    #[test]
    fn longest_prefix_matching_picks_deepest_nested_app_and_excludes_system_dirs() {
        let bl = KnownFoldersBlacklist::empty_for_test();
        let apps = vec![
            // 0: 公共父目录（例如某套件主目录）
            InstalledApp {
                key_name: "SuiteRoot".into(),
                name: "Vendor Suite".into(),
                install_location: r"D:\Apps\VendorSuite".into(),
                uninstall_string: r#""D:\Apps\VendorSuite\uninst.exe""#.into(),
                ..Default::default()
            },
            // 1: 更深层子目录安装软件（绝不能被父目录抢占）
            InstalledApp {
                key_name: "SuitePlugin".into(),
                name: "Vendor Suite Plugin Pro".into(),
                install_location: r"D:\Apps\VendorSuite\Plugins\ProTool".into(),
                display_icon: r"D:\Apps\VendorSuite\Plugins\ProTool\protool.exe,0".into(),
                ..Default::default()
            },
            // 2: 无 InstallLocation，仅由 DisplayIcon 所在目录提供定位
            InstalledApp {
                key_name: "IconOnly".into(),
                name: "IconOnly App".into(),
                display_icon: r#""D:\Apps\IconOnly\bin\icon_app.exe",-101"#.into(),
                uninstall_string: r"C:\Windows\System32\msiexec.exe /x {1111}".into(),
                ..Default::default()
            },
            // 3: 无 InstallLocation，仅由 UninstallString 所在目录定位
            InstalledApp {
                key_name: "UninstOnly".into(),
                name: "UninstOnly App".into(),
                uninstall_string: r#""D:\Apps\UninstOnly\uninstall.exe" /S"#.into(),
                display_icon: r"C:\Windows\System32\shell32.dll,0".into(),
                ..Default::default()
            },
            // 4: 劣质记录把 InstallLocation 写成系统目录或 Program Files -> 必须被排除，绝不误命中
            InstalledApp {
                key_name: "BadSystemEntry".into(),
                name: "Bad System Entry".into(),
                install_location: r"C:\Program Files".into(),
                display_icon: r"C:\Windows\System32\notepad.exe,0".into(),
                uninstall_string: r"C:\Windows\System32\rundll32.exe foo.dll".into(),
                ..Default::default()
            },
        ];

        // 1) 嵌套深层目录必须命中 SuitePlugin (idx=1) 而非 SuiteRoot (idx=0)
        let m_deep = locate_installed_app_by_path_with_blacklist(
            Path::new(r"\\?\d:/apps/vendorsuite/plugins/protool/bin/worker.exe"),
            &apps,
            &bl,
        )
        .expect("应精确命中嵌套更深的 ProTool");
        assert_eq!(m_deep.app_index, 1);
        assert_eq!(m_deep.app.key_name, "SuitePlugin");
        assert_eq!(m_deep.matched_depth, 5);
        assert_eq!(m_deep.matched_source, LocateMatchSource::InstallLocation);

        // 2) 仅处于 SuiteRoot 下的文件应命中 SuiteRoot (idx=0)
        let m_parent = locate_installed_app_by_path_with_blacklist(
            Path::new(r"D:\Apps\VendorSuite\core.exe"),
            &apps,
            &bl,
        )
        .expect("父目录下自身文件应命中 SuiteRoot");
        assert_eq!(m_parent.app_index, 0);

        // 3) 仅由 DisplayIcon 所在目录命中
        let m_icon = locate_installed_app_by_path_with_blacklist(
            Path::new(r"D:\Apps\IconOnly\bin\icon_app.exe"),
            &apps,
            &bl,
        )
        .expect("应命中 DisplayIcon 所在目录");
        assert_eq!(m_icon.app_index, 2);
        assert_eq!(m_icon.matched_source, LocateMatchSource::DisplayIconDir);

        // 4) 仅由 UninstallString 所在目录命中
        let m_uninst = locate_installed_app_by_path_with_blacklist(
            Path::new(r"D:\Apps\UninstOnly\main.exe"),
            &apps,
            &bl,
        )
        .expect("应命中 UninstallString 所在目录");
        assert_eq!(m_uninst.app_index, 3);
        assert_eq!(
            m_uninst.matched_source,
            LocateMatchSource::UninstallStringDir
        );

        // 5) Windows / System32 / Program Files 下未匹配软件绝对不能被 BadSystemEntry 抢占
        assert!(
            locate_installed_app_by_path_with_blacklist(
                Path::new(r"C:\Windows\System32\notepad.exe"),
                &apps,
                &bl,
            )
            .is_none()
        );
        assert!(
            locate_installed_app_by_path_with_blacklist(
                Path::new(r"C:\Program Files\UnlistedApp\foo.exe"),
                &apps,
                &bl,
            )
            .is_none()
        );
    }

    #[test]
    fn locate_resolves_real_lnk_and_env_vars() {
        let temp = TempDirGuard::new("lnk_locate");
        let app_dir = temp.path.join("MySuite").join("MiniTool");
        let exe_path = app_dir.join("minitool.exe");
        fs::create_dir_all(&app_dir).unwrap();
        fs::write(&exe_path, b"MZ").unwrap();

        let lnk_path = temp.path.join("Desktop").join("MiniTool.lnk");
        fs::create_dir_all(lnk_path.parent().unwrap()).unwrap();
        create_test_lnk(&lnk_path, &exe_path, Some(&app_dir));

        let apps = vec![InstalledApp {
            key_name: "MiniTool".into(),
            name: "MiniTool".into(),
            install_location: app_dir.display().to_string(),
            ..Default::default()
        }];

        let m = locate_installed_app_by_path(&lnk_path, &apps)
            .expect("拖入 .lnk 应解析目标并命中 MiniTool");
        assert_eq!(m.app_index, 0);
        assert_eq!(m.shortcut_path.as_deref(), Some(lnk_path.as_path()));
        assert_eq!(
            normalize_path(&m.resolved_target).unwrap(),
            normalize_path(&exe_path).unwrap()
        );

        // 也验证环境变量展开定位
        let sys_apps = vec![InstalledApp {
            key_name: "WinDirApp".into(),
            name: "Demo".into(),
            install_location: r"%LOCALAPPDATA%\FakeLocateDemo".into(),
            ..Default::default()
        }];
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            let probe = PathBuf::from(local_app)
                .join("FakeLocateDemo")
                .join("demo.exe");
            let m_env = locate_installed_app_by_path(&probe, &sys_apps);
            assert!(m_env.is_some());
        }
    }

    #[test]
    fn pe_version_info_extraction_and_dir_name_inference_work() {
        let words = build_version_info_words(&[
            ("ProductName", "StarEdit Pro"),
            ("CompanyName", "NebulaSoft Co., Ltd."),
            ("FileDescription", "StarEdit Markdown Editor"),
            ("FileVersion", "4.8.2.100"),
            ("ProductVersion", "4.8.2"),
        ]);
        let pe = build_synthetic_pe_with_version(Some(&words));
        let vi = extract_pe_version_info_from_bytes(&pe).expect("应提取出合成 PE VersionInfo");
        assert_eq!(vi.product_name.as_deref(), Some("StarEdit Pro"));
        assert_eq!(vi.company_name.as_deref(), Some("NebulaSoft Co., Ltd."));
        assert_eq!(
            vi.file_description.as_deref(),
            Some("StarEdit Markdown Editor")
        );
        assert_eq!(vi.file_version.as_deref(), Some("4.8.2.100"));
        assert_eq!(vi.product_version.as_deref(), Some("4.8.2"));

        // 异常/非 PE/截断数据不得崩溃
        assert!(extract_pe_version_info_from_bytes(b"MZ_CORRUPT").is_none());
        let corrupt_vi = build_synthetic_pe_with_version(Some(&[10u16, 0, 1, b'X' as u16, 0]));
        let vi_bad = extract_pe_version_info_from_bytes(&corrupt_vi).unwrap();
        assert!(vi_bad.is_empty());

        // 目录名推断纯函数测试
        assert_eq!(
            infer_app_name_from_dir_name(Path::new(r"D:\Portable\FastViewer-v2.3.1-x64-Portable"))
                .as_deref(),
            Some("FastViewer")
        );
        assert_eq!(
            infer_app_name_from_dir_name(Path::new(r"D:\Apps\CoolNote\bin\x64")).as_deref(),
            Some("CoolNote")
        );
        assert_eq!(
            infer_app_name_from_dir_name(Path::new(r"C:\Program Files")).as_deref(),
            None
        );

        // 磁盘写合成 PE 并构造虚拟 InstalledApp
        let temp = TempDirGuard::new("virtual_app");
        let app_dir = temp.path.join("StarEdit_v4.8_Portable");
        fs::create_dir_all(&app_dir).unwrap();
        let main_exe = app_dir.join("staredit.exe");
        let uninst_exe = app_dir.join("uninst.exe");
        fs::write(&main_exe, &pe).unwrap();
        fs::write(&uninst_exe, b"MZ").unwrap();

        let v_from_dir = build_virtual_app_for_target(&app_dir).expect("按目录构造虚拟锚点失败");
        assert!(is_force_clean_anchor(&v_from_dir));
        assert_eq!(v_from_dir.name, "StarEdit Pro");
        assert_eq!(v_from_dir.publisher, "NebulaSoft Co., Ltd.");
        assert_eq!(v_from_dir.version, "4.8.2.100");
        assert!(v_from_dir.display_icon.contains("staredit.exe"));

        let terms = match_terms_for_virtual_app(&v_from_dir);
        assert!(terms.app_terms.iter().any(|t| t == "StarEdit Pro"));
        assert!(terms.publisher_terms.iter().any(|t| t == "NebulaSoft"));
        assert!(terms.exe_names.iter().any(|e| e == "staredit.exe"));

        // 也支持直接传入 .exe 与 .lnk
        let v_from_exe = build_virtual_app_for_target(&main_exe).unwrap();
        assert_eq!(v_from_exe.name, "StarEdit Pro");
        assert_eq!(
            normalize_path(Path::new(&v_from_exe.install_location)).unwrap(),
            normalize_path(&app_dir).unwrap()
        );
    }

    #[test]
    fn validate_force_clean_target_blocks_protected_mixed_and_conflicting_dirs() {
        let temp = TempDirGuard::new("precheck");
        let mut bl = KnownFoldersBlacklist::capture_current();
        bl.add_protected_exact_dir(&temp.path, "测试临时根目录");

        let other_installed = InstalledApp {
            key_name: "OtherInstalled".into(),
            name: "Other Installed".into(),
            install_location: temp
                .path
                .join("Apps")
                .join("OtherInstalled")
                .display()
                .to_string(),
            ..Default::default()
        };
        let apps_parent = temp.path.join("Apps");
        fs::create_dir_all(apps_parent.join("OtherInstalled")).unwrap();

        let mixed_dir = temp.path.join("MixedVault");
        for sub in ["SubOne", "SubTwo", "SubThree"] {
            let p = mixed_dir.join(sub);
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join(format!("{sub}.exe")), b"MZ").unwrap();
        }

        let safe_portable = temp.path.join("GreenNote");
        fs::create_dir_all(&safe_portable).unwrap();
        fs::write(safe_portable.join("GreenNote.exe"), b"MZ").unwrap();

        let dummy_target = InstalledApp {
            key_name: format!("{FORCE_CLEAN_KEY_PREFIX}test"),
            name: "GreenNote".into(),
            install_location: safe_portable.display().to_string(),
            display_icon: safe_portable.join("GreenNote.exe").display().to_string(),
            source_kind: SourceKind::Portable,
            ..Default::default()
        };
        let ctx = SafetyContext::for_test(dummy_target, vec![other_installed], bl);

        // 1) 盘符根目录 D:\ / C:\ 必须直接拒绝
        let err_drive = validate_force_clean_target(Path::new(r"D:\"), &ctx).unwrap_err();
        assert_eq!(err_drive.kind, ForceCleanBlockKind::Blacklist);
        assert!(err_drive.message.contains("盘符"));

        // 2) Program Files / Windows / 用户目录本身必须直接拒绝
        let err_pf = validate_force_clean_target(Path::new(r"C:\Program Files"), &ctx).unwrap_err();
        assert_eq!(err_pf.kind, ForceCleanBlockKind::Blacklist);

        let err_win =
            validate_force_clean_target(Path::new(r"C:\Windows\System32"), &ctx).unwrap_err();
        assert_eq!(err_win.kind, ForceCleanBlockKind::Blacklist);

        if let Ok(profile) = std::env::var("USERPROFILE") {
            let err_prof = validate_force_clean_target(Path::new(&profile), &ctx).unwrap_err();
            assert_eq!(err_prof.kind, ForceCleanBlockKind::Blacklist);
        }

        // 3) 白名单目录（如 NVIDIA / EdgeWebView）直接拒绝
        let err_wl = validate_force_clean_target(
            Path::new(r"C:\Program Files\NVIDIA Corporation\PhysX"),
            &ctx,
        )
        .unwrap_err();
        assert_eq!(err_wl.kind, ForceCleanBlockKind::Whitelist);

        // 4) 包含其他已安装软件的父目录必须拒绝
        let err_trie = validate_force_clean_target(&apps_parent, &ctx).unwrap_err();
        assert_eq!(
            err_trie.kind,
            ForceCleanBlockKind::ConflictWithInstalledApps
        );
        assert!(
            err_trie
                .conflicting_apps
                .iter()
                .any(|n| n == "Other Installed")
        );

        // 5) 多软件混装目录必须拒绝（即使用随机目录名 MixedVault 且无根目录 exe）
        let mixed_virtual = build_virtual_app_for_target(&mixed_dir).unwrap();
        let mixed_ctx = SafetyContext::for_test(mixed_virtual, Vec::new(), ctx.blacklist.clone());
        let err_mixed = validate_force_clean_target(&mixed_dir, &mixed_ctx).unwrap_err();
        assert_eq!(err_mixed.kind, ForceCleanBlockKind::MixedInstallDir);

        // 6) 专属独立绿色软件目录必须放行
        let ok_dir =
            validate_force_clean_target(&safe_portable, &ctx).expect("独立绿色目录应当通过");
        assert_eq!(
            normalize_path(&ok_dir).unwrap(),
            normalize_path(&safe_portable).unwrap()
        );
    }

    #[test]
    fn prepare_force_clean_scans_quarantines_and_restores_portable_app() {
        let temp = TempDirGuard::new("e2e_force_clean");
        let desktop = temp.path.join("Desktop");
        let local_appdata = temp.path.join("LocalAppData");
        let roaming = temp.path.join("Roaming");
        let q_root = temp.path.join("Quarantine");
        let portable_dir = temp.path.join("PortableSuite").join("PocketCalc");
        for d in [&desktop, &local_appdata, &roaming, &q_root, &portable_dir] {
            fs::create_dir_all(d).unwrap();
        }

        let words = build_version_info_words(&[
            ("ProductName", "PocketCalc"),
            ("CompanyName", "TinyTools Studio"),
            ("FileDescription", "Pocket Calculator Portable"),
            ("FileVersion", "1.4.0.0"),
        ]);
        let pe = build_synthetic_pe_with_version(Some(&words));
        let exe_path = portable_dir.join("pocketcalc.exe");
        fs::write(&exe_path, &pe).unwrap();
        fs::write(portable_dir.join("settings.ini"), b"theme=dark\n").unwrap();

        let shortcut = desktop.join("PocketCalc.lnk");
        create_test_lnk(&shortcut, &exe_path, Some(&portable_dir));

        let mut scan_ctx = ScanContext::empty_for_test();
        scan_ctx.local_appdata = Some(local_appdata);
        scan_ctx.roaming_appdata = Some(roaming);
        scan_ctx.user_ctx.desktop = desktop.display().to_string();
        scan_ctx.shortcut_dirs = vec![ShortcutSearchDir::shallow(&desktop)];
        scan_ctx.registry_roots_override = Some(Vec::<RegistryRootOverride>::new());

        let result = prepare_force_clean(&exe_path, &[], &scan_ctx);
        assert!(result.located_match.is_none());
        assert!(result.precheck.is_ok(), "{:?}", result.precheck);
        let v_app = result.virtual_app.as_ref().unwrap();
        assert_eq!(v_app.name, "PocketCalc");
        assert_eq!(v_app.publisher, "TinyTools Studio");
        assert_eq!(v_app.version, "1.4.0.0");

        let session = result.session.expect("应当产出 LeftoverSession");
        assert!(
            session.evaluated.high_program_residue.iter().any(
                |e| matches!(&e.item.location, LeftoverLocation::Path(p) if p == &portable_dir)
            )
        );
        assert!(
            session
                .evaluated
                .high_program_residue
                .iter()
                .any(|e| matches!(&e.item.location, LeftoverLocation::Path(p) if p == &shortcut))
        );
        assert!(
            session
                .evaluated
                .items
                .iter()
                .all(|e| e.group != SafetyGroup::Blocked)
        );

        let selected = session.selected_ids();
        assert!(!selected.is_empty());
        let exec = execute_checked_cleanup(
            &session.app,
            &session.evaluated,
            &selected,
            &CleanupOptions {
                delete_mode: DeleteMode::Quarantine,
                quarantine_root: Some(q_root.clone()),
                ..Default::default()
            },
            None,
            None,
        )
        .expect("强制清理移入隔离区应成功");
        assert!(!portable_dir.exists());
        assert!(!shortcut.exists());

        // 100% 事务还原验证
        let restore_rep = restore_all_in(
            &q_root,
            &exec.report.manifest.tx_id,
            &RestoreOptions {
                quarantine_root: Some(q_root.clone()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(restore_rep.failed_count, 0);
        assert!(exe_path.is_file());
        assert!(shortcut.is_file());
    }

    #[test]
    fn preview_blocks_protected_dirs_and_prepare_handles_registry_sandbox_and_personal_data() {
        use crate::ipc::protocol::{RegistryHive, RegistryView};
        use windows_registry::CURRENT_USER;

        let temp = TempDirGuard::new("preview_and_reg");
        let reg_id = format!(
            "fc_p2_3_{}_{}",
            std::process::id(),
            FC_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let reg_base = format!(r"Software\FastUninstallerTest\{reg_id}");
        struct RegCleanupGuard(String);
        impl Drop for RegCleanupGuard {
            fn drop(&mut self) {
                if let Ok(root) = CURRENT_USER.open(r"Software\FastUninstallerTest") {
                    let _ = root.remove_tree(&self.0);
                    if root.keys().map(|mut k| k.next().is_none()).unwrap_or(false) {
                        let _ = CURRENT_USER.remove_tree(r"Software\FastUninstallerTest");
                    }
                }
            }
        }
        let _reg_guard = RegCleanupGuard(reg_id.clone());

        let sw_base = format!(r"{reg_base}\Software");
        let sw_app_rel = format!(r"{sw_base}\PocketStudio");
        let sw_key = CURRENT_USER.create(&sw_app_rel).unwrap();
        sw_key.set_string("InstallDir", "demo").unwrap();

        let local_appdata = temp.path.join("LocalAppData");
        let app_cache = local_appdata.join("PocketStudio");
        let roaming = temp.path.join("Roaming");
        let roaming_saves = roaming.join("PocketStudio").join("Saves");
        let docs = temp.path.join("Documents");
        let installed_dir = temp.path.join("Installed").join("ExistingSuite");
        let installed_exe = installed_dir.join("suite.exe");
        let portable_dir = temp.path.join("Portable").join("PocketStudio");
        let q_root = temp.path.join("Quarantine");
        for d in [
            &app_cache,
            &roaming_saves,
            &docs,
            &installed_dir,
            &portable_dir,
            &q_root,
        ] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(&installed_exe, b"MZ").unwrap();
        fs::write(app_cache.join("cache.bin"), b"cache-bytes").unwrap();
        let save_file = roaming_saves.join("save01.sav");
        fs::write(&save_file, b"user-save-payload").unwrap();

        let words = build_version_info_words(&[
            ("ProductName", "PocketStudio"),
            ("CompanyName", "StudioCraft Inc."),
            ("FileDescription", "PocketStudio Portable"),
            ("FileVersion", "2.1.0.0"),
        ]);
        let pe = build_synthetic_pe_with_version(Some(&words));
        let portable_exe = portable_dir.join("pocketstudio.exe");
        fs::write(&portable_exe, &pe).unwrap();

        let existing_app = InstalledApp {
            key_name: "ExistingSuite".into(),
            name: "Existing Suite".into(),
            install_location: installed_dir.display().to_string(),
            display_icon: format!("\"{}\",-101", installed_exe.display()),
            ..Default::default()
        };

        let mut scan_ctx = ScanContext::empty_for_test();
        scan_ctx.local_appdata = Some(local_appdata);
        scan_ctx.roaming_appdata = Some(roaming);
        scan_ctx.user_ctx.documents = docs.display().to_string();
        scan_ctx.registry_roots_override = Some(vec![RegistryRootOverride {
            hive: RegistryHive::Hkcu,
            view: RegistryView::Default,
            physical_hive: RegistryHive::Hkcu,
            software_base: sw_base,
            uninstall_base: format!(r"{reg_base}\Uninstall"),
            app_paths_base: format!(r"{reg_base}\AppPaths"),
            run_bases: vec![format!(r"{reg_base}\Run")],
        }]);

        // 1) 受保护系统根目录与已安装软件目录在扫描前即被拒绝
        for bad_target in [
            Path::new(r"D:\"),
            Path::new(r"C:\Windows"),
            Path::new(r"C:\Program Files"),
            installed_dir.as_path(),
            installed_exe.as_path(),
        ] {
            let blocked_res = inspect_force_clean_preview(
                bad_target,
                std::slice::from_ref(&existing_app),
                &scan_ctx,
            );
            assert!(
                blocked_res.precheck.is_err(),
                "目标 {} 必须被安全引擎前置拦截",
                bad_target.display()
            );
            assert!(blocked_res.session.is_none());
        }

        // 2) 轻量预检独立绿色软件：产出演示元数据但不触发残留扫描
        let preview_ok = inspect_force_clean_preview(
            &portable_exe,
            std::slice::from_ref(&existing_app),
            &scan_ctx,
        );
        assert!(preview_ok.precheck.is_ok(), "{:?}", preview_ok.precheck);
        assert!(preview_ok.session.is_none());
        assert!(preview_ok.located_match.is_none());
        assert_eq!(
            preview_ok.virtual_app.as_ref().unwrap().name,
            "PocketStudio"
        );

        // 3) 完整扫描 -> 安全裁决 -> 隔离区事务清理 -> 100% 还原（个人数据保持未勾选不被误删）
        let full = prepare_force_clean(
            &portable_exe,
            std::slice::from_ref(&existing_app),
            &scan_ctx,
        );
        assert!(full.precheck.is_ok());
        let session = full.session.expect("应返回扫描裁决会话");
        assert!(
            session.evaluated.high_program_residue.iter().any(
                |e| matches!(&e.item.location, LeftoverLocation::Path(p) if p == &portable_dir)
            )
        );
        assert!(
            session
                .evaluated
                .medium_suspected
                .iter()
                .chain(session.evaluated.high_program_residue.iter())
                .any(|e| matches!(
                    &e.item.location,
                    LeftoverLocation::Registry { key_path, .. } if key_path == &sw_app_rel
                ))
        );
        assert!(
            session
                .evaluated
                .personal_data
                .iter()
                .any(|e| !e.verdict.default_checked && !session.is_checked(&e.item.id))
        );

        let selected = session.selected_ids();
        let exec = execute_checked_cleanup(
            &session.app,
            &session.evaluated,
            &selected,
            &CleanupOptions {
                delete_mode: DeleteMode::Quarantine,
                quarantine_root: Some(q_root.clone()),
                ..Default::default()
            },
            None,
            None,
        )
        .unwrap();
        assert!(!portable_dir.exists());
        assert!(save_file.exists(), "未勾选的个人数据存档不得被清理");

        let restore_rep = restore_all_in(
            &q_root,
            &exec.report.manifest.tx_id,
            &RestoreOptions {
                quarantine_root: Some(q_root.clone()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(restore_rep.failed_count, 0);
        assert!(portable_exe.is_file());
    }
}
