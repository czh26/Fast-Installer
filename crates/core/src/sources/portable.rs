//! 绿色便携软件目录扫描与 MFT 辅助发现数据源（P3-4 子任务 A）。
//!
//! - [`scan_portable_directories`]：扫描用户配置的便携根目录（最大深度 2，严格跳过符号链接与重解析点）；
//! - [`discover_portable_dirs_from_mft`]：结合 Tier 2 [`CompactMftIndex`] 发现全盘含 `.exe` 且未被现有安装软件覆盖的目录；
//! - 复用 [`crate::force_clean::extract_pe_version_info`]（基于 `pelite` 只读有界解析 PE `VersionInfo`），
//!   提取 `ProductName` / `CompanyName` / `FileVersion`，并标记 [`SourceKind::Portable`]（`source_badges: ["便携扫描"]`）。

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, UNIX_EPOCH};

use windows::Win32::Foundation::FILETIME;

use crate::force_clean::{
    PeVersionInfo, extract_pe_version_info, infer_app_name_from_dir_name, select_primary_exe_in_dir,
};
use crate::ipc::IpcError;
use crate::ipc::client::ElevatedClient;
use crate::ipc::protocol::{Request, Response};
use crate::leftovers::files::enumerate_dir;
use crate::leftovers::mft::{
    CompactMftIndex, MftSessionIndex, VolumeMftStatus, collect_covered_app_locations,
};
use crate::leftovers::{
    collapse_whitespace, is_generic_exe_name, is_unsafe_substring_anchor, is_valid_match_term,
    normalize_path_buf,
};
use crate::model::{InstalledApp, SourceKind};
use crate::quarantine::reg_hive::is_current_process_elevated;
use crate::registry::filetime_to_local_date;
use crate::uninstall::expand_env;

/// 便携软件在 [`InstalledApp::source_badges`] 中使用的标准徽章文本。
pub const PORTABLE_SOURCE_BADGE: &str = "便携扫描";

/// 用户配置便携根目录扫描的最大目录深度。
pub const MAX_PORTABLE_SCAN_DEPTH: usize = 2;

/// `force_clean::extract_pe_version_info` 的语义别名导出，便于便携扫描模块与外部调用方复用。
pub fn read_pe_version_info(path: &Path) -> Option<PeVersionInfo> {
    extract_pe_version_info(path)
}

/// 常见的多软件共享容器名（全小写），避免把父容器本身误当成单个软件。
const GENERIC_PORTABLE_CONTAINER_NAMES: &[&str] = &[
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
    "portableapps",
    "green",
    "utils",
    "utilities",
    "downloads",
    "desktop",
    "documents",
];

/// PE `ProductName` / `FileDescription` 中常见无意义占位字符串（全小写）。
const GENERIC_PE_NAMES: &[&str] = &[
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

/// MFT 辅助发现便携候选目录的执行结果（含降级说明与卷状态）。
#[derive(Debug, Clone, Default)]
pub struct PortableMftDiscoveryResult {
    /// 发现的尚未被现有已安装列表覆盖的候选目录列表。
    pub candidate_dirs: Vec<PathBuf>,
    /// 各固定卷 MFT 状态报告。
    pub volume_statuses: Vec<VolumeMftStatus>,
    /// 非提权/取消授权/Worker 不可用时的中文降级提示。
    pub fallback_note: Option<String>,
    /// 是否经提权 Worker 查询获得。
    pub used_worker: bool,
    /// 耗时。
    pub elapsed: Duration,
}

/// 便携软件扫描综合汇总结果。
#[derive(Debug, Clone, Default)]
pub struct PortableScanResult {
    /// 扫描得到的绿色便携软件列表（均标记 `SourceKind::Portable` 与 `["便携扫描"]`）。
    pub apps: Vec<InstalledApp>,
    /// 实际扫描的用户配置根目录数。
    pub scanned_configured_roots: usize,
    /// 通过 MFT 发现并纳入扫描的候选目录数。
    pub mft_candidate_dir_count: usize,
    /// 扫描过程中降级或跳过提示。
    pub notes: Vec<String>,
    /// 扫描总耗时。
    pub elapsed: Duration,
}

/// 扫描用户配置的绿色便携软件根目录（最大深度 2，跳过符号链接/重解析点），
/// 过滤已被 `existing_apps` 覆盖的条目，提取 PE `VersionInfo` 并标记 [`SourceKind::Portable`]。
pub fn scan_portable_directories(
    dirs: &[PathBuf],
    existing_apps: &[InstalledApp],
) -> Vec<InstalledApp> {
    if dirs.is_empty() {
        return Vec::new();
    }

    let covered = CoveredAppIndex::from_existing(existing_apps);
    let mut apps = Vec::new();
    let mut seen_app_keys = HashSet::new();

    for raw_root in dirs {
        let Some(root) = resolve_configured_root(raw_root) else {
            continue;
        };
        if !is_safe_real_dir(&root) {
            continue;
        }
        scan_single_configured_root(&root, &covered, &mut seen_app_keys, &mut apps);
    }

    apps.sort_unstable_by_key(|a| a.display_name().to_lowercase());
    apps
}

/// 结合 [`CompactMftIndex`] 发现全盘包含非通用 `.exe` 且未被 `existing_apps` 覆盖的候选目录。
pub fn discover_portable_dirs_from_mft(
    index: &CompactMftIndex,
    existing_apps: &[InstalledApp],
) -> Vec<PathBuf> {
    index.discover_portable_candidate_dirs(existing_apps)
}

/// 通过本地提权或 [`ElevatedClient`] 从全盘 MFT 索引发现未收录的便携软件候选目录；
/// 在非提权、取消 UAC 或 Worker 不可用时平稳降级返回空列表与中文说明。
pub fn discover_portable_dirs_via_worker_or_local(
    existing_apps: &[InstalledApp],
    client: Option<&ElevatedClient>,
    allow_elevation: bool,
) -> PortableMftDiscoveryResult {
    let start = Instant::now();
    if is_current_process_elevated() {
        let session = MftSessionIndex::build_from_system();
        let candidate_dirs = discover_portable_dirs_from_mft(session.index(), existing_apps);
        let volume_statuses = session.volume_statuses().to_vec();
        return PortableMftDiscoveryResult {
            candidate_dirs,
            volume_statuses,
            fallback_note: None,
            used_worker: false,
            elapsed: start.elapsed(),
        };
    }

    let Some(worker) = client else {
        return PortableMftDiscoveryResult {
            fallback_note: Some(
                "当前进程未以管理员身份运行且未连接提权 Worker，已跳过全盘 MFT 便携软件探索（仅扫描已配置目录）"
                    .to_owned(),
            ),
            elapsed: start.elapsed(),
            ..Default::default()
        };
    };

    if !allow_elevation && !worker.has_active_session() {
        return PortableMftDiscoveryResult {
            fallback_note: Some(
                "未启用按需提权授权，已跳过全盘 MFT 便携软件探索（仅扫描已配置目录）".to_owned(),
            ),
            elapsed: start.elapsed(),
            ..Default::default()
        };
    }

    let (covered_dirs, _) = collect_covered_app_locations(existing_apps);
    let covered_strings: Vec<String> = covered_dirs
        .into_iter()
        .map(|p| p.display().to_string())
        .collect();

    match worker.call(Request::MftDiscoverPortableDirs {
        covered_dirs: covered_strings,
        auto_refresh: true,
    }) {
        Ok(Response::MftDiscoverPortableDirsResult {
            candidate_dirs,
            summary,
            ..
        }) => PortableMftDiscoveryResult {
            candidate_dirs: candidate_dirs.into_iter().map(PathBuf::from).collect(),
            volume_statuses: summary
                .volumes
                .into_iter()
                .map(VolumeMftStatus::from)
                .collect(),
            fallback_note: None,
            used_worker: true,
            elapsed: start.elapsed(),
        },
        Ok(other) => PortableMftDiscoveryResult {
            fallback_note: Some(format!("提权 Worker 返回非预期便携发现响应：{other:?}")),
            used_worker: true,
            elapsed: start.elapsed(),
            ..Default::default()
        },
        Err(IpcError::ElevationCancelled) => PortableMftDiscoveryResult {
            fallback_note: Some(
                "用户取消了管理员 UAC 授权，已平稳降级为仅扫描配置的便携目录".to_owned(),
            ),
            elapsed: start.elapsed(),
            ..Default::default()
        },
        Err(err) => PortableMftDiscoveryResult {
            fallback_note: Some(format!(
                "提权 Worker 不可用（{err}），已平稳降级为仅扫描配置的便携目录"
            )),
            elapsed: start.elapsed(),
            ..Default::default()
        },
    }
}

/// 根据已知 [`CompactMftIndex`] 与用户配置目录联合扫描绿色便携软件（纯本地可测入口）。
pub fn scan_portable_with_mft(
    configured_dirs: &[PathBuf],
    existing_apps: &[InstalledApp],
    index: Option<&CompactMftIndex>,
) -> PortableScanResult {
    let start = Instant::now();
    let covered = CoveredAppIndex::from_existing(existing_apps);
    let mut apps = Vec::new();
    let mut seen_app_keys = HashSet::new();
    let mut scanned_configured_roots = 0usize;

    for raw_root in configured_dirs {
        let Some(root) = resolve_configured_root(raw_root) else {
            continue;
        };
        if !is_safe_real_dir(&root) {
            continue;
        }
        scanned_configured_roots += 1;
        scan_single_configured_root(&root, &covered, &mut seen_app_keys, &mut apps);
    }

    let mut mft_candidate_dir_count = 0usize;
    if let Some(mft_index) = index {
        let resolved_roots: Vec<PathBuf> = configured_dirs
            .iter()
            .filter_map(|p| resolve_configured_root(p))
            .collect();
        let allow_temp_under_roots = resolved_roots.iter().any(|r| {
            r.to_string_lossy()
                .to_ascii_lowercase()
                .contains(r"\appdata\local\temp")
        });
        let mft_dirs: Vec<PathBuf> = if allow_temp_under_roots {
            let (covered_dirs, covered_exes) = collect_covered_app_locations(existing_apps);
            mft_index
                .discover_portable_candidate_dirs_with_options(&covered_dirs, &covered_exes, false)
                .into_iter()
                .filter(|cand| {
                    let lc = cand.to_string_lossy().to_ascii_lowercase();
                    !lc.contains(r"\appdata\local\temp")
                        || resolved_roots.iter().any(|root| {
                            let root_lc = root
                                .to_string_lossy()
                                .trim_end_matches('\\')
                                .to_ascii_lowercase();
                            lc == root_lc || lc.starts_with(&format!(r"{root_lc}\"))
                        })
                })
                .collect()
        } else {
            discover_portable_dirs_from_mft(mft_index, existing_apps)
        };
        mft_candidate_dir_count = mft_dirs.len();
        for cand_dir in mft_dirs {
            if !is_safe_real_dir(&cand_dir) {
                continue;
            }
            try_collect_app_dir(&cand_dir, &covered, &mut seen_app_keys, &mut apps);
        }
    }

    apps.sort_unstable_by_key(|a| a.display_name().to_lowercase());
    PortableScanResult {
        apps,
        scanned_configured_roots,
        mft_candidate_dir_count,
        notes: Vec::new(),
        elapsed: start.elapsed(),
    }
}

/// 完整便携软件扫描入口：始终扫描用户配置的根目录，并按需结合 MFT（支持本地提权或 Worker IPC）。
pub fn scan_portable_apps(
    configured_dirs: &[PathBuf],
    existing_apps: &[InstalledApp],
    client: Option<&ElevatedClient>,
    use_mft: bool,
    allow_elevation: bool,
) -> PortableScanResult {
    let start = Instant::now();
    let covered = CoveredAppIndex::from_existing(existing_apps);
    let mut apps = Vec::new();
    let mut seen_app_keys = HashSet::new();
    let mut notes = Vec::new();
    let mut scanned_configured_roots = 0usize;

    for raw_root in configured_dirs {
        let Some(root) = resolve_configured_root(raw_root) else {
            continue;
        };
        if !is_safe_real_dir(&root) {
            continue;
        }
        scanned_configured_roots += 1;
        scan_single_configured_root(&root, &covered, &mut seen_app_keys, &mut apps);
    }

    let mut mft_candidate_dir_count = 0usize;
    if use_mft {
        let discovery =
            discover_portable_dirs_via_worker_or_local(existing_apps, client, allow_elevation);
        if let Some(note) = discovery.fallback_note {
            notes.push(note);
        }
        for v in discovery.volume_statuses {
            if let Some(reason) = v.skipped_reason {
                notes.push(reason);
            }
        }
        mft_candidate_dir_count = discovery.candidate_dirs.len();
        for cand_dir in discovery.candidate_dirs {
            if !is_safe_real_dir(&cand_dir) {
                continue;
            }
            try_collect_app_dir(&cand_dir, &covered, &mut seen_app_keys, &mut apps);
        }
    }

    apps.sort_unstable_by_key(|a| a.display_name().to_lowercase());
    PortableScanResult {
        apps,
        scanned_configured_roots,
        mft_candidate_dir_count,
        notes,
        elapsed: start.elapsed(),
    }
}

// ============================================================================
// 内部目录遍历、去重覆盖索引与 PE 元数据组装
// ============================================================================

struct CoveredAppIndex {
    dirs_lc: Vec<String>,
    exes_lc: HashSet<String>,
}

impl CoveredAppIndex {
    fn from_existing(existing_apps: &[InstalledApp]) -> Self {
        let (dirs, exes) = collect_covered_app_locations(existing_apps);
        let dirs_lc = dirs
            .into_iter()
            .map(|p| normalize_key(&p))
            .filter(|s| !s.is_empty())
            .collect();
        let exes_lc = exes
            .into_iter()
            .map(|p| normalize_key(&p))
            .filter(|s| !s.is_empty())
            .collect();
        Self { dirs_lc, exes_lc }
    }

    fn is_dir_covered(&self, dir: &Path) -> bool {
        let key = normalize_key(dir);
        if key.is_empty() {
            return true;
        }
        // Scoop 与 Chocolatey 管理的包目录由包管理器数据源负责，不重复当成手动便携扫描
        if key.contains(r"\scoop\apps\") || key.contains(r"\chocolatey\lib\") {
            return true;
        }
        for cov in &self.dirs_lc {
            if key == *cov {
                return true;
            }
            if let Some(rest) = key.strip_prefix(cov.as_str())
                && rest.starts_with('\\')
            {
                return true;
            }
            if let Some(rest) = cov.strip_prefix(key.as_str())
                && rest.starts_with('\\')
            {
                return true;
            }
        }
        false
    }

    fn is_exe_covered(&self, exe: &Path) -> bool {
        let key = normalize_key(exe);
        if self.exes_lc.contains(&key) {
            return true;
        }
        if let Some(parent) = exe.parent() {
            return self.is_dir_covered(parent);
        }
        false
    }
}

fn resolve_configured_root(raw: &Path) -> Option<PathBuf> {
    let raw_str = raw.to_string_lossy();
    let trimmed = raw_str.trim().trim_matches('"').trim();
    if trimmed.is_empty() {
        return None;
    }
    let expanded = expand_env(trimmed);
    let clean = expanded.trim().trim_matches('"').trim();
    if clean.is_empty() {
        return None;
    }
    Some(normalize_path_buf(Path::new(clean)))
}

fn is_safe_real_dir(dir: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return false;
    };
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return false;
    }
    if is_unsafe_substring_anchor(dir) {
        return false;
    }
    !is_ignored_dir_path(dir)
}

fn is_ignored_dir_path(dir: &Path) -> bool {
    let lc = dir.to_string_lossy().to_ascii_lowercase();
    lc.contains(r"\$recycle.bin")
        || lc.contains(r"\system volume information")
        || lc.contains(r"\.git")
        || lc.contains(r"\node_modules")
        || lc.contains(r"\windowsapps")
}

fn scan_single_configured_root(
    root: &Path,
    covered: &CoveredAppIndex,
    seen_app_keys: &mut HashSet<String>,
    out: &mut Vec<InstalledApp>,
) {
    let Ok(entries) = enumerate_dir(root) else {
        return;
    };

    let mut subdirs_depth1 = Vec::new();
    let mut direct_exes = Vec::new();

    for entry in entries {
        if entry.is_reparse {
            continue;
        }
        if entry.is_dir {
            if !is_skippable_leaf_name(&entry.name) {
                subdirs_depth1.push(root.join(&entry.name));
            }
        } else if is_non_generic_exe_file(&entry.name) {
            direct_exes.push(root.join(&entry.name));
        }
    }

    // 情况 1：用户直接把某个单一便携软件目录（而非 Tools/Portable 等容器目录）填进了配置列表
    if subdirs_depth1.is_empty()
        && !direct_exes.is_empty()
        && !is_generic_container_dir(root)
        && try_collect_app_dir(root, covered, seen_app_keys, out)
    {
        return;
    }

    // 情况 2：第 1 层子目录（`root\<sub1>`），若命中 `.exe`（含 `bin`/`app`）则成项，否则继续下探第 2 层（`root\<sub1>\<sub2>`）
    for sub1 in subdirs_depth1 {
        if !is_safe_real_dir(&sub1) {
            continue;
        }
        if try_collect_app_dir(&sub1, covered, seen_app_keys, out) {
            continue;
        }

        // 达到最大深度 2：检查第 2 层子目录
        if MAX_PORTABLE_SCAN_DEPTH >= 2
            && let Ok(sub2_entries) = enumerate_dir(&sub1)
        {
            for sub2 in sub2_entries {
                if !sub2.is_dir || sub2.is_reparse || is_skippable_leaf_name(&sub2.name) {
                    continue;
                }
                let sub2_path = sub1.join(&sub2.name);
                if is_safe_real_dir(&sub2_path) {
                    let _ = try_collect_app_dir(&sub2_path, covered, seen_app_keys, out);
                }
            }
        }
    }

    // 情况 3：直接平铺在容器根目录下的单文件绿色 `.exe`（例如 `D:\Tools\putty.exe`）
    for exe in direct_exes {
        if covered.is_exe_covered(&exe) {
            continue;
        }
        if let Some(app) = build_portable_app_from_standalone_exe(&exe) {
            let dedup_key = format!("exe:{}", normalize_key(&exe));
            if seen_app_keys.insert(dedup_key) {
                out.push(app);
            }
        }
    }
}

fn try_collect_app_dir(
    dir: &Path,
    covered: &CoveredAppIndex,
    seen_app_keys: &mut HashSet<String>,
    out: &mut Vec<InstalledApp>,
) -> bool {
    if covered.is_dir_covered(dir) {
        return false;
    }

    let Some(primary_exe) = select_primary_exe_in_dir(dir) else {
        return false;
    };
    if is_generic_exe_file_path(&primary_exe) || covered.is_exe_covered(&primary_exe) {
        return false;
    }

    let dir_key = format!("dir:{}", normalize_key(dir));
    let exe_key = format!("exe:{}", normalize_key(&primary_exe));
    if seen_app_keys.contains(&dir_key) || seen_app_keys.contains(&exe_key) {
        return true;
    }

    let Some(app) = build_portable_app_from_dir(dir, &primary_exe) else {
        return false;
    };
    seen_app_keys.insert(dir_key);
    seen_app_keys.insert(exe_key);
    out.push(app);
    true
}

fn build_portable_app_from_dir(dir: &Path, primary_exe: &Path) -> Option<InstalledApp> {
    let pe_info = read_pe_version_info(primary_exe);
    let dir_inferred = infer_app_name_from_dir_name(dir);
    let exe_stem = primary_exe
        .file_stem()
        .and_then(|s| s.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && is_valid_match_term(s))
        .map(str::to_owned);

    let product_name = pe_info
        .as_ref()
        .and_then(|vi| vi.product_name.as_deref())
        .and_then(clean_pe_name_candidate);
    let file_desc = pe_info
        .as_ref()
        .and_then(|vi| vi.file_description.as_deref())
        .and_then(clean_pe_name_candidate);
    let publisher = pe_info
        .as_ref()
        .and_then(|vi| vi.company_name.as_deref())
        .map(|s| s.trim().to_owned())
        .unwrap_or_default();
    let version = extract_clean_version(pe_info.as_ref());

    let fallback_leaf = dir
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("便携软件")
        .to_owned();

    let name = product_name
        .or(file_desc)
        .or(dir_inferred)
        .or(exe_stem)
        .unwrap_or(fallback_leaf);

    let norm_dir = normalize_path_buf(dir);
    let norm_exe = normalize_path_buf(primary_exe);
    let (install_date, install_date_inferred) = match infer_file_mtime_date(&norm_exe) {
        Some(d) => (d, true),
        None => (String::new(), false),
    };

    let hash = fnv1a_64(normalize_key(&norm_dir).as_bytes());
    let comments = format!("便携扫描发现（主程序：{}）", norm_exe.display());

    Some(InstalledApp {
        key_name: format!("portable:{hash:016x}"),
        scope: None,
        registry_path: String::new(),
        name,
        publisher,
        version,
        install_date,
        install_date_inferred,
        install_location: norm_dir.display().to_string(),
        display_icon: format!("{},0", norm_exe.display()),
        size_kb: 0,
        uninstall_string: String::new(),
        quiet_uninstall_string: String::new(),
        modify_path: String::new(),
        install_source: String::new(),
        url_info_about: String::new(),
        help_link: String::new(),
        comments,
        is_msi: false,
        flags: Default::default(),
        source_kind: SourceKind::Portable,
        source_badges: vec![PORTABLE_SOURCE_BADGE.to_owned()],
        package_id: norm_dir.display().to_string(),
        signature_status: Default::default(),
        signature_signer: String::new(),
        last_used_date: String::new(),
        last_used_timestamp: None,
        trace_id: String::new(),
    })
}

fn build_portable_app_from_standalone_exe(exe: &Path) -> Option<InstalledApp> {
    let norm_exe = normalize_path_buf(exe);
    let pe_info = read_pe_version_info(&norm_exe);
    let product_name = pe_info
        .as_ref()
        .and_then(|vi| vi.product_name.as_deref())
        .and_then(clean_pe_name_candidate);
    let file_desc = pe_info
        .as_ref()
        .and_then(|vi| vi.file_description.as_deref())
        .and_then(clean_pe_name_candidate);
    let exe_stem = norm_exe
        .file_stem()
        .and_then(|s| s.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let name = product_name.or(file_desc).or(exe_stem)?;
    let publisher = pe_info
        .as_ref()
        .and_then(|vi| vi.company_name.as_deref())
        .map(|s| s.trim().to_owned())
        .unwrap_or_default();
    let version = extract_clean_version(pe_info.as_ref());
    let (install_date, install_date_inferred) = match infer_file_mtime_date(&norm_exe) {
        Some(d) => (d, true),
        None => (String::new(), false),
    };

    let hash = fnv1a_64(normalize_key(&norm_exe).as_bytes());
    Some(InstalledApp {
        key_name: format!("portable:exe:{hash:016x}"),
        scope: None,
        registry_path: String::new(),
        name,
        publisher,
        version,
        install_date,
        install_date_inferred,
        // 单文件便携工具驻留在共享容器根目录中，刻意留空 install_location 避免将整个容器误判为独占目录
        install_location: String::new(),
        display_icon: format!("{},0", norm_exe.display()),
        size_kb: 0,
        uninstall_string: String::new(),
        quiet_uninstall_string: String::new(),
        modify_path: String::new(),
        install_source: String::new(),
        url_info_about: String::new(),
        help_link: String::new(),
        comments: format!("单文件绿色便携工具（路径：{}）", norm_exe.display()),
        is_msi: false,
        flags: Default::default(),
        source_kind: SourceKind::Portable,
        source_badges: vec![PORTABLE_SOURCE_BADGE.to_owned()],
        package_id: norm_exe.display().to_string(),
        signature_status: Default::default(),
        signature_signer: String::new(),
        last_used_date: String::new(),
        last_used_timestamp: None,
        trace_id: String::new(),
    })
}

fn extract_clean_version(pe_info: Option<&PeVersionInfo>) -> String {
    let raw = pe_info
        .and_then(|vi| vi.file_version.as_deref().or(vi.product_version.as_deref()))
        .map(str::trim)
        .unwrap_or("");
    raw.to_owned()
}

fn clean_pe_name_candidate(raw: &str) -> Option<String> {
    let collapsed = collapse_whitespace(raw.trim());
    if collapsed.is_empty() {
        return None;
    }
    let lower = collapsed.to_ascii_lowercase();
    if GENERIC_PE_NAMES.contains(&lower.as_str()) {
        return None;
    }
    Some(collapsed)
}

fn is_generic_container_dir(dir: &Path) -> bool {
    let Some(leaf) = dir.file_name().and_then(|n| n.to_str()) else {
        return true;
    };
    let lower = leaf.trim().to_ascii_lowercase();
    GENERIC_PORTABLE_CONTAINER_NAMES.contains(&lower.as_str())
}

fn is_skippable_leaf_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower.is_empty()
        || lower.starts_with('.')
        || lower.starts_with('$')
        || matches!(
            lower.as_str(),
            "system volume information"
                | "node_modules"
                | "target"
                | "__pycache__"
                | "cache"
                | "caches"
                | "logs"
                | "temp"
                | "tmp"
        )
}

fn is_non_generic_exe_file(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if !lower.ends_with(".exe") {
        return false;
    }
    if is_generic_exe_name(&lower) {
        return false;
    }
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    !(stem.starts_with("unins")
        || stem.contains("uninstall")
        || stem.starts_with("setup")
        || stem.starts_with("update")
        || stem.starts_with("vc_redist")
        || stem.starts_with("vcredist")
        || stem == "createdump"
        || stem == "dxsetup")
}

fn is_generic_exe_file_path(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_none_or(|name| !is_non_generic_exe_file(name))
}

fn normalize_key(path: &Path) -> String {
    normalize_path_buf(path)
        .to_string_lossy()
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

fn infer_file_mtime_date(path: &Path) -> Option<String> {
    let secs = fs::metadata(path)
        .ok()?
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_secs();
    let ticks = (secs + 11_644_473_600) * 10_000_000;
    let ft = FILETIME {
        dwLowDateTime: (ticks & 0xFFFF_FFFF) as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    filetime_to_local_date(ft).ok()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY;

    use super::*;
    use crate::leftovers::mft::VolumeMftMeta;
    use crate::model::{AppCategory, Scope};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let unique = format!(
                "fu_p3_4a_portable_{tag}_{}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0),
                TEST_SEQ.fetch_add(1, Ordering::Relaxed)
            );
            let path = std::env::temp_dir().join(unique);
            fs::create_dir_all(&path).expect("创建便携扫描测试临时目录失败");
            Self { path }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    /// 构造包含真实 UTF-16LE `VS_VERSION_INFO` 资源的最小合法 PE64 字节镜像（无签名/不执行，专用于单测）。
    fn build_minimal_pe64_with_version_info(
        product_name: &str,
        company_name: &str,
        file_version: &str,
    ) -> Vec<u8> {
        let v_words = build_version_info_words(&[
            ("ProductName", product_name),
            ("CompanyName", company_name),
            ("FileVersion", file_version),
        ]);
        build_synthetic_pe_with_version(&v_words)
    }

    fn build_synthetic_pe_with_version(v_words: &[u16]) -> Vec<u8> {
        let rsrc_raw_offset: u32 = 0x400;
        let rsrc_rva: u32 = 0x2000;
        let mut rsrc = Vec::<u8>::new();
        let mut payload = Vec::with_capacity(v_words.len() * 2);
        for w in v_words {
            payload.extend_from_slice(&w.to_le_bytes());
        }

        let root_size = 16 + 8;
        let per_type_meta = (16 + 8) + (16 + 8) + 16;
        let meta_total = root_size + per_type_meta;
        rsrc.resize(meta_total, 0);
        rsrc[14..16].copy_from_slice(&1u16.to_le_bytes());

        let root_entry_off = 16;
        let id_dir_off = root_size;
        let lang_dir_off = id_dir_off + 24;
        let data_entry_off = lang_dir_off + 24;

        rsrc[root_entry_off..root_entry_off + 4].copy_from_slice(&16u32.to_le_bytes());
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
        rsrc.extend_from_slice(&payload);

        let data_rva = rsrc_rva + data_off_in_rsrc as u32;
        rsrc[data_entry_off..data_entry_off + 4].copy_from_slice(&data_rva.to_le_bytes());
        rsrc[data_entry_off + 4..data_entry_off + 8]
            .copy_from_slice(&(payload.len() as u32).to_le_bytes());
        rsrc[data_entry_off + 8..data_entry_off + 12].copy_from_slice(&65001u32.to_le_bytes());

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

        let dd_rsrc = opt + 112 + 2 * 8;
        pe[dd_rsrc..dd_rsrc + 4].copy_from_slice(&rsrc_rva.to_le_bytes());
        pe[dd_rsrc + 4..dd_rsrc + 8].copy_from_slice(&rsrc_virtual_size.to_le_bytes());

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
    fn portable_scan_extracts_pe_metadata_respects_depth_and_deduplicates_existing() {
        let root = TempDirGuard::new("scan");
        let tools_root = root.path.join("Tools");

        // 1) 深度 1 独立便携软件（带真实 PE VersionInfo）：Tools\HexViewer\hxd_port.exe
        let app1_dir = tools_root.join("HexViewer");
        fs::create_dir_all(&app1_dir).unwrap();
        let pe1 =
            build_minimal_pe64_with_version_info("HxD Hex Editor Portable", "Maël Hörz", "2.5.0.0");
        fs::write(app1_dir.join("hxd_port.exe"), &pe1).unwrap();

        // 2) 深度 2 归档子目录：Tools\DevSuite\SubInspector\inspector.exe
        let app2_dir = tools_root.join("DevSuite").join("SubInspector");
        fs::create_dir_all(&app2_dir).unwrap();
        let pe2 =
            build_minimal_pe64_with_version_info("SubInspector Studio", "DevSuite Labs", "1.4.2");
        fs::write(app2_dir.join("inspector.exe"), &pe2).unwrap();

        // 3) 深度 3（超过 max_depth=2），不应被扫描到：Tools\DeepA\DeepB\DeepC\deep.exe
        let deep_dir = tools_root.join("DeepA").join("DeepB").join("DeepC");
        fs::create_dir_all(&deep_dir).unwrap();
        fs::write(deep_dir.join("deep.exe"), &pe1).unwrap();

        // 4) 已被注册表 InstallLocation 覆盖的目录：Tools\AlreadyInstalled\already.exe
        let covered_reg_dir = tools_root.join("AlreadyInstalled");
        fs::create_dir_all(&covered_reg_dir).unwrap();
        fs::write(covered_reg_dir.join("already.exe"), &pe1).unwrap();

        // 5) 已被 UninstallString 所在目录覆盖的目录：Tools\CoveredByUninstall\tool.exe
        let covered_uninst_dir = tools_root.join("CoveredByUninstall");
        fs::create_dir_all(&covered_uninst_dir).unwrap();
        fs::write(covered_uninst_dir.join("tool.exe"), &pe1).unwrap();

        // 6) Scoop 目录不应被重复当成便携扫描项：Tools\scoop\apps\ripgrep\current\rg.exe
        let scoop_dir = tools_root
            .join("scoop")
            .join("apps")
            .join("ripgrep")
            .join("current");
        fs::create_dir_all(&scoop_dir).unwrap();
        fs::write(scoop_dir.join("rg.exe"), &pe1).unwrap();

        let existing_apps = vec![
            InstalledApp {
                key_name: "AlreadyInstalled".to_owned(),
                name: "Already Installed App".to_owned(),
                install_location: covered_reg_dir.display().to_string(),
                scope: Some(Scope::MachineX64),
                ..Default::default()
            },
            InstalledApp {
                key_name: "CoveredByUninst".to_owned(),
                name: "Covered By Uninst".to_owned(),
                uninstall_string: format!(r#""{}\uninst.exe" /S"#, covered_uninst_dir.display()),
                scope: Some(Scope::User),
                ..Default::default()
            },
        ];

        let found = scan_portable_directories(std::slice::from_ref(&tools_root), &existing_apps);
        assert_eq!(
            found.len(),
            2,
            "应只发现 2 个未被覆盖且在深度 2 内的便携软件：{found:?}"
        );

        let hxd = found
            .iter()
            .find(|a| a.name == "HxD Hex Editor Portable")
            .expect("应从 PE VersionInfo 提取 ProductName");
        assert_eq!(hxd.publisher, "Maël Hörz");
        assert_eq!(hxd.version, "2.5.0.0");
        assert_eq!(hxd.source_kind, SourceKind::Portable);
        assert_eq!(hxd.source_badges, vec![PORTABLE_SOURCE_BADGE.to_owned()]);
        assert_eq!(hxd.category(), AppCategory::Portable);
        assert!(hxd.install_date_inferred);

        let insp = found
            .iter()
            .find(|a| a.name == "SubInspector Studio")
            .expect("应发现深度 2 的便携软件");
        assert_eq!(insp.publisher, "DevSuite Labs");
        assert_eq!(insp.version, "1.4.2");

        // 也测试 MFT 辅助发现入口（跳过 AppData\Local\Temp 与已覆盖目录）以及联合便携扫描
        let mut synth_idx = CompactMftIndex::new();
        let vol_d = synth_idx
            .add_volume(VolumeMftMeta {
                drive: "D:".to_owned(),
                filesystem: "NTFS".to_owned(),
                root_frn: 5,
                ntfs_slot5_fallback: true,
            })
            .unwrap();
        let vol_c = synth_idx
            .add_volume(VolumeMftMeta {
                drive: "C:".to_owned(),
                filesystem: "NTFS".to_owned(),
                root_frn: 5,
                ntfs_slot5_fallback: true,
            })
            .unwrap();
        synth_idx
            .push_entry_str(vol_d, 10, 5, FILE_ATTRIBUTE_DIRECTORY.0, "PortableApps")
            .unwrap();
        synth_idx
            .push_entry_str(vol_d, 11, 10, FILE_ATTRIBUTE_DIRECTORY.0, "HxDPortable")
            .unwrap();
        synth_idx
            .push_entry_str(vol_d, 12, 11, 0x20, "hxd_port.exe")
            .unwrap();
        synth_idx
            .push_entry_str(vol_d, 13, 10, FILE_ATTRIBUTE_DIRECTORY.0, "Level1")
            .unwrap();
        synth_idx
            .push_entry_str(vol_d, 14, 13, FILE_ATTRIBUTE_DIRECTORY.0, "Level2")
            .unwrap();
        synth_idx
            .push_entry_str(vol_d, 15, 14, FILE_ATTRIBUTE_DIRECTORY.0, "DeepTool")
            .unwrap();
        synth_idx
            .push_entry_str(vol_d, 16, 15, 0x20, "deep.exe")
            .unwrap();
        // 模拟 C:\Users\Demo\AppData\Local\Temp\InstallerTmp\setup_tmp.exe 应默认被跳过
        synth_idx
            .push_entry_str(vol_c, 20, 5, FILE_ATTRIBUTE_DIRECTORY.0, "Users")
            .unwrap();
        synth_idx
            .push_entry_str(vol_c, 21, 20, FILE_ATTRIBUTE_DIRECTORY.0, "Demo")
            .unwrap();
        synth_idx
            .push_entry_str(vol_c, 22, 21, FILE_ATTRIBUTE_DIRECTORY.0, "AppData")
            .unwrap();
        synth_idx
            .push_entry_str(vol_c, 23, 22, FILE_ATTRIBUTE_DIRECTORY.0, "Local")
            .unwrap();
        synth_idx
            .push_entry_str(vol_c, 24, 23, FILE_ATTRIBUTE_DIRECTORY.0, "Temp")
            .unwrap();
        synth_idx
            .push_entry_str(vol_c, 25, 24, FILE_ATTRIBUTE_DIRECTORY.0, "InstallerTmp")
            .unwrap();
        synth_idx
            .push_entry_str(vol_c, 26, 25, 0x20, "portable_runner.exe")
            .unwrap();
        synth_idx.finalize();

        let synth_mft_dirs = discover_portable_dirs_from_mft(&synth_idx, &existing_apps);
        assert!(
            synth_mft_dirs
                .iter()
                .any(|p| p == Path::new(r"D:\PortableApps\HxDPortable"))
        );
        assert!(
            synth_mft_dirs
                .iter()
                .any(|p| p == Path::new(r"D:\PortableApps\Level1\Level2\DeepTool"))
        );
        assert!(
            !synth_mft_dirs
                .iter()
                .any(|p| p.to_string_lossy().contains("InstallerTmp")),
            "默认生产过滤应跳过 AppData\\Local\\Temp 临时目录"
        );

        let drive_prefix = root
            .path
            .components()
            .next()
            .unwrap()
            .as_os_str()
            .to_string_lossy()
            .trim_end_matches('\\')
            .to_owned();
        let mut idx = CompactMftIndex::new();
        let vol = idx
            .add_volume(VolumeMftMeta {
                drive: drive_prefix,
                filesystem: "NTFS".to_owned(),
                root_frn: 5,
                ntfs_slot5_fallback: true,
            })
            .unwrap();
        let mut frn_seq = 100u64;
        let mut add_mft_file = |file_path: &Path| {
            let mut parent = 5u64;
            let comps: Vec<String> = file_path
                .components()
                .skip(2)
                .map(|c| c.as_os_str().to_string_lossy().to_string())
                .collect();
            for (i, comp) in comps.iter().enumerate() {
                let is_last = i + 1 == comps.len();
                let attrs = if is_last {
                    0x20
                } else {
                    FILE_ATTRIBUTE_DIRECTORY.0
                };
                let frn = frn_seq;
                frn_seq += 1;
                idx.push_entry_str(vol, frn, parent, attrs, comp).unwrap();
                parent = frn;
            }
        };
        add_mft_file(&app1_dir.join("hxd_port.exe"));
        add_mft_file(&deep_dir.join("deep.exe"));
        add_mft_file(&covered_reg_dir.join("already.exe"));
        idx.finalize();

        let combined = scan_portable_with_mft(
            std::slice::from_ref(&tools_root),
            &existing_apps,
            Some(&idx),
        );
        // combined 去重后应包含 app1, app2, deep_dir（MFT 不受深度 2 限制）共 3 项，不包含已覆盖的目录
        assert_eq!(combined.apps.len(), 3);

        // 验证符号链接 / 目录联接（Reparse Point）严格跳过，不重复也不死循环
        let external_dir = root.path.join("ExternalTarget");
        fs::create_dir_all(&external_dir).unwrap();
        let pe_ext = build_minimal_pe64_with_version_info("LinkedTool", "Link Corp", "9.0.0");
        fs::write(external_dir.join("linked.exe"), &pe_ext).unwrap();
        let junction_path = tools_root.join("LinkedJunction");
        let mklink_ok = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction_path.display().to_string(),
                &external_dir.display().to_string(),
            ])
            .output()
            .is_ok_and(|o| o.status.success());
        if mklink_ok {
            let after_junction = scan_portable_directories(&[tools_root], &existing_apps);
            assert!(
                !after_junction.iter().any(|a| a.name == "LinkedTool"),
                "目录联接/重解析点必须跳过"
            );
            let _ = fs::remove_dir(&junction_path);
        }
    }
}
