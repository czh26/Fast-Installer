//! 热点目录并行文件残留扫描器（严格只读，基于 `FindFirstFileExW`）。
//!
//! 扫描范围：
//! - `InstallLocation` 本身（若存在则作为候选纳入）
//! - `%AppData%`、`%LocalAppData%`、`%LocalAppData%Low`、`%ProgramData%`
//! - `Program Files`、`Program Files (x86)`、`Common Files`、`Common Files (x86)`
//! - `%Temp%`（首层目录及匹配主程序/软件名的临时文件）
//! - `%UserProfile%` 下的点号配置目录（`.<app>` 与 `.config\<app>`）
//!
//! 性能与安全策略：
//! - 使用 `FindFirstFileExW` + `FindExInfoBasic` + `FIND_FIRST_EX_LARGE_FETCH` 仅扫描第 1~2 层目录名；
//! - 目录名未命中时直接跳过，命中后再统计目录大小；
//! - 遇到 `FILE_ATTRIBUTE_REPARSE_POINT` 严禁递归跟随，防止符号链接/目录联接死循环；
//! - 遇到 `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS` / `FILE_ATTRIBUTE_OFFLINE` 跳过体积累加，避免把云盘未下载占位符计入本地占用。

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rayon::prelude::*;
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_NO_MORE_FILES,
    ERROR_PATH_NOT_FOUND, HANDLE,
};
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
    FILE_ATTRIBUTE_REPARSE_POINT, FIND_FIRST_EX_FLAGS, FIND_FIRST_EX_LARGE_FETCH, FindClose,
    FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW, FindNextFileW, WIN32_FIND_DATAW,
};

use crate::model::{Evidence, InstalledApp, LeftoverItem, LeftoverKind, LeftoverLocation};

use super::{
    MatchTerms, ScanContext, is_unsafe_substring_anchor, make_leftover_item,
    match_name_against_terms, normalize_path_buf, paths_equal, to_find_pattern,
};

/// 统计目录体积时的最大递归深度，避免畸形路径导致无限遍历。
const MAX_DIR_SIZE_DEPTH: usize = 64;

/// 并行递归计算目录大小的最大层数（超过该深度后切换为单线程栈迭代）。
const PARALLEL_SIZE_DEPTH: usize = 6;

/// 单次热点文件扫描的输出结果。
#[derive(Debug, Default)]
pub(crate) struct FileScanOutput {
    pub items: Vec<LeftoverItem>,
    pub elapsed: Duration,
    pub skipped_reasons: Vec<String>,
}

#[derive(Debug, Clone)]
struct HotspotRoot {
    path: PathBuf,
    label: &'static str,
    is_temp: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct DirEntryInfo {
    pub(crate) name: String,
    pub(crate) is_dir: bool,
    pub(crate) is_reparse: bool,
    pub(crate) size_bytes: u64,
}

/// `FindFirstFileExW` 句柄的 RAII 包装，离开作用域时自动调用 `FindClose`。
struct FindHandle(HANDLE);

impl FindHandle {
    fn open(dir: &Path) -> Result<Option<(Self, WIN32_FIND_DATAW)>, windows::core::Error> {
        let pattern = to_find_pattern(dir);
        let mut data = WIN32_FIND_DATAW::default();

        // SAFETY: `pattern` 为有效的空字符结尾 `HSTRING`，`data` 为可写栈结构体。
        let first = unsafe {
            FindFirstFileExW(
                &pattern,
                FindExInfoBasic,
                (&mut data as *mut WIN32_FIND_DATAW).cast(),
                FindExSearchNameMatch,
                None,
                FIND_FIRST_EX_LARGE_FETCH,
            )
        };

        let handle = match first {
            Ok(h) => h,
            Err(err) if err.code() == ERROR_INVALID_PARAMETER.to_hresult() => {
                // 个别虚拟文件系统不支持 LARGE_FETCH 标志，降级为默认标志重试。
                // SAFETY: 参数合法性与上方一致。
                unsafe {
                    FindFirstFileExW(
                        &pattern,
                        FindExInfoBasic,
                        (&mut data as *mut WIN32_FIND_DATAW).cast(),
                        FindExSearchNameMatch,
                        None,
                        FIND_FIRST_EX_FLAGS(0),
                    )
                }?
            }
            Err(err)
                if err.code() == ERROR_FILE_NOT_FOUND.to_hresult()
                    || err.code() == ERROR_PATH_NOT_FOUND.to_hresult() =>
            {
                return Ok(None);
            }
            Err(err) => return Err(err),
        };

        if handle.is_invalid() || handle.0.is_null() {
            return Ok(None);
        }
        Ok(Some((Self(handle), data)))
    }

    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for FindHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            // SAFETY: `self.0` 由 `FindFirstFileExW` 成功返回且尚未关闭。
            unsafe {
                let _ = FindClose(self.0);
            }
        }
    }
}

/// 并行扫描所有热点目录与 `InstallLocation`，返回候选文件/目录残留。
pub(crate) fn scan_files(
    _app: &InstalledApp,
    terms: &MatchTerms,
    ctx: &ScanContext,
) -> FileScanOutput {
    let start = Instant::now();
    let mut items = Vec::new();
    let mut skipped_reasons = Vec::new();

    // 1) InstallLocation 本身（若存在则直接纳入候选；后续由 P1-4 安全引擎裁决）。
    if let Some(ref install_dir) = terms.normalized_install_location
        && let Ok(meta) = fs::symlink_metadata(install_dir)
    {
        let is_reparse = meta.file_type().is_symlink();
        let is_dir = meta.is_dir();
        let kind = if is_dir {
            LeftoverKind::Dir
        } else {
            LeftoverKind::File
        };
        let size_bytes = if is_dir {
            if is_reparse || is_unsafe_substring_anchor(install_dir) {
                0
            } else {
                compute_dir_size(install_dir)
            }
        } else {
            meta.len()
        };
        items.push(make_leftover_item(
            kind,
            LeftoverLocation::Path(install_dir.clone()),
            size_bytes,
            vec![Evidence::PathEqualsInstallLocation],
        ));
    }

    // 2) 收集并去重热点根目录，利用 rayon 并行扫描第 1~2 层目录名。
    let roots = collect_hotspot_roots(ctx);
    let per_root: Vec<(Vec<LeftoverItem>, Vec<String>)> = roots
        .into_par_iter()
        .map(|root| scan_single_hotspot_root(&root, terms))
        .collect();

    for (root_items, root_skips) in per_root {
        items.extend(root_items);
        skipped_reasons.extend(root_skips);
    }

    // 3) 可选：扫描 %UserProfile% 下的点号配置目录（`.<app>`、`.config\<app>`）。
    if let Some(ref profile_dir) = ctx.user_profile {
        let (dot_items, dot_skips) = scan_user_profile_dotfiles(profile_dir, terms);
        items.extend(dot_items);
        skipped_reasons.extend(dot_skips);
    }

    FileScanOutput {
        items,
        elapsed: start.elapsed(),
        skipped_reasons,
    }
}

fn collect_hotspot_roots(ctx: &ScanContext) -> Vec<HotspotRoot> {
    let candidates = [
        (&ctx.roaming_appdata, "AppData\\Roaming", false),
        (&ctx.local_appdata, "AppData\\Local", false),
        (&ctx.local_appdata_low, "AppData\\LocalLow", false),
        (&ctx.program_data, "ProgramData", false),
        (&ctx.program_files, "Program Files", false),
        (&ctx.program_files_x86, "Program Files (x86)", false),
        (&ctx.common_files, "Common Files", false),
        (&ctx.common_files_x86, "Common Files (x86)", false),
        (&ctx.temp_dir, "Temp", true),
    ];

    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(candidates.len());
    for (opt_path, label, is_temp) in candidates {
        let Some(p) = opt_path else {
            continue;
        };
        let norm = normalize_path_buf(p);
        let key = norm.to_string_lossy().to_lowercase();
        if !key.is_empty() && seen.insert(key) {
            out.push(HotspotRoot {
                path: norm,
                label,
                is_temp,
            });
        }
    }
    out
}

fn scan_single_hotspot_root(
    root: &HotspotRoot,
    terms: &MatchTerms,
) -> (Vec<LeftoverItem>, Vec<String>) {
    let mut items = Vec::new();
    let mut skips = Vec::new();

    let entries = match enumerate_dir(&root.path) {
        Ok(list) => list,
        Err(err) => {
            if err.code() == ERROR_ACCESS_DENIED.to_hresult() {
                skips.push(format!(
                    "无权访问热点目录 {}（{}）",
                    root.label,
                    root.path.display()
                ));
            }
            return (items, skips);
        }
    };

    for entry in entries {
        if entry.is_reparse && entry.is_dir {
            continue;
        }

        if !entry.is_dir {
            // 仅在 %Temp% 下额外检查首层文件名匹配（如安装日志/临时安装包）。
            if root.is_temp {
                let stem = Path::new(&entry.name)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or(&entry.name);
                let hit = match_name_against_terms(stem, terms);
                let mut evidence = Vec::new();
                if let Some(term) = hit.app_term {
                    evidence.push(Evidence::NameMatchesAppName { matched_term: term });
                }
                if let Some(exe) = hit.exe_name {
                    evidence.push(Evidence::ExecutableNameMatch { exe_name: exe });
                }
                if !evidence.is_empty() {
                    let file_path = root.path.join(&entry.name);
                    items.push(make_leftover_item(
                        LeftoverKind::File,
                        LeftoverLocation::Path(file_path),
                        entry.size_bytes,
                        evidence,
                    ));
                }
            }
            continue;
        }

        let layer1_path = root.path.join(&entry.name);
        let l1_equals_install = terms
            .normalized_install_location
            .as_ref()
            .is_some_and(|inst| paths_equal(&layer1_path, inst));

        let hit1 = match_name_against_terms(&entry.name, terms);
        let mut l1_strong_ev = Vec::new();
        if l1_equals_install {
            l1_strong_ev.push(Evidence::PathEqualsInstallLocation);
        }
        if let Some(term) = hit1.app_term {
            l1_strong_ev.push(Evidence::NameMatchesAppName { matched_term: term });
        }
        if let Some(exe) = hit1.exe_name {
            l1_strong_ev.push(Evidence::ExecutableNameMatch { exe_name: exe });
        }

        if !l1_strong_ev.is_empty() {
            if let Some(pub_term) = hit1.publisher_term {
                l1_strong_ev.push(Evidence::NameMatchesPublisher {
                    matched_term: pub_term,
                });
            }
            let size_bytes = if is_unsafe_substring_anchor(&layer1_path) {
                0
            } else {
                compute_dir_size(&layer1_path)
            };
            items.push(make_leftover_item(
                LeftoverKind::Dir,
                LeftoverLocation::Path(layer1_path),
                size_bytes,
                l1_strong_ev,
            ));
            // 第 1 层已精确命中该软件目录，不再重复下降到第 2 层。
            continue;
        }

        // 扫描第 2 层子目录（例如 AppData\<Publisher>\<App> 或 LocalAppData\Programs\<App>）。
        // `%Temp%` 仅在第 1 层命中发布者名称时继续检查第 2 层，避免遍历大量随机临时目录。
        if root.is_temp && hit1.publisher_term.is_none() {
            continue;
        }

        let mut found_layer2_match = false;
        if let Ok(sub_entries) = enumerate_dir(&layer1_path) {
            for sub in sub_entries {
                if !sub.is_dir || sub.is_reparse {
                    continue;
                }
                let layer2_path = layer1_path.join(&sub.name);
                let l2_equals_install = terms
                    .normalized_install_location
                    .as_ref()
                    .is_some_and(|inst| paths_equal(&layer2_path, inst));
                let hit2 = match_name_against_terms(&sub.name, terms);

                let mut l2_ev = Vec::new();
                if l2_equals_install {
                    l2_ev.push(Evidence::PathEqualsInstallLocation);
                }
                if let Some(term) = hit2.app_term {
                    l2_ev.push(Evidence::NameMatchesAppName { matched_term: term });
                }
                if let Some(exe) = hit2.exe_name {
                    l2_ev.push(Evidence::ExecutableNameMatch { exe_name: exe });
                }

                if !l2_ev.is_empty() {
                    found_layer2_match = true;
                    let size_bytes = if is_unsafe_substring_anchor(&layer2_path) {
                        0
                    } else {
                        compute_dir_size(&layer2_path)
                    };
                    items.push(make_leftover_item(
                        LeftoverKind::Dir,
                        LeftoverLocation::Path(layer2_path),
                        size_bytes,
                        l2_ev,
                    ));
                }
            }
        }

        // 若第 1 层仅命中发布者名且其第 2 层未命中具体软件目录（且非 Temp），记录为厂商级候选。
        if !found_layer2_match
            && !root.is_temp
            && let Some(pub_term) = hit1.publisher_term
        {
            let size_bytes = if is_unsafe_substring_anchor(&layer1_path) {
                0
            } else {
                compute_dir_size(&layer1_path)
            };
            items.push(make_leftover_item(
                LeftoverKind::Dir,
                LeftoverLocation::Path(layer1_path),
                size_bytes,
                vec![Evidence::NameMatchesPublisher {
                    matched_term: pub_term,
                }],
            ));
        }
    }

    (items, skips)
}

fn scan_user_profile_dotfiles(
    profile_dir: &Path,
    terms: &MatchTerms,
) -> (Vec<LeftoverItem>, Vec<String>) {
    let mut items = Vec::new();
    let skips = Vec::new();

    let Ok(entries) = enumerate_dir(profile_dir) else {
        return (items, skips);
    };

    for entry in entries {
        if !entry.is_dir || entry.is_reparse || !entry.name.starts_with('.') {
            continue;
        }
        let dir_path = profile_dir.join(&entry.name);
        if entry.name.eq_ignore_ascii_case(".config") {
            if let Ok(cfg_entries) = enumerate_dir(&dir_path) {
                for sub in cfg_entries {
                    if !sub.is_dir || sub.is_reparse {
                        continue;
                    }
                    let hit = match_name_against_terms(&sub.name, terms);
                    let mut ev = Vec::new();
                    if let Some(term) = hit.app_term {
                        ev.push(Evidence::NameMatchesAppName { matched_term: term });
                    }
                    if let Some(exe) = hit.exe_name {
                        ev.push(Evidence::ExecutableNameMatch { exe_name: exe });
                    }
                    if !ev.is_empty() {
                        let sub_path = dir_path.join(&sub.name);
                        let size_bytes = compute_dir_size(&sub_path);
                        items.push(make_leftover_item(
                            LeftoverKind::Dir,
                            LeftoverLocation::Path(sub_path),
                            size_bytes,
                            ev,
                        ));
                    }
                }
            }
            continue;
        }

        let stripped = entry.name.trim_start_matches('.');
        if stripped.is_empty() {
            continue;
        }
        let hit = match_name_against_terms(stripped, terms);
        let mut ev = Vec::new();
        if let Some(term) = hit.app_term {
            ev.push(Evidence::NameMatchesAppName { matched_term: term });
        }
        if let Some(exe) = hit.exe_name {
            ev.push(Evidence::ExecutableNameMatch { exe_name: exe });
        }
        if !ev.is_empty() {
            let size_bytes = compute_dir_size(&dir_path);
            items.push(make_leftover_item(
                LeftoverKind::Dir,
                LeftoverLocation::Path(dir_path),
                size_bytes,
                ev,
            ));
        }
    }

    (items, skips)
}

/// 并行/迭代计算目录实际占用字节数（跳过重解析点与云端未下载占位文件）。
pub(crate) fn compute_dir_size(root: &Path) -> u64 {
    compute_dir_size_depth(root, 0)
}

fn compute_dir_size_depth(dir: &Path, depth: usize) -> u64 {
    if depth >= MAX_DIR_SIZE_DEPTH {
        return 0;
    }
    if depth >= PARALLEL_SIZE_DEPTH {
        return compute_dir_size_iterative(dir, depth);
    }
    let Ok(entries) = enumerate_dir(dir) else {
        return 0;
    };
    let mut file_total: u64 = 0;
    let mut subdirs = Vec::new();
    for entry in entries {
        if entry.is_dir {
            if !entry.is_reparse {
                subdirs.push(dir.join(&entry.name));
            }
        } else {
            file_total = file_total.saturating_add(entry.size_bytes);
        }
    }
    if subdirs.is_empty() {
        return file_total;
    }
    let sub_total: u64 = subdirs
        .into_par_iter()
        .map(|sub| compute_dir_size_depth(&sub, depth + 1))
        .sum();
    file_total.saturating_add(sub_total)
}

fn compute_dir_size_iterative(start_dir: &Path, start_depth: usize) -> u64 {
    let mut total: u64 = 0;
    let mut stack: Vec<(PathBuf, usize)> = vec![(start_dir.to_path_buf(), start_depth)];

    while let Some((dir, depth)) = stack.pop() {
        if depth >= MAX_DIR_SIZE_DEPTH {
            continue;
        }
        let Ok(entries) = enumerate_dir(&dir) else {
            continue;
        };
        for entry in entries {
            if entry.is_dir {
                if !entry.is_reparse {
                    stack.push((dir.join(&entry.name), depth + 1));
                }
            } else {
                total = total.saturating_add(entry.size_bytes);
            }
        }
    }

    total
}

pub(crate) fn enumerate_dir(dir: &Path) -> Result<Vec<DirEntryInfo>, windows::core::Error> {
    let Some((handle, mut data)) = FindHandle::open(dir)? else {
        return Ok(Vec::new());
    };

    let mut out = Vec::new();
    loop {
        if let Some(info) = extract_find_entry(&data) {
            out.push(info);
        }
        // SAFETY: `handle.raw()` 为有效的查找句柄，`data` 为可写栈结构体。
        match unsafe { FindNextFileW(handle.raw(), &mut data) } {
            Ok(()) => {}
            Err(err) if err.code() == ERROR_NO_MORE_FILES.to_hresult() => break,
            Err(err) => return Err(err),
        }
    }

    Ok(out)
}

fn extract_find_entry(data: &WIN32_FIND_DATAW) -> Option<DirEntryInfo> {
    let name_len = data
        .cFileName
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(data.cFileName.len());
    let name = String::from_utf16_lossy(&data.cFileName[..name_len]);
    if name == "." || name == ".." || name.is_empty() {
        return None;
    }

    let attrs = data.dwFileAttributes;
    let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY.0) != 0;
    let is_reparse = (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0;
    let is_cloud_placeholder =
        (attrs & (FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS.0 | FILE_ATTRIBUTE_OFFLINE.0)) != 0;

    let size_bytes = if is_dir || is_cloud_placeholder {
        0
    } else {
        ((data.nFileSizeHigh as u64) << 32) | (data.nFileSizeLow as u64)
    };

    Some(DirEntryInfo {
        name,
        is_dir,
        is_reparse,
        size_bytes,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;
    use crate::leftovers::match_terms;
    use crate::model::{Confidence, DataNature};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempRootGuard {
        path: PathBuf,
    }

    impl TempRootGuard {
        fn new(tag: &str) -> Self {
            let unique = format!(
                "fu_p1_3_files_{tag}_{}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0),
                SEQ.fetch_add(1, Ordering::Relaxed)
            );
            let path = std::env::temp_dir().join(unique);
            fs::create_dir_all(&path).expect("创建临时测试根目录失败");
            Self { path }
        }
    }

    impl Drop for TempRootGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn hotspot_scan_hits_target_and_ignores_stopwords_and_other_vendor_apps() {
        let root = TempRootGuard::new("hotspot");
        let roaming = root.path.join("AppDataRoaming");
        let local = root.path.join("AppDataLocal");
        let local_low = root.path.join("AppDataLocalLow");
        let program_data = root.path.join("ProgramData");
        let program_files = root.path.join("ProgramFiles");
        let temp_dir = root.path.join("Temp");

        let install_dir = program_files.join("AcmeApp");
        fs::create_dir_all(&install_dir).unwrap();
        fs::write(install_dir.join("acme.exe"), vec![b'x'; 128]).unwrap();

        // 1) AppData\Roaming\AcmeApp（第 1 层命中）
        let roaming_target = roaming.join("AcmeApp");
        fs::create_dir_all(&roaming_target).unwrap();
        fs::write(roaming_target.join("config.json"), b"{}").unwrap();

        // 2) ProgramData\AcmeCorp\AcmeApp（第 2 层按 Publisher -> App 命中，同厂商下还有 OtherTool 不应误报）
        let pd_target = program_data.join("AcmeCorp").join("AcmeApp");
        let pd_other = program_data.join("AcmeCorp").join("OtherTool");
        fs::create_dir_all(&pd_target).unwrap();
        fs::create_dir_all(&pd_other).unwrap();
        fs::write(pd_target.join("cache.bin"), vec![1u8; 64]).unwrap();
        fs::write(pd_other.join("keep.bin"), vec![2u8; 32]).unwrap();

        // 3) AppData\Local\Programs\AcmeApp（第 2 层通用容器 Programs 下命中）
        let local_target = local.join("Programs").join("AcmeApp");
        fs::create_dir_all(&local_target).unwrap();
        fs::write(local_target.join("data.dat"), vec![3u8; 16]).unwrap();

        // 4) Temp 下的软件名目录与临时日志文件
        let temp_file = temp_dir.join("AcmeApp_install.log");
        fs::create_dir_all(&temp_dir).unwrap();
        fs::write(&temp_file, b"ok").unwrap();

        // 5) 干扰目录：Common、Update、Microsoft、Data、Tools、Software（绝不能误命中）
        for dir in [&roaming, &local, &local_low, &program_data, &program_files] {
            for noise in ["Common", "Update", "Microsoft", "Data", "Tools", "Software"] {
                let p = dir.join(noise);
                fs::create_dir_all(&p).unwrap();
                fs::write(p.join("keep.txt"), b"important").unwrap();
            }
        }

        let app = InstalledApp {
            key_name: "AcmeApp".into(),
            name: "AcmeApp 2.1.0 (x64)".into(),
            publisher: "AcmeCorp Inc.".into(),
            install_location: install_dir.display().to_string(),
            display_icon: format!(r"{}\acme.exe,0", install_dir.display()),
            ..Default::default()
        };

        let mut ctx = ScanContext::empty_for_test();
        ctx.roaming_appdata = Some(roaming);
        ctx.local_appdata = Some(local);
        ctx.local_appdata_low = Some(local_low);
        ctx.program_data = Some(program_data.clone());
        ctx.program_files = Some(program_files);
        ctx.temp_dir = Some(temp_dir);

        let report = crate::leftovers::scan_leftovers(&app, &ctx);
        assert!(
            report
                .items
                .iter()
                .all(|i| i.confidence == Confidence::Unknown)
        );
        assert!(
            report
                .items
                .iter()
                .all(|i| i.data_nature == DataNature::Unknown)
        );

        let paths: Vec<PathBuf> = report
            .items
            .iter()
            .filter_map(|i| match &i.location {
                LeftoverLocation::Path(p) => Some(p.clone()),
                _ => None,
            })
            .collect();

        assert!(paths.iter().any(|p| paths_equal(p, &install_dir)));
        assert!(paths.iter().any(|p| paths_equal(p, &roaming_target)));
        assert!(paths.iter().any(|p| paths_equal(p, &pd_target)));
        assert!(paths.iter().any(|p| paths_equal(p, &local_target)));
        assert!(paths.iter().any(|p| paths_equal(p, &temp_file)));

        // InstallLocation 在 ProgramFiles 下与直接扫描重合，必须已去重为 1 条并保留全部证据
        let install_items: Vec<_> = report
            .items
            .iter()
            .filter(|i| matches!(&i.location, LeftoverLocation::Path(p) if paths_equal(p, &install_dir)))
            .collect();
        assert_eq!(install_items.len(), 1);
        assert_eq!(install_items[0].size_bytes, 128);
        assert!(
            install_items[0]
                .evidence
                .contains(&Evidence::PathEqualsInstallLocation)
        );
        assert!(
            install_items[0]
                .evidence
                .iter()
                .any(|e| matches!(e, Evidence::NameMatchesAppName { .. }))
        );

        // 同厂商父目录与兄弟目录、所有通用词干扰目录均不得误命中
        assert!(
            !paths
                .iter()
                .any(|p| paths_equal(p, &program_data.join("AcmeCorp")))
        );
        assert!(!paths.iter().any(|p| paths_equal(p, &pd_other)));
        for p in &paths {
            let leaf = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            assert!(
                !matches!(
                    leaf.as_str(),
                    "common" | "update" | "microsoft" | "data" | "tools" | "software"
                ),
                "通用词目录被误命中：{p:?}"
            );
        }

        // 检查目录体积统计是否准确
        let pd_item = report
            .items
            .iter()
            .find(
                |i| matches!(&i.location, LeftoverLocation::Path(p) if paths_equal(p, &pd_target)),
            )
            .unwrap();
        assert_eq!(pd_item.size_bytes, 64);

        let _ = match_terms(&app);
    }
}
