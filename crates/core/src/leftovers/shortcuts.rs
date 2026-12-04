//! 快捷方式残留扫描器（`.lnk` 与 `.url`，严格只读）。
//!
//! 扫描范围：
//! - 当前用户与公共桌面
//! - 当前用户与公共开始菜单 `Programs`（递归）
//! - `Quick Launch` 与 `User Pinned\TaskBar`
//!
//! 技术细节：
//! - `.lnk` 在专用线程中以 `COINIT_APARTMENTTHREADED` 初始化 COM（RAII `ComApartmentGuard` 配对释放），
//!   复用单个 `IShellLinkW` + `IPersistFile` 只读加载并提取目标路径、工作目录、参数与图标路径
//!   （绝不调用会弹窗或阻塞网络寻路的 `Resolve`）；
//! - `.url` 以轻量 INI 解析提取 `URL=`、`IconFile=` 与 `WorkingDirectory=`。

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, CoCreateInstance, IPersistFile, STGM_READ,
};
use windows::Win32::UI::Shell::{IShellLinkW, SLGP_RAWPATH, ShellLink};
use windows::core::{HSTRING, Interface};

use crate::model::{Evidence, InstalledApp, LeftoverItem, LeftoverKind, LeftoverLocation};
use crate::uninstall::expand_env;

use super::com_util::ComApartmentGuard;
use super::files::enumerate_dir;
use super::{
    LeftoverError, MatchTerms, ScanContext, ShortcutSearchDir, is_path_equal_or_under,
    is_unsafe_substring_anchor, make_leftover_item, match_name_against_terms, normalize_path,
    normalize_path_buf, text_references_dir,
};

/// 单次快捷方式文件上限，防止异常目录结构导致无限扫描。
const MAX_SHORTCUT_FILES: usize = 5_000;

/// 读取 `.url` 文本的最大字节数（64 KiB）。
const MAX_URL_FILE_BYTES: u64 = 64 * 1024;

/// 解析单个 `.lnk` 快捷方式文件后暴露给外部模块的只读信息。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedShortcutInfo {
    /// 快捷方式指向的目标路径（已展开环境变量并规范化）。
    pub target: Option<PathBuf>,
    /// 快捷方式工作目录（已展开环境变量并规范化）。
    pub working_dir: Option<PathBuf>,
    /// 快捷方式图标路径（已展开环境变量并规范化）。
    pub icon_path: Option<PathBuf>,
    /// 快捷方式启动参数（已展开环境变量）。
    pub arguments: String,
}

/// 解析单个 `.lnk` 快捷方式文件的目标路径及工作目录等字段（严格只读，使用独立 STA 线程）。
///
/// 若文件不存在或无法作为有效 `.lnk` 加载，返回 `Ok(None)`。
pub fn resolve_lnk_info(lnk_path: &Path) -> Result<Option<ResolvedShortcutInfo>, LeftoverError> {
    if !lnk_path.is_file() {
        return Ok(None);
    }
    let path_owned = lnk_path.to_path_buf();
    let handle = std::thread::Builder::new()
        .name("shortcut-com-single".to_owned())
        .spawn(move || -> Result<Option<ResolvedShortcutInfo>, String> {
            let _com = ComApartmentGuard::init_sta()?;
            // SAFETY: 当前线程已初始化 STA COM，`ShellLink` CLSID 为系统内置组件，由智能指针自动 `Release`。
            let shell_link: IShellLinkW =
                unsafe { CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER) }
                    .map_err(|e| format!("创建 ShellLink COM 对象失败：{e}"))?;
            let persist: IPersistFile = shell_link
                .cast()
                .map_err(|e| format!("查询 IPersistFile 接口失败：{e}"))?;
            let mut bufs = LnkScratchBuffers::new();
            Ok(
                load_lnk_fields(&shell_link, &persist, &path_owned, &mut bufs).map(|parsed| {
                    ResolvedShortcutInfo {
                        target: parsed.target,
                        working_dir: parsed.working_dir,
                        icon_path: parsed.icon_path,
                        arguments: parsed.arguments,
                    }
                }),
            )
        })
        .map_err(|e| LeftoverError::Win32 {
            context: "spawn(shortcut-com-single)",
            message: e.to_string(),
        })?;

    handle
        .join()
        .map_err(|_| LeftoverError::Win32 {
            context: "join(shortcut-com-single)",
            message: "快捷方式 COM 解析线程异常中止".to_owned(),
        })?
        .map_err(|msg| LeftoverError::Win32 {
            context: "IShellLinkW",
            message: msg,
        })
}

/// 解析单个 `.lnk` 快捷方式的目标路径（若目标路径为空则按工作目录兜底）。
pub fn resolve_lnk_target(lnk_path: &Path) -> Result<Option<PathBuf>, LeftoverError> {
    Ok(resolve_lnk_info(lnk_path)?.and_then(|info| info.target.or(info.working_dir)))
}

/// 单次快捷方式扫描输出。
#[derive(Debug, Default)]
pub(crate) struct ShortcutScanOutput {
    pub items: Vec<LeftoverItem>,
    pub skipped_reasons: Vec<String>,
}

/// 快捷方式解析出的关联字段。
#[derive(Debug, Default)]
struct ParsedShortcut {
    target: Option<PathBuf>,
    working_dir: Option<PathBuf>,
    icon_path: Option<PathBuf>,
    arguments: String,
    local_url_target: Option<PathBuf>,
}

/// 扫描所有配置的快捷方式目录中的 `.lnk` 与 `.url` 文件。
pub(crate) fn scan_shortcuts(
    _app: &InstalledApp,
    terms: &MatchTerms,
    ctx: &ScanContext,
) -> ShortcutScanOutput {
    let mut skipped_reasons = Vec::new();
    let (lnk_files, url_files) = collect_shortcut_files(&ctx.shortcut_dirs);

    let mut items = Vec::new();

    if !lnk_files.is_empty() {
        match resolve_lnk_batch(&lnk_files, terms) {
            Ok(lnk_items) => items.extend(lnk_items),
            Err(err) => skipped_reasons.push(err),
        }
    }

    for url_path in url_files {
        if let Some(item) = inspect_url_file(&url_path, terms) {
            items.push(item);
        }
    }

    ShortcutScanOutput {
        items,
        skipped_reasons,
    }
}

fn collect_shortcut_files(dirs: &[ShortcutSearchDir]) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut seen = HashSet::new();
    let mut lnks = Vec::new();
    let mut urls = Vec::new();

    for dir_cfg in dirs {
        if !dir_cfg.path.exists() {
            continue;
        }
        let mut stack = vec![(dir_cfg.path.clone(), 1usize)];
        while let Some((cur, depth)) = stack.pop() {
            let Ok(entries) = enumerate_dir(&cur) else {
                continue;
            };
            for entry in entries {
                if entry.is_dir {
                    if !entry.is_reparse && dir_cfg.recursive && depth < dir_cfg.max_depth {
                        stack.push((cur.join(&entry.name), depth + 1));
                    }
                    continue;
                }

                let lower = entry.name.to_ascii_lowercase();
                let is_lnk = lower.ends_with(".lnk");
                let is_url = lower.ends_with(".url");
                if !is_lnk && !is_url {
                    continue;
                }

                let full_path = cur.join(&entry.name);
                let dedup_key = normalize_path_buf(&full_path)
                    .to_string_lossy()
                    .to_lowercase();
                if !seen.insert(dedup_key) {
                    continue;
                }

                if lnks.len() + urls.len() >= MAX_SHORTCUT_FILES {
                    return (lnks, urls);
                }

                if is_lnk {
                    lnks.push(full_path);
                } else {
                    urls.push(full_path);
                }
            }
        }
    }

    (lnks, urls)
}

fn resolve_lnk_batch(
    lnk_paths: &[PathBuf],
    terms: &MatchTerms,
) -> Result<Vec<LeftoverItem>, String> {
    let paths = lnk_paths.to_vec();
    let terms_owned = terms.clone();

    let handle = std::thread::Builder::new()
        .name("shortcut-com-scanner".to_owned())
        .spawn(move || resolve_lnk_on_sta_thread(&paths, &terms_owned))
        .map_err(|e| format!("启动快捷方式 COM 解析线程失败：{e}"))?;

    handle
        .join()
        .map_err(|_| "快捷方式 COM 解析线程异常中止".to_owned())?
}

struct LnkScratchBuffers {
    path_buf: Vec<u16>,
    wd_buf: Vec<u16>,
    icon_buf: Vec<u16>,
    args_buf: Vec<u16>,
}

impl LnkScratchBuffers {
    fn new() -> Self {
        Self {
            path_buf: vec![0u16; 1024],
            wd_buf: vec![0u16; 1024],
            icon_buf: vec![0u16; 1024],
            args_buf: vec![0u16; 1024],
        }
    }
}

fn load_lnk_fields(
    shell_link: &IShellLinkW,
    persist: &IPersistFile,
    lnk_path: &Path,
    bufs: &mut LnkScratchBuffers,
) -> Option<ParsedShortcut> {
    let wide_file = HSTRING::from(lnk_path.as_os_str());
    // SAFETY: `wide_file` 为以 `\0` 结尾的路径字符串，以只读模式加载快捷方式。
    if unsafe { persist.Load(&wide_file, STGM_READ) }.is_err() {
        return None;
    }

    bufs.path_buf.fill(0);
    // SAFETY: 传入可写 UTF-16 缓冲区与空 `WIN32_FIND_DATAW` 指针读取原始目标路径。
    let _ = unsafe {
        shell_link.GetPath(
            &mut bufs.path_buf,
            std::ptr::null_mut(),
            SLGP_RAWPATH.0 as u32,
        )
    };
    let mut raw_target = utf16_cstr_to_string(&bufs.path_buf);
    if raw_target.is_empty() {
        bufs.path_buf.fill(0);
        // SAFETY: 当原始路径为空时，尝试默认标志读取目标路径。
        let _ = unsafe { shell_link.GetPath(&mut bufs.path_buf, std::ptr::null_mut(), 0) };
        raw_target = utf16_cstr_to_string(&bufs.path_buf);
    }

    bufs.wd_buf.fill(0);
    // SAFETY: 传入有效可写缓冲区读取工作目录。
    let _ = unsafe { shell_link.GetWorkingDirectory(&mut bufs.wd_buf) };
    let raw_wd = utf16_cstr_to_string(&bufs.wd_buf);

    bufs.icon_buf.fill(0);
    let mut icon_idx = 0i32;
    // SAFETY: 传入有效可写缓冲区与栈整数指针读取图标位置。
    let _ = unsafe { shell_link.GetIconLocation(&mut bufs.icon_buf, &mut icon_idx) };
    let raw_icon = utf16_cstr_to_string(&bufs.icon_buf);

    bufs.args_buf.fill(0);
    // SAFETY: 传入有效可写缓冲区读取启动参数。
    let _ = unsafe { shell_link.GetArguments(&mut bufs.args_buf) };
    let raw_args = utf16_cstr_to_string(&bufs.args_buf);

    Some(ParsedShortcut {
        target: normalize_path(&raw_target),
        working_dir: normalize_path(&raw_wd),
        icon_path: normalize_path(&raw_icon),
        arguments: expand_env(&raw_args),
        local_url_target: None,
    })
}

fn resolve_lnk_on_sta_thread(
    lnk_paths: &[PathBuf],
    terms: &MatchTerms,
) -> Result<Vec<LeftoverItem>, String> {
    let _com = ComApartmentGuard::init_sta()?;

    // SAFETY: 当前线程已初始化 STA COM，`ShellLink` CLSID 为系统内置组件，由智能指针自动 `Release`。
    let shell_link: IShellLinkW =
        unsafe { CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER) }
            .map_err(|e| format!("创建 ShellLink COM 对象失败：{e}"))?;

    let persist: IPersistFile = shell_link
        .cast()
        .map_err(|e| format!("查询 IPersistFile 接口失败：{e}"))?;

    let mut out = Vec::new();
    let mut bufs = LnkScratchBuffers::new();

    for lnk_path in lnk_paths {
        let Some(parsed) = load_lnk_fields(&shell_link, &persist, lnk_path, &mut bufs) else {
            continue;
        };

        if let Some(item) = evaluate_shortcut(lnk_path, &parsed, terms) {
            out.push(item);
        }
    }

    Ok(out)
}

fn inspect_url_file(url_path: &Path, terms: &MatchTerms) -> Option<LeftoverItem> {
    let meta = fs::metadata(url_path).ok()?;
    if meta.len() > MAX_URL_FILE_BYTES {
        return None;
    }
    let bytes = fs::read(url_path).ok()?;
    let content = decode_ini_text(&bytes);

    let mut url_raw = String::new();
    let mut icon_raw = String::new();
    let mut wd_raw = String::new();

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('[') || trimmed.starts_with(';') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match key.as_str() {
                "url" => url_raw = val.to_owned(),
                "iconfile" => icon_raw = val.to_owned(),
                "workingdirectory" => wd_raw = val.to_owned(),
                _ => {}
            }
        }
    }

    let local_url_target = parse_file_url_or_local_path(&url_raw);
    let parsed = ParsedShortcut {
        target: local_url_target.clone(),
        working_dir: normalize_path(&wd_raw),
        icon_path: normalize_path(&icon_raw),
        arguments: String::new(),
        local_url_target,
    };

    evaluate_shortcut(url_path, &parsed, terms)
}

fn evaluate_shortcut(
    shortcut_path: &Path,
    parsed: &ParsedShortcut,
    terms: &MatchTerms,
) -> Option<LeftoverItem> {
    let mut evidence = Vec::new();

    if let Some(ref install_dir) = terms.normalized_install_location
        && !is_unsafe_substring_anchor(install_dir)
    {
        if let Some(ref target) = parsed.target
            && is_path_equal_or_under(target, install_dir)
        {
            evidence.push(Evidence::ShortcutTargetsInstallDir {
                target: target.display().to_string(),
            });
        }
        if evidence.is_empty()
            && let Some(ref wd) = parsed.working_dir
            && is_path_equal_or_under(wd, install_dir)
        {
            evidence.push(Evidence::ShortcutTargetsInstallDir {
                target: wd.display().to_string(),
            });
        }
        if evidence.is_empty()
            && let Some(ref icon) = parsed.icon_path
            && is_path_equal_or_under(icon, install_dir)
        {
            evidence.push(Evidence::ShortcutTargetsInstallDir {
                target: icon.display().to_string(),
            });
        }
        if evidence.is_empty()
            && !parsed.arguments.trim().is_empty()
            && text_references_dir(&parsed.arguments, install_dir)
        {
            let target_desc = parsed
                .target
                .as_ref()
                .map(|p| format!("{} {}", p.display(), parsed.arguments.trim()))
                .unwrap_or_else(|| parsed.arguments.trim().to_owned());
            evidence.push(Evidence::ShortcutTargetsInstallDir {
                target: target_desc,
            });
        }
    }

    // 失效快捷方式检查：目标路径（通常是 .exe）已不存在，且目标路径/名称或快捷方式自身名称命中目标程序。
    if evidence.is_empty() {
        let candidate_target = parsed
            .target
            .as_ref()
            .or(parsed.local_url_target.as_ref())
            .or(parsed.icon_path.as_ref());

        if let Some(target) = candidate_target {
            let target_str = target.to_string_lossy();
            let target_lower = target_str.to_ascii_lowercase();
            let is_exe_or_icon = target_lower.ends_with(".exe")
                || (parsed.target.is_none() && target_lower.ends_with(".ico"));

            if is_exe_or_icon && !target.exists() {
                let mut matched_exe: Option<String> = None;
                let mut matched_app = false;

                if let Some(file_name) = target.file_name().and_then(|n| n.to_str()) {
                    if terms
                        .exe_names
                        .iter()
                        .any(|e| e.eq_ignore_ascii_case(file_name))
                    {
                        matched_exe = Some(file_name.to_owned());
                    }
                    let stem = target
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or(file_name);
                    let hit = match_name_against_terms(stem, terms);
                    if hit.app_term.is_some() {
                        matched_app = true;
                    }
                    if matched_exe.is_none() {
                        matched_exe = hit.exe_name;
                    }
                }

                // 检查目标路径中的上级目录成分是否命中程序名或安装目录名
                if !matched_app {
                    for comp in target.components() {
                        if let std::path::Component::Normal(os) = comp {
                            let part = os.to_string_lossy();
                            let hit = match_name_against_terms(&part, terms);
                            if hit.app_term.is_some() {
                                matched_app = true;
                                break;
                            }
                        }
                    }
                }

                // 也比对快捷方式自身文件名（例如桌面上的 "DemoApp.lnk"）
                if !matched_app
                    && matched_exe.is_none()
                    && let Some(lnk_stem) = shortcut_path.file_stem().and_then(|s| s.to_str())
                {
                    let hit = match_name_against_terms(lnk_stem, terms);
                    if hit.app_term.is_some() {
                        matched_app = true;
                    }
                    if matched_exe.is_none() {
                        matched_exe = hit.exe_name;
                    }
                }

                if matched_app || matched_exe.is_some() {
                    evidence.push(Evidence::ShortcutBrokenTarget {
                        target: target.display().to_string(),
                    });
                    if let Some(exe) = matched_exe {
                        evidence.push(Evidence::ExecutableNameMatch { exe_name: exe });
                    }
                }
            }
        }
    }

    if evidence.is_empty() {
        return None;
    }

    let size_bytes = fs::metadata(shortcut_path).map(|m| m.len()).unwrap_or(0);
    Some(make_leftover_item(
        LeftoverKind::Shortcut,
        LeftoverLocation::Path(shortcut_path.to_path_buf()),
        size_bytes,
        evidence,
    ))
}

fn parse_file_url_or_local_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(rest) = lower
        .strip_prefix("file:///")
        .map(|_| &trimmed[8..])
        .or_else(|| lower.strip_prefix("file://").map(|_| &trimmed[7..]))
    {
        let replaced = rest.replace('/', "\\");
        return normalize_path(&replaced);
    }
    let bytes = trimmed.as_bytes();
    if (bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
        || trimmed.starts_with(r"\\")
    {
        return normalize_path(trimmed);
    }
    None
}

fn decode_ini_text(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let u16s: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    let slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    String::from_utf8_lossy(slice).into_owned()
}

fn utf16_cstr_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len]).trim().to_owned()
}

/// 仅用于单元测试：通过 Win32 `IShellLinkW` + `IPersistFile` 在指定路径创建一个真实 `.lnk` 文件。
#[cfg(test)]
pub(crate) fn create_test_lnk(
    lnk_path: &Path,
    target_path: &Path,
    working_dir: Option<&Path>,
    args: Option<&str>,
) -> Result<(), String> {
    let lnk = lnk_path.to_path_buf();
    let target = target_path.to_path_buf();
    let wd = working_dir.map(|p| p.to_path_buf());
    let args = args.map(|s| s.to_owned());

    std::thread::spawn(move || -> Result<(), String> {
        let _com = ComApartmentGuard::init_sta()?;
        // SAFETY: STA COM 已在当前测试线程初始化。
        let shell_link: IShellLinkW =
            unsafe { CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER) }
                .map_err(|e| format!("创建测试 ShellLink 失败：{e}"))?;
        let target_h = HSTRING::from(target.as_os_str());
        // SAFETY: `target_h` 为有效以 `\0` 结尾宽字符串。
        unsafe { shell_link.SetPath(&target_h) }.map_err(|e| format!("SetPath 失败：{e}"))?;

        if let Some(wd_p) = wd {
            let wd_h = HSTRING::from(wd_p.as_os_str());
            // SAFETY: `wd_h` 为有效以 `\0` 结尾宽字符串。
            unsafe { shell_link.SetWorkingDirectory(&wd_h) }
                .map_err(|e| format!("SetWorkingDirectory 失败：{e}"))?;
        }
        if let Some(arg_s) = args {
            let arg_h = HSTRING::from(arg_s.as_str());
            // SAFETY: `arg_h` 为有效以 `\0` 结尾宽字符串。
            unsafe { shell_link.SetArguments(&arg_h) }
                .map_err(|e| format!("SetArguments 失败：{e}"))?;
        }

        let persist: IPersistFile = shell_link
            .cast()
            .map_err(|e| format!("查询 IPersistFile 失败：{e}"))?;
        let lnk_h = HSTRING::from(lnk.as_os_str());
        // SAFETY: `lnk_h` 为有效以 `\0` 结尾的目标路径。
        unsafe { persist.Save(&lnk_h, true) }.map_err(|e| format!("IPersistFile::Save 失败：{e}"))
    })
    .join()
    .map_err(|_| "创建测试快捷方式线程中止".to_owned())?
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;
    use crate::leftovers::{match_terms, paths_equal};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempShortcutDirGuard {
        path: PathBuf,
    }

    impl TempShortcutDirGuard {
        fn new(tag: &str) -> Self {
            let unique = format!(
                "fu_p1_3_lnk_{tag}_{}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0),
                SEQ.fetch_add(1, Ordering::Relaxed)
            );
            let path = std::env::temp_dir().join(unique);
            fs::create_dir_all(&path).expect("创建快捷方式临时测试目录失败");
            Self { path }
        }
    }

    impl Drop for TempShortcutDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn resolves_lnk_and_url_shortcuts_and_deduplicates_overlapping_dirs() {
        let root = TempShortcutDirGuard::new("resolve");
        let install_dir = root.path.join("Program Files").join("StarDemo");
        fs::create_dir_all(&install_dir).unwrap();
        let target_exe = install_dir.join("stardemo.exe");
        fs::write(&target_exe, b"MZ").unwrap();

        let desktop = root.path.join("Desktop");
        let start_programs = root.path.join("StartMenu").join("Programs");
        let nested_menu = start_programs.join("StarDemo");
        let quick_launch = root.path.join("QuickLaunch");
        let taskbar = quick_launch.join("User Pinned").join("TaskBar");
        fs::create_dir_all(&desktop).unwrap();
        fs::create_dir_all(&nested_menu).unwrap();
        fs::create_dir_all(&taskbar).unwrap();

        // 1) 指向安装目录内的正常 .lnk
        let lnk_install = desktop.join("StarDemo.lnk");
        create_test_lnk(&lnk_install, &target_exe, Some(&install_dir), None)
            .expect("创建测试 .lnk 失败");

        // 2) 指向已删除 .exe 的失效 .lnk（位于开始菜单递归子目录中）
        let missing_exe = root.path.join("GoneFolder").join("stardemo.exe");
        let lnk_broken = nested_menu.join("StarDemo Broken.lnk");
        create_test_lnk(&lnk_broken, &missing_exe, None, None).expect("创建失效测试 .lnk 失败");

        // 3) TaskBar 固定快捷方式（同时也在 recursive QuickLaunch 扫描范围内验证去重）
        let lnk_pinned = taskbar.join("StarDemo Pinned.lnk");
        create_test_lnk(&lnk_pinned, &target_exe, None, None).expect("创建 TaskBar .lnk 失败");

        // 4) 指向系统真实 notepad.exe 的无关 .lnk（不应命中）
        let notepad_path = PathBuf::from(r"C:\Windows\System32\notepad.exe");
        let lnk_unrelated = desktop.join("Notepad.lnk");
        if notepad_path.exists() {
            create_test_lnk(&lnk_unrelated, &notepad_path, None, None).unwrap();
        }

        // 5) 指向安装目录 IconFile 的 .url
        let url_hit = desktop.join("StarDemo Web.url");
        fs::write(
            &url_hit,
            format!(
                "[InternetShortcut]\r\nURL=https://example.com\r\nIconFile={}\r\nIconIndex=0\r\n",
                target_exe.display()
            ),
        )
        .unwrap();

        // 6) 纯网页书签 .url（不应误命中）
        let url_unrelated = desktop.join("Bookmark.url");
        fs::write(
            &url_unrelated,
            "[InternetShortcut]\r\nURL=https://example.org/docs\r\n",
        )
        .unwrap();

        let app = InstalledApp {
            key_name: "StarDemo".into(),
            name: "StarDemo 1.0".into(),
            install_location: install_dir.display().to_string(),
            display_icon: target_exe.display().to_string(),
            ..Default::default()
        };
        let terms = match_terms(&app);

        let mut ctx = ScanContext::empty_for_test();
        ctx.shortcut_dirs = vec![
            ShortcutSearchDir::shallow(&desktop),
            ShortcutSearchDir::recursive(&start_programs, 8),
            ShortcutSearchDir::recursive(&quick_launch, 4),
            ShortcutSearchDir::shallow(&taskbar),
        ];

        let out = scan_shortcuts(&app, &terms, &ctx);
        assert!(out.skipped_reasons.is_empty(), "{:?}", out.skipped_reasons);

        let paths: Vec<PathBuf> = out
            .items
            .iter()
            .filter_map(|i| match &i.location {
                LeftoverLocation::Path(p) => Some(p.clone()),
                _ => None,
            })
            .collect();

        assert_eq!(paths.len(), 4, "应仅命中 4 条快捷方式且已去重：{paths:?}");
        assert!(paths.iter().any(|p| paths_equal(p, &lnk_install)));
        assert!(paths.iter().any(|p| paths_equal(p, &lnk_broken)));
        assert!(paths.iter().any(|p| paths_equal(p, &lnk_pinned)));
        assert!(paths.iter().any(|p| paths_equal(p, &url_hit)));
        assert!(!paths.iter().any(|p| paths_equal(p, &lnk_unrelated)));
        assert!(!paths.iter().any(|p| paths_equal(p, &url_unrelated)));

        let broken_item = out
            .items
            .iter()
            .find(
                |i| matches!(&i.location, LeftoverLocation::Path(p) if paths_equal(p, &lnk_broken)),
            )
            .unwrap();
        assert!(
            broken_item
                .evidence
                .iter()
                .any(|e| matches!(e, Evidence::ShortcutBrokenTarget { .. }))
        );
    }
}
