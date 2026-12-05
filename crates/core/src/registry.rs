//! 从注册表并行枚举已安装程序。
//!
//! 数据来源（与“控制面板 → 程序和功能”一致）：
//! - `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`（64 位视图）
//! - `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`（32 位视图）
//! - `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`（当前用户）
//!
//! 设计原则：
//! - 底层保留全量条目（含系统组件、更新补丁、无 `DisplayName` 项、无卸载命令项及卸载器失效条目），
//!   通过 [`AppFlags`] 与 [`InstalledApp::category`] 供上层分类展示；
//! - 一次打开子键同时读取全部元数据与键自身 `ftLastWriteTime`（零二次打开）；
//! - 仅在“规范化卸载命令一致”或“HKLM 64/32 视图反射镜像”时去重，保留同版本 x86/x64 及 Machine/User 实例；
//! - 绝不使用 WMI `Win32_Product`（极慢且会触发 MSI 自修复）。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rayon::prelude::*;
use thiserror::Error;
use windows::Win32::Foundation::{ERROR_SUCCESS, FILETIME, SYSTEMTIME};
use windows::Win32::System::Registry::{HKEY, RegQueryInfoKeyW};
use windows::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};
use windows_registry::{CURRENT_USER, Key, LOCAL_MACHINE, Result};

use crate::model::{AppCategory, AppFlags, InstalledApp, Scope};
use crate::uninstall::{expand_env, split_command};

const UNINSTALL_PATH: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

const ALL_SCOPES: [Scope; 3] = [Scope::MachineX64, Scope::MachineX86, Scope::User];

/// 注册表扫描与解析过程中的错误类型。
#[derive(Debug, Error)]
pub enum RegistryError {
    /// 调用 `RegQueryInfoKeyW` 查询子键元信息失败。
    #[error("查询注册表键元信息失败（Win32 错误码 {0}）")]
    QueryKeyInfo(u32),
    /// 注册表键写入时间戳为零值或无效。
    #[error("注册表键写入时间无效")]
    InvalidTimestamp,
    /// 将 `FILETIME` 转换为可读日期失败。
    #[error("转换文件时间失败：{0}")]
    TimeConversion(String),
}

/// 一次全量注册表扫描的汇总结果。
#[derive(Debug, Clone)]
pub struct ScanResult {
    /// 已读取并去重后的全部注册表程序条目（含全部 [`AppCategory`]）。
    pub apps: Vec<InstalledApp>,
    /// 本次扫描与去重排序总耗时。
    pub elapsed: Duration,
}

/// 并行枚举三个注册表根路径下的所有安装条目（保留全量分类、补全推断日期并精准去重）。
pub fn scan_installed_apps() -> ScanResult {
    let start = Instant::now();

    // 1) 快速枚举每个作用域下的所有子键名称。
    let entries: Vec<(Scope, String)> = ALL_SCOPES
        .iter()
        .flat_map(|&scope| {
            open_uninstall_root(scope)
                .and_then(|root| Ok(root.keys()?.collect::<Vec<_>>()))
                .unwrap_or_default()
                .into_iter()
                .map(move |name| (scope, name))
        })
        .collect();

    // 2) 并行读取每个子键的完整字段与写入时间；仅在打不开子键时丢弃。
    let apps: Vec<InstalledApp> = entries
        .into_par_iter()
        .filter_map(|(scope, key_name)| read_app(scope, key_name))
        .collect();

    // 3) 科学去重并按展示名排序。
    let mut apps = deduplicate_apps(apps);
    apps.sort_unstable_by_key(|a| a.display_name().to_lowercase());

    ScanResult {
        apps,
        elapsed: start.elapsed(),
    }
}

fn open_uninstall_root(scope: Scope) -> Result<Key> {
    open_in_scope(scope, UNINSTALL_PATH)
}

fn open_in_scope(scope: Scope, path: &str) -> Result<Key> {
    match scope {
        Scope::MachineX64 => LOCAL_MACHINE.options().read().wow64_64().open(path),
        Scope::MachineX86 => LOCAL_MACHINE.options().read().wow64_32().open(path),
        Scope::User => CURRENT_USER.options().read().open(path),
    }
}

fn read_app(scope: Scope, key_name: String) -> Option<InstalledApp> {
    let key = open_in_scope(scope, &format!(r"{UNINSTALL_PATH}\{key_name}")).ok()?;
    Some(read_app_from_key(scope, key_name, &key))
}

/// 从已打开的注册表子键中一次读齐全部字段与写入时间戳（零二次打开）。
pub(crate) fn read_app_from_key(scope: Scope, key_name: String, key: &Key) -> InstalledApp {
    let s = |name: &str| {
        key.get_string(name)
            .map(|v| v.trim().to_owned())
            .unwrap_or_default()
    };
    let n = |name: &str| key.get_u32(name).ok();

    let name = s("DisplayName");
    let parent_key_name = s("ParentKeyName");
    let release_type = s("ReleaseType");
    let uninstall_string = s("UninstallString");
    let quiet_uninstall_string = s("QuietUninstallString");
    let is_msi = n("WindowsInstaller") == Some(1);

    let mut flags = AppFlags::empty();
    if name.is_empty() {
        flags |= AppFlags::NO_DISPLAY_NAME;
    }
    if n("SystemComponent") == Some(1) {
        flags |= AppFlags::SYSTEM_COMPONENT;
    }
    if !parent_key_name.is_empty() || is_update_release_type(&release_type) {
        flags |= AppFlags::UPDATE_OR_HOTFIX;
    }
    if is_msi {
        flags |= AppFlags::WINDOWS_INSTALLER;
    }
    // 无任何卸载命令的条目同样标记为 NO_REMOVE（区别于命令存在但文件丢失的 BROKEN_UNINSTALLER）。
    if n("NoRemove") == Some(1)
        || (uninstall_string.is_empty() && quiet_uninstall_string.is_empty())
    {
        flags |= AppFlags::NO_REMOVE;
    }
    if n("NoModify") == Some(1) {
        flags |= AppFlags::NO_MODIFY;
    }
    if n("NoRepair") == Some(1) {
        flags |= AppFlags::NO_REPAIR;
    }
    if !is_msi
        && (!uninstall_string.is_empty() || !quiet_uninstall_string.is_empty())
        && is_uninstaller_broken(&uninstall_string, &quiet_uninstall_string)
    {
        flags |= AppFlags::BROKEN_UNINSTALLER;
    }

    let parsed_date = format_install_date(&s("InstallDate"));
    let (install_date, install_date_inferred) = if parsed_date.is_empty() {
        match infer_install_date_from_key(key) {
            Ok(inferred) => (inferred, true),
            Err(_) => (String::new(), false),
        }
    } else {
        (parsed_date, false)
    };

    let registry_path = scope.registry_path(&key_name);

    InstalledApp {
        key_name,
        scope: Some(scope),
        registry_path,
        name,
        publisher: s("Publisher"),
        version: s("DisplayVersion"),
        install_date,
        install_date_inferred,
        install_location: s("InstallLocation"),
        display_icon: s("DisplayIcon"),
        size_kb: n("EstimatedSize").unwrap_or(0) as u64,
        uninstall_string,
        quiet_uninstall_string,
        modify_path: s("ModifyPath"),
        install_source: s("InstallSource"),
        url_info_about: s("URLInfoAbout"),
        help_link: s("HelpLink"),
        comments: s("Comments"),
        is_msi,
        flags,
        ..Default::default()
    }
}

fn is_update_release_type(release_type: &str) -> bool {
    let rt = release_type.trim();
    rt.eq_ignore_ascii_case("Update")
        || rt.eq_ignore_ascii_case("Hotfix")
        || rt.eq_ignore_ascii_case("Security Update")
        || rt.eq_ignore_ascii_case("Update Rollup")
        || rt.eq_ignore_ascii_case("ServicePack")
        || rt.eq_ignore_ascii_case("Service Pack")
}

/// 规范化卸载命令行，用于精准去重比对。
///
/// 规范化顺序：展开环境变量 → 去除英文双引号 → 统一转小写 → 合并连续空白。
pub fn normalize_uninstall_command(cmd: &str) -> String {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let expanded = expand_env(trimmed);
    expanded
        .replace('"', "")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

fn representative_uninstall_command(app: &InstalledApp) -> &str {
    if !app.uninstall_string.trim().is_empty() {
        &app.uninstall_string
    } else {
        &app.quiet_uninstall_string
    }
}

/// 仅用于识别 HKLM 64/32 视图完全相同的反射镜像键。
#[derive(Hash, PartialEq, Eq)]
struct ReflectionKey {
    key_name_lower: String,
    name: String,
    publisher: String,
    version: String,
    install_location: String,
    display_icon: String,
    uninstall_string: String,
    quiet_uninstall_string: String,
    modify_path: String,
    install_source: String,
    url_info_about: String,
    help_link: String,
    comments: String,
    size_kb: u64,
    flags_bits: u32,
    explicit_install_date: String,
}

fn reflection_key(app: &InstalledApp) -> Option<ReflectionKey> {
    if !matches!(app.scope, Some(Scope::MachineX64 | Scope::MachineX86)) {
        return None;
    }
    Some(ReflectionKey {
        key_name_lower: app.key_name.to_lowercase(),
        name: app.name.clone(),
        publisher: app.publisher.clone(),
        version: app.version.clone(),
        install_location: app.install_location.clone(),
        display_icon: app.display_icon.clone(),
        uninstall_string: app.uninstall_string.clone(),
        quiet_uninstall_string: app.quiet_uninstall_string.clone(),
        modify_path: app.modify_path.clone(),
        install_source: app.install_source.clone(),
        url_info_about: app.url_info_about.clone(),
        help_link: app.help_link.clone(),
        comments: app.comments.clone(),
        size_kb: app.size_kb,
        flags_bits: app.flags.bits(),
        explicit_install_date: if app.install_date_inferred {
            String::new()
        } else {
            app.install_date.clone()
        },
    })
}

fn dedup_priority_rank(app: &InstalledApp) -> u8 {
    let cat_rank = match app.category() {
        AppCategory::Apps | AppCategory::Store | AppCategory::Portable => 4,
        AppCategory::Broken => 3,
        AppCategory::SystemComponents => 2,
        AppCategory::HiddenAndUpdates => 1,
    };
    let scope_rank = match app.scope {
        Some(Scope::MachineX64) => 3,
        Some(Scope::MachineX86) => 2,
        Some(Scope::User) => 1,
        None => 0,
    };
    (cat_rank << 2) | scope_rank
}

/// 按科学去重规则合并重复条目：
/// - 规范化后的卸载命令完全相同；或
/// - 同名子键在 `HKLM` 64/32 视图中的关键字段完全相同的反射镜像。
///
/// 同版本独立安装的 x86/x64 组件以及 Machine/User 共存实例会保留为独立条目。
pub fn deduplicate_apps(apps: Vec<InstalledApp>) -> Vec<InstalledApp> {
    let mut deduped: Vec<InstalledApp> = Vec::with_capacity(apps.len());
    let mut by_cmd: HashMap<String, usize> = HashMap::with_capacity(apps.len());
    let mut by_reflection: HashMap<ReflectionKey, usize> = HashMap::with_capacity(apps.len());

    for app in apps {
        let norm_cmd = normalize_uninstall_command(representative_uninstall_command(&app));
        let refl = reflection_key(&app);

        let existing_idx = if !norm_cmd.is_empty() {
            by_cmd.get(&norm_cmd).copied()
        } else {
            None
        }
        .or_else(|| refl.as_ref().and_then(|rk| by_reflection.get(rk).copied()));

        if let Some(idx) = existing_idx {
            if dedup_priority_rank(&app) > dedup_priority_rank(&deduped[idx]) {
                deduped[idx] = app;
                if !norm_cmd.is_empty() {
                    by_cmd.entry(norm_cmd).or_insert(idx);
                }
                if let Some(rk) = refl {
                    by_reflection.entry(rk).or_insert(idx);
                }
            }
            continue;
        }

        let idx = deduped.len();
        if !norm_cmd.is_empty() {
            by_cmd.insert(norm_cmd, idx);
        }
        if let Some(rk) = refl {
            by_reflection.insert(rk, idx);
        }
        deduped.push(app);
    }

    deduped
}

/// 判断非 MSI 卸载命令是否已失效（仅当全部非空卸载命令均失效时才视为失效）。
fn is_uninstaller_broken(uninstall_string: &str, quiet_uninstall_string: &str) -> bool {
    let u = uninstall_string.trim();
    let q = quiet_uninstall_string.trim();
    if u.is_empty() && q.is_empty() {
        return false;
    }
    let u_ok = !u.is_empty() && command_target_exists(u);
    let q_ok = !q.is_empty() && command_target_exists(q);
    !u_ok && !q_ok
}

fn is_on_unmounted_drive(raw_path: &str) -> bool {
    let clean = raw_path.trim().trim_matches('"').replace('/', "\\");
    let stripped = clean.strip_prefix(r"\\?\").unwrap_or(&clean);
    let bytes = stripped.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let root = format!("{}:\\", bytes[0] as char);
        return !Path::new(&root).exists();
    }
    false
}

fn extract_rundll32_dll_arg(params: &str) -> String {
    let trimmed = params.trim_start();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return rest[..end].trim().to_owned();
        }
        return rest.trim().to_owned();
    }
    // 支持逗号分隔（`C:\Path\foo.dll,EntryPoint`）与空格分隔（`C:\Path\foo.dll EntryPoint`）
    if let Some((before_comma, _)) = trimmed.split_once(',') {
        let cand = before_comma.trim().trim_matches('"');
        if !cand.is_empty() {
            return cand.to_owned();
        }
    }
    let lower = trimmed.to_ascii_lowercase();
    for ext in [".dll", ".ocx", ".cpl", ".exe"] {
        if let Some(pos) = lower.find(ext) {
            let end = pos + ext.len();
            if end == trimmed.len()
                || trimmed[end..].starts_with(|c: char| c.is_whitespace() || c == ',')
            {
                return trimmed[..end].trim().trim_matches('"').to_owned();
            }
        }
    }
    trimmed
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .trim_matches('"')
        .to_owned()
}

fn command_target_exists(raw_cmd: &str) -> bool {
    let expanded = expand_env(raw_cmd.trim());
    let (exe_raw, params) = split_command(&expanded);
    let exe = exe_raw.trim().trim_matches('"');
    if exe.is_empty() {
        return false;
    }

    // 脱机外接磁盘 / BitLocker 未解锁卷上的卸载器不可误判为失效条目
    if is_on_unmounted_drive(exe) {
        return true;
    }

    let Some(resolved_exe) = resolve_executable_path(exe) else {
        return false;
    };

    let exe_name = resolved_exe
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    // rundll32 作为系统宿主程序本身总是存在，需进一步校验其显式绝对路径 DLL 目标。
    if exe_name == "rundll32.exe" {
        let dll_arg = extract_rundll32_dll_arg(&params);
        if !dll_arg.is_empty() && has_path_or_drive_prefix(&dll_arg) {
            if is_on_unmounted_drive(&dll_arg) {
                return true;
            }
            return Path::new(&dll_arg).is_file();
        }
        return true;
    }

    // msiexec / cmd / powershell / wscript / cscript / regsvr32 / sdbinst 等系统宿主命令，
    // 其参数可能是内置指令、GUID 或系统目录相对模块，宿主存在即视为有效，避免误报。
    true
}

fn has_path_or_drive_prefix(s: &str) -> bool {
    s.contains('\\') || s.contains('/') || s.as_bytes().get(1) == Some(&b':')
}

fn resolve_executable_path(exe: &str) -> Option<PathBuf> {
    if has_path_or_drive_prefix(exe) {
        return resolve_file_with_optional_ext(Path::new(exe));
    }

    // 无路径前缀的命令（如 msiexec、rundll32、cmd 或 PATH 中的脚本/程序）：
    // 按 System32 -> Windows -> PATH 顺序查找，避免受当前工作目录影响。
    let mut search_dirs: Vec<PathBuf> = Vec::new();
    if let Some(sys_root) = std::env::var_os("SystemRoot").or_else(|| std::env::var_os("WINDIR")) {
        let root = PathBuf::from(sys_root);
        search_dirs.push(root.join("System32"));
        search_dirs.push(root);
    }
    if let Some(path_env) = std::env::var_os("PATH") {
        search_dirs.extend(std::env::split_paths(&path_env));
    }

    for dir in search_dirs {
        if let Some(found) = resolve_file_with_optional_ext(&dir.join(exe)) {
            return Some(found);
        }
    }
    None
}

fn resolve_file_with_optional_ext(path: &Path) -> Option<PathBuf> {
    if path.is_file() {
        return Some(path.to_path_buf());
    }
    if path.extension().is_none() {
        let raw = path.as_os_str().to_string_lossy();
        for ext in [".exe", ".cmd", ".bat"] {
            let candidate = PathBuf::from(format!("{raw}{ext}"));
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// 通过已打开的子键句柄查询键自身 `ftLastWriteTime`，并转换为本地 `YYYY-MM-DD`。
fn infer_install_date_from_key(key: &Key) -> std::result::Result<String, RegistryError> {
    let mut last_write = FILETIME::default();
    let hkey = HKEY(key.as_raw());
    // SAFETY: `key` 在当前作用域内保持存活，其底层句柄有效；`last_write` 为栈上可写结构体。
    let status = unsafe {
        RegQueryInfoKeyW(
            hkey,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&mut last_write),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(RegistryError::QueryKeyInfo(status.0));
    }
    filetime_to_local_date(last_write)
}

/// 将 Windows `FILETIME` 转换为本地时区的 `YYYY-MM-DD` 字符串；本地时区转换失败时回退到 UTC。
pub fn filetime_to_local_date(ft: FILETIME) -> std::result::Result<String, RegistryError> {
    if ft.dwLowDateTime == 0 && ft.dwHighDateTime == 0 {
        return Err(RegistryError::InvalidTimestamp);
    }

    let mut utc_st = SYSTEMTIME::default();
    // SAFETY: `ft` 与 `utc_st` 均为有效的栈上结构体。
    unsafe { FileTimeToSystemTime(&ft, &mut utc_st) }
        .map_err(|e| RegistryError::TimeConversion(e.to_string()))?;

    let mut local_st = SYSTEMTIME::default();
    // SAFETY: `utc_st` 已由 `FileTimeToSystemTime` 成功填充，`local_st` 可写；传 `None` 使用当前系统时区。
    let st = match unsafe { SystemTimeToTzSpecificLocalTime(None, &utc_st, &mut local_st) } {
        Ok(()) => local_st,
        Err(_) => utc_st,
    };

    Ok(format!("{:04}-{:02}-{:02}", st.wYear, st.wMonth, st.wDay))
}

/// 注册表里的 `InstallDate` 通常是 `YYYYMMDD`，校验合法性后转成 `YYYY-MM-DD`。
fn format_install_date(raw: &str) -> String {
    let raw = raw.trim();
    if raw.len() != 8 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return String::new();
    }
    let Ok(year) = raw[0..4].parse::<u16>() else {
        return String::new();
    };
    let Ok(month) = raw[4..6].parse::<u16>() else {
        return String::new();
    };
    let Ok(day) = raw[6..8].parse::<u16>() else {
        return String::new();
    };
    if !(1970..=2999).contains(&year) || !(1..=12).contains(&month) {
        return String::new();
    }
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            if is_leap { 29 } else { 28 }
        }
        _ => return String::new(),
    };
    if day == 0 || day > max_day {
        return String::new();
    }
    format!("{year:04}-{month:02}-{day:02}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    const TEST_REG_ROOT: &str = r"Software\FastUninstallerTest";

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let unique = format!(
                "fast_uninstaller_{tag}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            );
            let path = std::env::temp_dir().join(unique);
            fs::create_dir_all(&path).expect("创建临时测试目录失败");
            Self { path }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    struct TempRegKeyGuard {
        subkey: String,
    }

    impl TempRegKeyGuard {
        fn new(tag: &str) -> (Self, Key) {
            let unique = format!(
                "{tag}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            );
            let root = CURRENT_USER
                .create(TEST_REG_ROOT)
                .expect("创建测试根注册表键失败");
            let key = root.create(&unique).expect("创建测试子键失败");
            (Self { subkey: unique }, key)
        }
    }

    impl Drop for TempRegKeyGuard {
        fn drop(&mut self) {
            if let Ok(root) = CURRENT_USER.open(TEST_REG_ROOT) {
                let _ = root.remove_tree(&self.subkey);
                // 若测试根下已无其他子键，顺手清理测试根键本身。
                if root.keys().map(|mut k| k.next().is_none()).unwrap_or(false) {
                    let _ = CURRENT_USER.remove_tree(TEST_REG_ROOT);
                }
            }
        }
    }

    fn system_time_to_filetime(t: SystemTime) -> FILETIME {
        let secs_since_unix = t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let ticks = (secs_since_unix + 11_644_473_600) * 10_000_000;
        FILETIME {
            dwLowDateTime: (ticks & 0xFFFF_FFFF) as u32,
            dwHighDateTime: (ticks >> 32) as u32,
        }
    }

    #[test]
    fn date_format() {
        assert_eq!(format_install_date("20240115"), "2024-01-15");
        assert_eq!(format_install_date("20240229"), "2024-02-29");
        assert_eq!(format_install_date("20230229"), "");
        assert_eq!(format_install_date("20241301"), "");
        assert_eq!(format_install_date("00000000"), "");
        assert_eq!(format_install_date("2024/1/15"), "");
        assert_eq!(format_install_date(""), "");
    }

    #[test]
    fn filetime_to_local_date_handles_valid_and_zero() {
        assert!(matches!(
            filetime_to_local_date(FILETIME::default()),
            Err(RegistryError::InvalidTimestamp)
        ));

        // 2024-06-15 12:00:00 UTC -> 在任意合法时区均处于 2024-06-15（或极端 UTC+12/+13）
        // unix = 1718452800
        let ticks = (1_718_452_800u64 + 11_644_473_600) * 10_000_000;
        let ft = FILETIME {
            dwLowDateTime: (ticks & 0xFFFF_FFFF) as u32,
            dwHighDateTime: (ticks >> 32) as u32,
        };
        let date = filetime_to_local_date(ft).expect("有效 FILETIME 应转换成功");
        assert_eq!(date.len(), 10);
        assert!(date == "2024-06-15" || date == "2024-06-16");
    }

    #[test]
    fn normalize_command_cases() {
        let a =
            normalize_uninstall_command(r#"  "C:\Program Files\Demo\uninst.exe"   /S /SILENT "#);
        let b = normalize_uninstall_command(r#"c:\program files\demo\uninst.exe /s  /silent"#);
        assert_eq!(a, b);
        assert_eq!(a, r"c:\program files\demo\uninst.exe /s /silent");

        // 环境变量展开 + 大小写合并
        let sys_a = normalize_uninstall_command(r#""%SystemRoot%\System32\cmd.exe"  /c echo ok"#);
        let sys_root = expand_env("%SystemRoot%").to_lowercase();
        assert_eq!(sys_a, format!(r"{sys_root}\system32\cmd.exe /c echo ok"));

        // 同 exe 不同参数不能等价
        let od1 = normalize_uninstall_command(
            r#""C:\Program Files\Microsoft OneDrive\OneDriveSetup.exe" /uninstall /removeonedrive"#,
        );
        let od2 = normalize_uninstall_command(
            r#""C:\Program Files\Microsoft OneDrive\OneDriveSetup.exe" /uninstall /partialodphotosremoval"#,
        );
        assert_ne!(od1, od2);
    }

    #[test]
    fn dedup_preserves_x86_x64_and_machine_user_and_merges_mirrors() {
        // 1) 同版本 x86 与 x64 组件必须全部保留
        let vc_x64 = InstalledApp {
            key_name: "{x64-vc}".into(),
            scope: Some(Scope::MachineX64),
            registry_path: Scope::MachineX64.registry_path("{x64-vc}"),
            name: "Microsoft Visual C++ 2022 Redistributable".into(),
            version: "14.40.33810".into(),
            uninstall_string:
                r#""C:\ProgramData\Package Cache\{x64-vc}\VC_redist.x64.exe" /uninstall"#.into(),
            ..Default::default()
        };
        let vc_x86 = InstalledApp {
            key_name: "{x86-vc}".into(),
            scope: Some(Scope::MachineX86),
            registry_path: Scope::MachineX86.registry_path("{x86-vc}"),
            name: "Microsoft Visual C++ 2022 Redistributable".into(),
            version: "14.40.33810".into(),
            uninstall_string:
                r#""C:\ProgramData\Package Cache\{x86-vc}\VC_redist.x86.exe" /uninstall"#.into(),
            ..Default::default()
        };

        // 2) Machine 与 User 共存实例（同版本同名）必须全部保留
        let machine_app = InstalledApp {
            key_name: "Code".into(),
            scope: Some(Scope::MachineX64),
            registry_path: Scope::MachineX64.registry_path("Code"),
            name: "Visual Studio Code".into(),
            version: "1.95.0".into(),
            uninstall_string: r#""C:\Program Files\Microsoft VS Code\unins000.exe""#.into(),
            ..Default::default()
        };
        let user_app = InstalledApp {
            key_name: "Code".into(),
            scope: Some(Scope::User),
            registry_path: Scope::User.registry_path("Code"),
            name: "Visual Studio Code".into(),
            version: "1.95.0".into(),
            uninstall_string:
                r#""C:\Users\Alice\AppData\Local\Programs\Microsoft VS Code\unins000.exe""#.into(),
            ..Default::default()
        };

        // 3) 不同键名但规范化后 UninstallString 一致 -> 合并
        let wegame_1 = InstalledApp {
            key_name: "WeGame".into(),
            scope: Some(Scope::MachineX86),
            name: "WeGame".into(),
            uninstall_string: r"D:\Program Files (x86)\WeGame\uninstall_complete.exe".into(),
            ..Default::default()
        };
        let wegame_2 = InstalledApp {
            key_name: "WeGameFormal".into(),
            scope: Some(Scope::MachineX86),
            name: "WeGame".into(),
            uninstall_string: r#"  "d:\program files (x86)\wegame\uninstall_complete.exe"  "#
                .into(),
            ..Default::default()
        };

        // 4) HKLM 64/32 反射镜像（无卸载命令，但子键名与关键字段完全相同）-> 合并并优先保留 MachineX64
        let mirror_32 = InstalledApp {
            key_name: "WIC".into(),
            scope: Some(Scope::MachineX86),
            registry_path: Scope::MachineX86.registry_path("WIC"),
            install_date: "2024-01-01".into(),
            install_date_inferred: true,
            flags: AppFlags::NO_DISPLAY_NAME | AppFlags::NO_REMOVE,
            ..Default::default()
        };
        let mirror_64 = InstalledApp {
            key_name: "WIC".into(),
            scope: Some(Scope::MachineX64),
            registry_path: Scope::MachineX64.registry_path("WIC"),
            install_date: "2024-01-02".into(),
            install_date_inferred: true,
            flags: AppFlags::NO_DISPLAY_NAME | AppFlags::NO_REMOVE,
            ..Default::default()
        };

        // 5) HKCU 与 HKLM 即使无卸载命令且同名也不应按 HKLM 镜像合并
        let user_stub = InstalledApp {
            key_name: "WIC".into(),
            scope: Some(Scope::User),
            registry_path: Scope::User.registry_path("WIC"),
            flags: AppFlags::NO_DISPLAY_NAME | AppFlags::NO_REMOVE,
            ..Default::default()
        };

        let result = deduplicate_apps(vec![
            vc_x64,
            vc_x86,
            machine_app,
            user_app,
            wegame_1,
            wegame_2,
            mirror_32,
            mirror_64,
            user_stub,
        ]);

        assert_eq!(result.len(), 7);
        assert_eq!(
            result
                .iter()
                .filter(|a| a.key_name == "{x64-vc}" || a.key_name == "{x86-vc}")
                .count(),
            2
        );
        assert_eq!(result.iter().filter(|a| a.key_name == "Code").count(), 2);
        assert_eq!(result.iter().filter(|a| a.name == "WeGame").count(), 1);
        let wic_hklm: Vec<_> = result
            .iter()
            .filter(|a| a.key_name == "WIC" && a.scope != Some(Scope::User))
            .collect();
        assert_eq!(wic_hklm.len(), 1);
        assert_eq!(wic_hklm[0].scope, Some(Scope::MachineX64));
        assert!(
            result
                .iter()
                .any(|a| a.key_name == "WIC" && a.scope == Some(Scope::User))
        );
    }

    #[test]
    fn read_app_from_temp_hkcu_key_handles_metadata_broken_and_date_fallback() {
        let dir = TempDirGuard::new("reg_read");
        let valid_bat = dir.path.join("uninst.bat");
        fs::write(&valid_bat, "@echo off\r\n").expect("写入临时卸载脚本失败");
        let missing_exe = dir.path.join("missing_uninst.exe");

        // A) 有效 .bat + 缺失 InstallDate + 扩展元数据
        let (_g1, k1) = TempRegKeyGuard::new("valid_app");
        k1.set_string("DisplayName", "Temp Demo App").unwrap();
        k1.set_string("Publisher", "FastUninstaller Test").unwrap();
        k1.set_string("DisplayVersion", "1.2.3").unwrap();
        k1.set_string(
            "UninstallString",
            format!(r#""{}" /S"#, valid_bat.display()),
        )
        .unwrap();
        k1.set_string("ModifyPath", r#""C:\Demo\modify.exe""#)
            .unwrap();
        k1.set_string("InstallSource", r"D:\Setup").unwrap();
        k1.set_string("URLInfoAbout", "https://example.com")
            .unwrap();
        k1.set_string("HelpLink", "https://example.com/help")
            .unwrap();
        k1.set_string("Comments", "测试备注").unwrap();
        k1.set_u32("NoModify", 1).unwrap();
        k1.set_u32("NoRepair", 1).unwrap();

        let app1 = read_app_from_key(Scope::User, "TempDemo".into(), &k1);
        assert_eq!(app1.category(), AppCategory::Apps);
        assert!(!app1.flags.contains(AppFlags::BROKEN_UNINSTALLER));
        assert!(
            app1.flags
                .contains(AppFlags::NO_MODIFY | AppFlags::NO_REPAIR)
        );
        assert_eq!(app1.modify_path, r#""C:\Demo\modify.exe""#);
        assert_eq!(app1.install_source, r"D:\Setup");
        assert_eq!(app1.url_info_about, "https://example.com");
        assert_eq!(app1.help_link, "https://example.com/help");
        assert_eq!(app1.comments, "测试备注");
        assert_eq!(
            app1.registry_path,
            r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\TempDemo"
        );
        assert!(app1.install_date_inferred);
        let today = filetime_to_local_date(system_time_to_filetime(SystemTime::now())).unwrap();
        assert_eq!(app1.install_date, today);

        // B) 卸载程序不存在 -> BROKEN_UNINSTALLER (Broken)
        let (_g2, k2) = TempRegKeyGuard::new("broken_app");
        k2.set_string("DisplayName", "Broken Demo").unwrap();
        k2.set_string("InstallDate", "20250318").unwrap();
        k2.set_string(
            "UninstallString",
            format!(r#""{}" /S"#, missing_exe.display()),
        )
        .unwrap();

        let app2 = read_app_from_key(Scope::MachineX64, "BrokenDemo".into(), &k2);
        assert!(app2.flags.contains(AppFlags::BROKEN_UNINSTALLER));
        assert_eq!(app2.category(), AppCategory::Broken);
        assert_eq!(app2.install_date, "2025-03-18");
        assert!(!app2.install_date_inferred);

        // C) 系统宿主命令（msiexec / rundll32 / cmd）不误报为 Broken
        let (_g3, k3) = TempRegKeyGuard::new("host_cmd");
        k3.set_string("DisplayName", "Host Cmd Demo").unwrap();
        k3.set_string(
            "UninstallString",
            "rundll32 advpack.dll,LaunchINFSection test.inf",
        )
        .unwrap();
        let app3 = read_app_from_key(Scope::MachineX86, "HostDemo".into(), &k3);
        assert!(!app3.flags.contains(AppFlags::BROKEN_UNINSTALLER));
        assert_eq!(app3.category(), AppCategory::Apps);

        // D) rundll32 指向不存在的绝对路径 DLL -> 标记 Broken
        let (_g4, k4) = TempRegKeyGuard::new("broken_rundll");
        k4.set_string("DisplayName", "Broken Rundll").unwrap();
        let missing_dll = dir.path.join("gone.dll");
        k4.set_string(
            "UninstallString",
            format!(
                r#"C:\Windows\System32\rundll32.exe "{}",Uninstall"#,
                missing_dll.display()
            ),
        )
        .unwrap();
        let app4 = read_app_from_key(Scope::MachineX64, "BrokenRundll".into(), &k4);
        assert!(app4.flags.contains(AppFlags::BROKEN_UNINSTALLER));
        assert_eq!(app4.category(), AppCategory::Broken);

        // E) 无卸载命令 -> NO_REMOVE 且非 BROKEN_UNINSTALLER -> HiddenAndUpdates
        let (_g5, k5) = TempRegKeyGuard::new("no_cmd");
        k5.set_string("DisplayName", "Hidden Entry").unwrap();
        k5.set_string("InstallDate", "invalid-date").unwrap();
        let app5 = read_app_from_key(Scope::User, "HiddenEntry".into(), &k5);
        assert!(app5.flags.contains(AppFlags::NO_REMOVE));
        assert!(!app5.flags.contains(AppFlags::BROKEN_UNINSTALLER));
        assert!(app5.install_date_inferred);
        assert_eq!(app5.install_date, today);
        assert_eq!(app5.category(), AppCategory::HiddenAndUpdates);

        // F) 无 DisplayName -> NO_DISPLAY_NAME 且 name 保持空字符串 -> HiddenAndUpdates
        let (_g6, k6) = TempRegKeyGuard::new("nameless");
        k6.set_string(
            "UninstallString",
            "msiexec /x {00000000-0000-0000-0000-000000000000}",
        )
        .unwrap();
        let app6 = read_app_from_key(Scope::MachineX64, "NamelessKey".into(), &k6);
        assert!(app6.name.is_empty());
        assert_eq!(app6.display_name(), "NamelessKey");
        assert!(app6.flags.contains(AppFlags::NO_DISPLAY_NAME));
        assert!(!app6.flags.contains(AppFlags::BROKEN_UNINSTALLER));
        assert_eq!(app6.category(), AppCategory::HiddenAndUpdates);

        // G) SystemComponent=1 与 ParentKeyName / ReleaseType / WindowsInstaller 标志位
        let (_g7, k7) = TempRegKeyGuard::new("sys_msi");
        k7.set_string("DisplayName", "Sys MSI").unwrap();
        k7.set_u32("SystemComponent", 1).unwrap();
        k7.set_u32("WindowsInstaller", 1).unwrap();
        k7.set_string("UninstallString", "MsiExec.exe /I{1234}")
            .unwrap();
        let app7 = read_app_from_key(Scope::MachineX64, "{1234}".into(), &k7);
        assert!(app7.is_msi);
        assert!(
            app7.flags
                .contains(AppFlags::SYSTEM_COMPONENT | AppFlags::WINDOWS_INSTALLER)
        );
        assert_eq!(app7.category(), AppCategory::SystemComponents);

        let (_g8, k8) = TempRegKeyGuard::new("hotfix");
        k8.set_string("DisplayName", "KB123456").unwrap();
        k8.set_string("ReleaseType", "Hotfix").unwrap();
        k8.set_string(
            "UninstallString",
            format!(r#""{}" /S"#, valid_bat.display()),
        )
        .unwrap();
        let app8 = read_app_from_key(Scope::MachineX64, "KB123456".into(), &k8);
        assert!(app8.flags.contains(AppFlags::UPDATE_OR_HOTFIX));
        assert_eq!(app8.category(), AppCategory::HiddenAndUpdates);
    }

    #[test]
    fn scan_runs() {
        let r = scan_installed_apps();
        let total = r.apps.len();
        let apps_count = r
            .apps
            .iter()
            .filter(|a| a.category() == AppCategory::Apps)
            .count();
        let sys_count = r
            .apps
            .iter()
            .filter(|a| a.category() == AppCategory::SystemComponents)
            .count();
        let hidden_count = r
            .apps
            .iter()
            .filter(|a| a.category() == AppCategory::HiddenAndUpdates)
            .count();
        let broken_count = r
            .apps
            .iter()
            .filter(|a| a.category() == AppCategory::Broken)
            .count();
        let inferred_count = r.apps.iter().filter(|a| a.install_date_inferred).count();

        println!(
            "扫描总条目数: {} (Apps={}, SystemComponents={}, HiddenAndUpdates={}, Broken={})，日期推断条目数: {}，用时 {:?}",
            total, apps_count, sys_count, hidden_count, broken_count, inferred_count, r.elapsed
        );

        assert!(!r.apps.is_empty(), "这台机器上至少应该有一个已安装程序");
        assert_eq!(
            apps_count + sys_count + hidden_count + broken_count,
            total,
            "各分类数量之和应等于总条目数"
        );
        assert!(
            apps_count >= 63,
            "重构后 Apps 数量 ({apps_count}) 不应少于重构前基线 63"
        );
    }
}
