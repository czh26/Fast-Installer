//! 最近使用时间采集与软件关联模块（`UserAssist` ROT13 + `C:\Windows\Prefetch\*.pf`）。
//!
//! 数据来源：
//! 1. `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count`：
//!    遍历全部子键下的 `Count` 键，对值名执行 ROT13 解码，解析 72 字节（Win7+）二进制结构中
//!    偏移 `60..68` 的最后执行 `FILETIME`；同时支持 Win32 路径（含 Known Folder `{GUID}\...`）
//!    与 UWP AppUserModelID（`<PackageFamilyName>!<AppId>`）；
//! 2. `C:\Windows\Prefetch\*.pf`：普通权限下尽力读取 `.pf` 文件的修改时间，若遭遇
//!    `AccessDenied` 或目录不存在则优雅跳过，绝不报错。

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use windows::Win32::Foundation::FILETIME;
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::UI::Shell::{KF_FLAG_DEFAULT, SHGetKnownFolderPath};
use windows::core::{GUID, PWSTR};
use windows_registry::{CURRENT_USER, Type};

use crate::model::{InstalledApp, SourceKind};
use crate::registry::filetime_to_local_date;
use crate::uninstall::{expand_env, split_command};

use super::dir_size::is_protected_dir_for_size;
use super::icons::parse_display_icon;

const USERASSIST_ROOT: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist";

/// 「半年未用」默认判定天数阈值（180 天）。
pub const HALF_YEAR_UNUSED_DAYS: u64 = 180;

/// Windows `FILETIME` 纪元（1601-01-01）与 Unix 纪元（1970-01-01）之间相差的秒数。
const FILETIME_UNIX_EPOCH_DIFF_SECS: u64 = 11_644_473_600;

/// 通用系统宿主或安装器可执行文件名（不用于仅凭文件名关联最近使用时间，防止误关联）。
const GENERIC_NON_APP_EXES: &[&str] = &[
    "msiexec.exe",
    "rundll32.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "control.exe",
    "regsvr32.exe",
    "sdbinst.exe",
    "explorer.exe",
    "conhost.exe",
    "svchost.exe",
    "uninstall.exe",
    "uninstaller.exe",
    "uninst.exe",
    "uninst000.exe",
    "setup.exe",
    "install.exe",
    "installer.exe",
    "update.exe",
    "updater.exe",
];

/// 单条解析出的 `UserAssist` 二进制执行记录。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserAssistRecord {
    /// 运行次数（72 字节结构偏移 `4..8`）。
    pub run_count: u32,
    /// 最后执行 `FILETIME`（偏移 `60..68`）。
    pub last_execution: FILETIME,
    /// 最后执行时间（Unix 秒）。
    pub unix_timestamp: u64,
}

/// 采集到的最近使用时间索引（用于批量关联 [`InstalledApp`]）。
#[derive(Debug, Clone, Default)]
pub struct LastUsedIndex {
    /// 规范化完整文件路径（小写） -> `(unix_secs, YYYY-MM-DD)`。
    by_full_path: HashMap<String, (u64, String)>,
    /// 非通用可执行文件名（小写，例如 `wechat.exe`） -> `(unix_secs, YYYY-MM-DD)`。
    by_exe_name: HashMap<String, (u64, String)>,
    /// UWP `PackageFamilyName`（小写） -> `(unix_secs, YYYY-MM-DD)`。
    by_uwp_family: HashMap<String, (u64, String)>,
}

impl LastUsedIndex {
    /// 构建空索引。
    pub fn new() -> Self {
        Self::default()
    }

    /// 记录一条完整可执行路径或 `.lnk` 路径的最近使用时间。
    pub fn insert_path(&mut self, path_str: &str, unix_secs: u64, local_date: String) {
        let norm = normalize_win_path(path_str);
        if norm.is_empty() {
            return;
        }
        update_max_entry(&mut self.by_full_path, &norm, unix_secs, &local_date);

        if let Some(file_name) = Path::new(&norm).file_name().and_then(|n| n.to_str()) {
            let fn_lc = file_name.to_ascii_lowercase();
            if fn_lc.ends_with(".exe") && !is_generic_non_app_exe(&fn_lc) {
                update_max_entry(&mut self.by_exe_name, &fn_lc, unix_secs, &local_date);
            }
        }
    }

    /// 记录一条可执行文件名（例如来自 Prefetch `.pf`）的最近使用时间。
    pub fn insert_exe_name(&mut self, exe_name: &str, unix_secs: u64, local_date: String) {
        let lower = exe_name.trim().to_ascii_lowercase();
        if lower.is_empty() || !lower.ends_with(".exe") || is_generic_non_app_exe(&lower) {
            return;
        }
        update_max_entry(&mut self.by_exe_name, &lower, unix_secs, &local_date);
    }

    /// 记录一条 UWP `PackageFamilyName` 的最近使用时间。
    pub fn insert_uwp_family(&mut self, family_name: &str, unix_secs: u64, local_date: String) {
        let lower = family_name.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return;
        }
        update_max_entry(&mut self.by_uwp_family, &lower, unix_secs, &local_date);
    }

    /// 返回当前索引中的路径条目、文件名条目与 UWP 家族条目计数。
    pub fn counts(&self) -> (usize, usize, usize) {
        (
            self.by_full_path.len(),
            self.by_exe_name.len(),
            self.by_uwp_family.len(),
        )
    }

    /// 尝试为指定 [`InstalledApp`] 匹配最近的执行时间 `(unix_timestamp, YYYY-MM-DD)`。
    pub fn lookup_app(&self, app: &InstalledApp) -> Option<(u64, String)> {
        let mut best: Option<(u64, String)> = None;

        // 1) UWP 包：通过 PackageFamilyName（`install_source` 或从 `PackageFullName` 推导）匹配 UserAssist AUMID
        if app.source_kind == SourceKind::Uwp {
            if !app.install_source.trim().is_empty()
                && let Some(hit) = self
                    .by_uwp_family
                    .get(&app.install_source.trim().to_ascii_lowercase())
            {
                pick_newer(&mut best, hit);
            }
            if let Some(derived_family) = derive_uwp_family_from_full_name(&app.package_id)
                && let Some(hit) = self.by_uwp_family.get(&derived_family.to_ascii_lowercase())
            {
                pick_newer(&mut best, hit);
            }
        }

        // 2) 安装目录前缀匹配完整路径 + 目录下主程序文件名匹配
        let raw_loc = app.install_location.trim().trim_matches('"').trim();
        if !raw_loc.is_empty() {
            let expanded = expand_env(raw_loc);
            let dir_path = Path::new(expanded.trim());
            let norm_dir = normalize_win_path(&expanded);
            if !norm_dir.is_empty() && !is_protected_dir_for_size(dir_path) {
                let prefix = format!(r"{norm_dir}\");
                for (ua_path, hit) in &self.by_full_path {
                    if ua_path == &norm_dir || ua_path.starts_with(&prefix) {
                        pick_newer(&mut best, hit);
                    }
                }

                if dir_path.is_dir() {
                    for exe_name in collect_app_exe_names(dir_path) {
                        if let Some(hit) = self.by_exe_name.get(&exe_name) {
                            pick_newer(&mut best, hit);
                        }
                    }
                }
            }
        }

        // 3) DisplayIcon / UninstallString / QuietUninstallString 中的非通用可执行文件
        if let Some(src) = parse_display_icon(&app.display_icon) {
            let path_str = src.path.to_string_lossy();
            let norm = normalize_win_path(&path_str);
            if let Some(hit) = self.by_full_path.get(&norm) {
                pick_newer(&mut best, hit);
            }
            if let Some(name) = src.path.file_name().and_then(|n| n.to_str()) {
                let lower = name.to_ascii_lowercase();
                if lower.ends_with(".exe")
                    && !is_generic_non_app_exe(&lower)
                    && let Some(hit) = self.by_exe_name.get(&lower)
                {
                    pick_newer(&mut best, hit);
                }
            }
        }

        for cmd in [&app.uninstall_string, &app.quiet_uninstall_string] {
            if cmd.trim().is_empty() {
                continue;
            }
            let expanded = expand_env(cmd);
            let (exe, _) = split_command(&expanded);
            let clean = exe.trim().trim_matches('"');
            if clean.is_empty() {
                continue;
            }
            if let Some(name) = Path::new(clean).file_name().and_then(|n| n.to_str()) {
                let lower = name.to_ascii_lowercase();
                if lower.ends_with(".exe") && !is_generic_non_app_exe(&lower) {
                    let norm = normalize_win_path(clean);
                    if let Some(hit) = self.by_full_path.get(&norm) {
                        pick_newer(&mut best, hit);
                    }
                    if let Some(hit) = self.by_exe_name.get(&lower) {
                        pick_newer(&mut best, hit);
                    }
                }
            }
        }

        best
    }
}

fn update_max_entry(
    map: &mut HashMap<String, (u64, String)>,
    key: &str,
    unix_secs: u64,
    local_date: &str,
) {
    match map.get_mut(key) {
        Some(existing) => {
            if unix_secs > existing.0 {
                *existing = (unix_secs, local_date.to_owned());
            }
        }
        None => {
            map.insert(key.to_owned(), (unix_secs, local_date.to_owned()));
        }
    }
}

fn pick_newer(best: &mut Option<(u64, String)>, candidate: &(u64, String)) {
    if best.as_ref().is_none_or(|(ts, _)| candidate.0 > *ts) {
        *best = Some(candidate.clone());
    }
}

/// 纯函数：对 `UserAssist` 注册表值名执行 ASCII ROT13 解码（保留数字、中文及标点不变）。
pub fn rot13_decode(input: &str) -> String {
    input
        .chars()
        .map(|ch| match ch {
            'a'..='m' | 'A'..='M' => ((ch as u8) + 13) as char,
            'n'..='z' | 'N'..='Z' => ((ch as u8) - 13) as char,
            other => other,
        })
        .collect()
}

/// 纯函数：解析 `UserAssist` `Count` 键下的二进制记录（Win7+ 72 字节或兼容 16 字节格式）。
///
/// - 72 字节结构（Win7 / Win8 / Win10 / Win11）：
///   - `4..8`：`u32` 运行次数；
///   - `60..68`：`FILETIME`（小端 64 位 100ns tick）最后执行时间；
/// - 16 字节旧版结构：`4..8` 运行次数，`8..16` `FILETIME`；
/// - `FILETIME == 0` 或早于 Unix 纪元的无效时间戳返回 `None`。
pub fn parse_userassist_record(bytes: &[u8]) -> Option<UserAssistRecord> {
    let (run_count, raw_ft_ticks) = if bytes.len() >= 72 {
        let runs = u32::from_le_bytes(bytes[4..8].try_into().ok()?);
        let ticks = u64::from_le_bytes(bytes[60..68].try_into().ok()?);
        (runs, ticks)
    } else if bytes.len() == 16 {
        let runs = u32::from_le_bytes(bytes[4..8].try_into().ok()?);
        let ticks = u64::from_le_bytes(bytes[8..16].try_into().ok()?);
        (runs, ticks)
    } else {
        return None;
    };

    if raw_ft_ticks == 0 {
        return None;
    }

    let unix_secs = filetime_ticks_to_unix_secs(raw_ft_ticks)?;
    // 过滤明显异常的占位日期（早于 1995-01-01 或遥远未来）
    if !(788_918_400..=4_102_444_800).contains(&unix_secs) {
        return None;
    }

    let last_execution = FILETIME {
        dwLowDateTime: (raw_ft_ticks & 0xFFFF_FFFF) as u32,
        dwHighDateTime: (raw_ft_ticks >> 32) as u32,
    };

    Some(UserAssistRecord {
        run_count,
        last_execution,
        unix_timestamp: unix_secs,
    })
}

/// 将 Windows `FILETIME` 64 位 100ns tick 转换为 Unix 秒时间戳。
pub fn filetime_ticks_to_unix_secs(ticks: u64) -> Option<u64> {
    let total_secs = ticks / 10_000_000;
    total_secs.checked_sub(FILETIME_UNIX_EPOCH_DIFF_SECS)
}

/// 从 `C:\Windows\Prefetch\<EXE>-<8HEX>.pf` 文件名中提取原始可执行文件名（小写，例如 `wechat.exe`）。
pub fn parse_prefetch_exe_name(file_name: &str) -> Option<String> {
    let trimmed = file_name.trim();
    let stem = if trimmed.len() >= 3 && trimmed[trimmed.len() - 3..].eq_ignore_ascii_case(".pf") {
        &trimmed[..trimmed.len() - 3]
    } else {
        return None;
    };

    let (exe_part, hash_part) = stem.rsplit_once('-')?;
    if hash_part.len() != 8 || !hash_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let exe_clean = exe_part.trim().to_ascii_lowercase();
    if exe_clean.is_empty() || !exe_clean.ends_with(".exe") {
        return None;
    }
    Some(exe_clean)
}

/// 判断应用是否「半年未用」（策略：明确具有最近使用时间，且距今严格大于 `180` 天）。
///
/// 策略说明：仅对存在明确最近使用记录（`last_used_timestamp.is_some()`）的条目判定，
/// 避免尚未扫描完成或从未通过 Explorer/GUI 启动的底层库/CLI/后台服务被误筛入「半年未用」。
pub fn is_unused_over_days(
    last_used_timestamp: Option<u64>,
    now_unix_secs: u64,
    threshold_days: u64,
) -> bool {
    let Some(ts) = last_used_timestamp else {
        return false;
    };
    now_unix_secs.saturating_sub(ts) > threshold_days.saturating_mul(86_400)
}

/// 从当前注册表 `UserAssist` 与 `Prefetch` 目录采集最近使用时间索引（全部权限异常优雅跳过）。
pub fn collect_last_used_index() -> LastUsedIndex {
    let mut index = LastUsedIndex::new();
    collect_userassist_into(&mut index);
    collect_prefetch_into(&mut index);
    index
}

fn collect_userassist_into(index: &mut LastUsedIndex) {
    let Ok(ua_root) = CURRENT_USER.options().read().open(USERASSIST_ROOT) else {
        return;
    };
    let Ok(subkeys) = ua_root.keys() else {
        return;
    };
    let mut folder_cache: HashMap<String, Option<PathBuf>> = HashMap::new();

    for guid_name in subkeys {
        let count_path = format!(r"{USERASSIST_ROOT}\{guid_name}\Count");
        let Ok(count_key) = CURRENT_USER.options().read().open(&count_path) else {
            continue;
        };
        let Ok(values) = count_key.values() else {
            continue;
        };

        for (encoded_name, val) in values {
            if val.ty() != Type::Bytes {
                continue;
            }
            let decoded = rot13_decode(&encoded_name);
            let trimmed = decoded.trim();
            if trimmed.is_empty() || trimmed.starts_with("UEME_") {
                continue;
            }

            let Some(rec) = parse_userassist_record(&val) else {
                continue;
            };
            let Ok(local_date) = filetime_to_local_date(rec.last_execution) else {
                continue;
            };

            // UWP AppUserModelID 格式：`<PackageFamilyName>!<AppId>`（不含路径分隔符）
            if !trimmed.contains('\\')
                && !trimmed.contains('/')
                && !trimmed.contains(':')
                && let Some((family, _)) = trimmed.split_once('!')
            {
                index.insert_uwp_family(family, rec.unix_timestamp, local_date);
                continue;
            }

            let resolved = expand_userassist_path(trimmed, &mut folder_cache);
            index.insert_path(&resolved, rec.unix_timestamp, local_date);
        }
    }
}

fn collect_prefetch_into(index: &mut LastUsedIndex) {
    let prefetch_dir = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(|root| PathBuf::from(root).join("Prefetch"))
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows\Prefetch"));

    let Ok(entries) = fs::read_dir(&prefetch_dir) else {
        // 普通权限下如遇 AccessDenied 或目录被禁用，优雅跳过不报错
        return;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(exe_name) = parse_prefetch_exe_name(fname) else {
            continue;
        };
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let Ok(mtime) = meta.modified() else {
            continue;
        };
        let Ok(dur) = mtime.duration_since(UNIX_EPOCH) else {
            continue;
        };
        let unix_secs = dur.as_secs();
        let ticks = (unix_secs + FILETIME_UNIX_EPOCH_DIFF_SECS) * 10_000_000;
        let ft = FILETIME {
            dwLowDateTime: (ticks & 0xFFFF_FFFF) as u32,
            dwHighDateTime: (ticks >> 32) as u32,
        };
        if let Ok(local_date) = filetime_to_local_date(ft) {
            index.insert_exe_name(&exe_name, unix_secs, local_date);
        }
    }
}

struct CoTaskStringGuard(PWSTR);

impl Drop for CoTaskStringGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` 由 `SHGetKnownFolderPath` 分配，必须通过 `CoTaskMemFree` 释放。
            unsafe {
                CoTaskMemFree(Some(self.0.0.cast()));
            }
        }
    }
}

fn expand_userassist_path(
    raw: &str,
    folder_cache: &mut HashMap<String, Option<PathBuf>>,
) -> String {
    if raw.starts_with('{')
        && let Some(end) = raw.find('}')
        && end == 37
    {
        let guid_str = &raw[..=end];
        let tail = raw[end + 1..].trim_start_matches(['\\', '/']);
        let key_lc = guid_str.to_ascii_lowercase();
        let resolved_base = folder_cache
            .entry(key_lc)
            .or_insert_with(|| resolve_known_folder_str(guid_str));
        if let Some(base) = resolved_base {
            return base.join(tail).display().to_string();
        }
    }
    expand_env(raw)
}

fn resolve_known_folder_str(guid_str: &str) -> Option<PathBuf> {
    let guid = parse_braced_guid(guid_str)?;
    // SAFETY: `guid` 为有效 `GUID`，返回指针由 `CoTaskStringGuard` 释放。
    let raw = unsafe { SHGetKnownFolderPath(&guid, KF_FLAG_DEFAULT, None) }.ok()?;
    let guard = CoTaskStringGuard(raw);
    // SAFETY: `SHGetKnownFolderPath` 返回以 `\0` 结尾 UTF-16 字符串。
    let text = unsafe { guard.0.to_string() }.ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(PathBuf::from(trimmed))
    }
}

/// 解析 `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}` 字符串为 `GUID`。
pub fn parse_braced_guid(s: &str) -> Option<GUID> {
    let inner = s.strip_prefix('{')?.strip_suffix('}')?;
    let parts: Vec<&str> = inner.split('-').collect();
    if parts.len() != 5
        || parts[0].len() != 8
        || parts[1].len() != 4
        || parts[2].len() != 4
        || parts[3].len() != 4
        || parts[4].len() != 12
    {
        return None;
    }
    let data1 = u32::from_str_radix(parts[0], 16).ok()?;
    let data2 = u16::from_str_radix(parts[1], 16).ok()?;
    let data3 = u16::from_str_radix(parts[2], 16).ok()?;
    let d4_hi = u16::from_str_radix(parts[3], 16).ok()?;
    let d4_lo = u64::from_str_radix(parts[4], 16).ok()?;
    let mut data4 = [0u8; 8];
    data4[0..2].copy_from_slice(&d4_hi.to_be_bytes());
    data4[2..8].copy_from_slice(&d4_lo.to_be_bytes()[2..8]);
    Some(GUID::from_values(data1, data2, data3, data4))
}

fn normalize_win_path(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"').trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let replaced = trimmed.replace('/', "\\");
    let stripped = if let Some(unc) = replaced.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(local) = replaced.strip_prefix(r"\\?\") {
        local.to_owned()
    } else {
        replaced
    };
    stripped.trim_end_matches('\\').to_ascii_lowercase()
}

fn is_generic_non_app_exe(exe_lc: &str) -> bool {
    GENERIC_NON_APP_EXES.contains(&exe_lc)
}

fn derive_uwp_family_from_full_name(full_name: &str) -> Option<String> {
    let trimmed = full_name.trim();
    let (name_part, rest) = trimmed.split_once('_')?;
    let (_, pub_id) = rest.rsplit_once("__")?;
    if name_part.is_empty() || pub_id.is_empty() {
        return None;
    }
    Some(format!("{name_part}_{pub_id}"))
}

fn collect_app_exe_names(dir: &Path) -> Vec<String> {
    let mut names = HashSet::new();
    for scan_dir in [dir.to_path_buf(), dir.join("bin"), dir.join("app")] {
        let Ok(entries) = fs::read_dir(&scan_dir) else {
            continue;
        };
        for entry in entries.flatten().take(128) {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_file() {
                continue;
            }
            if let Some(name) = entry.file_name().to_str() {
                let lower = name.to_ascii_lowercase();
                if lower.ends_with(".exe") && !is_generic_non_app_exe(&lower) {
                    names.insert(lower);
                }
            }
        }
    }
    names.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rot13_decode_works_for_userassist_values() {
        assert_eq!(
            rot13_decode("Zvpebfbsg.JvaqbjfPnyphyngbe_8jrxlo3q8oojr!Ncc"),
            "Microsoft.WindowsCalculator_8wekyb3d8bbwe!App"
        );
        assert_eq!(
            rot13_decode(r"P:\Cebtenz Svyrf\Tvg\tvg-onfu.rkr"),
            r"C:\Program Files\Git\git-bash.exe"
        );
        assert_eq!(rot13_decode("HRZR_PGYFRFFVBA"), "UEME_CTLSESSION");
        // 非 ASCII 汉字与数字应保持原样
        assert_eq!(rot13_decode(r"Q:\微信\JrPung.rkr"), r"D:\微信\WeChat.exe");
    }

    #[test]
    fn parse_userassist_72_byte_binary_extracts_run_count_and_filetime() {
        // 构造标准 Win7+ 72 字节 UserAssist 二进制记录：
        // - 偏移 4..8: run_count = 17
        // - 偏移 60..68: 2026-06-15 12:00:00 UTC -> unix = 1_781_524_800
        let unix_secs: u64 = 1_781_524_800;
        let ticks: u64 = (unix_secs + FILETIME_UNIX_EPOCH_DIFF_SECS) * 10_000_000;

        let mut buf = [0u8; 72];
        buf[0..4].copy_from_slice(&1u32.to_le_bytes()); // session id
        buf[4..8].copy_from_slice(&17u32.to_le_bytes()); // run count
        buf[60..68].copy_from_slice(&ticks.to_le_bytes()); // last execution FILETIME

        let rec = parse_userassist_record(&buf).expect("72 字节 UserAssist 记录应当解析成功");
        assert_eq!(rec.run_count, 17);
        assert_eq!(rec.unix_timestamp, unix_secs);
        let date = filetime_to_local_date(rec.last_execution).unwrap();
        assert!(date == "2026-06-15" || date == "2026-06-16");

        // 零时间戳应返回 None
        let zero_buf = [0u8; 72];
        assert!(parse_userassist_record(&zero_buf).is_none());

        // 长度不足 16 字节应返回 None
        assert!(parse_userassist_record(&[1, 2, 3]).is_none());
    }

    #[test]
    fn parse_prefetch_and_unused_threshold_and_lookup() {
        assert_eq!(
            parse_prefetch_exe_name("WECHAT.EXE-9EA7A6BD.pf"),
            Some("wechat.exe".to_owned())
        );
        assert_eq!(
            parse_prefetch_exe_name("微信开发者工具.EXE-F36F0C4A.pf"),
            Some("微信开发者工具.exe".to_owned())
        );
        assert_eq!(parse_prefetch_exe_name("invalid.pf"), None);

        let now = 1_800_000_000u64;
        let exactly_180d = now - 180 * 86_400;
        let over_180d = now - 181 * 86_400;
        assert!(!is_unused_over_days(None, now, HALF_YEAR_UNUSED_DAYS));
        assert!(!is_unused_over_days(
            Some(exactly_180d),
            now,
            HALF_YEAR_UNUSED_DAYS
        ));
        assert!(is_unused_over_days(
            Some(over_180d),
            now,
            HALF_YEAR_UNUSED_DAYS
        ));

        let mut idx = LastUsedIndex::new();
        idx.insert_path(
            r"C:\Apps\MyTool\mytool.exe",
            1_780_000_000,
            "2026-05-28".to_owned(),
        );
        idx.insert_uwp_family(
            "Microsoft.WindowsCalculator_8wekyb3d8bbwe",
            1_781_000_000,
            "2026-06-09".to_owned(),
        );

        let win32_app = InstalledApp {
            key_name: "MyTool".into(),
            name: "MyTool".into(),
            install_location: r"C:\Apps\MyTool".into(),
            ..Default::default()
        };
        assert_eq!(
            idx.lookup_app(&win32_app),
            Some((1_780_000_000, "2026-05-28".to_owned()))
        );

        let uwp_app = InstalledApp {
            key_name: "Microsoft.WindowsCalculator_11.2405.2.0_x64__8wekyb3d8bbwe".into(),
            name: "Calculator".into(),
            source_kind: SourceKind::Uwp,
            package_id: "Microsoft.WindowsCalculator_11.2405.2.0_x64__8wekyb3d8bbwe".into(),
            ..Default::default()
        };
        assert_eq!(
            idx.lookup_app(&uwp_app),
            Some((1_781_000_000, "2026-06-09".to_owned()))
        );
    }

    #[test]
    fn collect_host_last_used_runs_without_error() {
        let idx = collect_last_used_index();
        let (paths, exes, uwps) = idx.counts();
        println!(
            "[P2-4 最近使用采集] UserAssist/Prefetch 路径数={paths}, exe名数={exes}, UWP包数={uwps}"
        );
    }
}
