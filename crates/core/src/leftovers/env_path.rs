//! 环境变量 `PATH` 残留扫描、无损片段剔除与原样还原模块。
//!
//! 关键工程约束：
//! - 读取 `HKCU\Environment\Path` 与
//!   `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment\Path` 时，
//!   必须使用 `RegGetValueW(..., RRF_RT_ANY | RRF_NOEXPAND, ...)` 读取**原始未展开字符与原始值类型**
//!   （`REG_EXPAND_SZ = 2` 或 `REG_SZ = 1`），严禁自动展开 `%SystemRoot%` 等变量；
//! - 按 `;` 拆分后对每段单独展开再做路径归属判定；写回时仅移除命中段，严格保留其余段顺序、
//!   未展开变量、空段结构及原始 `REG_EXPAND_SZ` / `REG_SZ` 值类型；
//! - 写回真实系统/用户环境变量后广播 `SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, "Environment", SMTO_ABORTIFHUNG, 1000, ...)`；
//! - 隔离区完整备份原始类型、原始字节以及被移除片段与位置索引，支持多段独立且无冲突还原。

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, LPARAM, WIN32_ERROR,
    WPARAM,
};
use windows::Win32::System::Registry::{
    HKEY, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE, RRF_NOEXPAND, RRF_RT_ANY, RegGetValueW,
    RegSetValueExW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_SETTINGCHANGE,
};
use windows::core::{HSTRING, PCWSTR};
use windows_registry::Key;

use crate::ipc::client::ElevatedClient;
use crate::ipc::protocol::{RegistryHive, RegistryView, Request, Response, UserContext};
use crate::model::{Evidence, InstalledApp, LeftoverItem, LeftoverKind, LeftoverLocation};
use crate::quarantine::QuarantineError;
use crate::quarantine::reg_hive::{is_current_process_elevated, open_reg_key_with_ctx};
use crate::quarantine::tx::ConflictPolicy;
use crate::uninstall::expand_env;

use super::{
    MatchTerms, ScanContext, is_path_equal_or_under, is_unsafe_substring_anchor,
    make_leftover_item, match_name_against_terms, normalize_path_buf,
};

/// 用户级环境变量注册表键路径。
pub const HKCU_ENV_KEY_PATH: &str = "Environment";

/// 系统级环境变量注册表键路径。
pub const HKLM_ENV_KEY_PATH: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";

/// 单次 PATH 扫描输出。
#[derive(Debug, Default)]
pub struct EnvPathScanOutput {
    pub items: Vec<LeftoverItem>,
    pub skipped_reasons: Vec<String>,
}

/// 待扫描的环境变量目标位置描述（生产默认扫描 HKCU + HKLM；单测可注入 `HKCU\Software\FastUninstallerTest\...`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvPathTarget {
    /// 根键（`Hkcu` 或 `Hklm`）。
    pub hive: RegistryHive,
    /// 注册表相对路径。
    pub key_path: String,
    /// 值名（通常为 `"Path"`）。
    pub value_name: String,
}

/// 隔离区中保存的 PATH 环境变量备份快照（`.envpath.json`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvPathBackupSnapshot {
    pub hive: RegistryHive,
    pub key_path: String,
    pub value_name: String,
    /// 修改前原始 Win32 `REG_*` 类型码（`REG_EXPAND_SZ = 2` 或 `REG_SZ = 1`）。
    pub original_reg_type: u32,
    /// 修改前原始未展开 UTF-16LE 字节流。
    pub original_raw_bytes: Vec<u8>,
    /// 本次移除的未展开原始分段文本。
    pub removed_segment: String,
    /// 本次移除的分段在原列表中的位置索引。
    pub removed_index: usize,
}

/// 环境变量 PATH 还原结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EnvPathRestoreOutcome {
    Restored { method: String },
    Skipped { reason: String },
    Conflict { target: String, detail: String },
}

/// 默认扫描目标：`HKCU\Environment\Path` 与 `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment\Path`。
pub fn default_env_path_targets() -> Vec<EnvPathTarget> {
    vec![
        EnvPathTarget {
            hive: RegistryHive::Hkcu,
            key_path: HKCU_ENV_KEY_PATH.to_owned(),
            value_name: "Path".to_owned(),
        },
        EnvPathTarget {
            hive: RegistryHive::Hklm,
            key_path: HKLM_ENV_KEY_PATH.to_owned(),
            value_name: "Path".to_owned(),
        },
    ]
}

/// 按 `;` 拆分未展开的 PATH 字符串（保留原始每一段与尾随空段语义）。
pub fn split_path_segments_raw(raw: &str) -> Vec<String> {
    if raw.is_empty() {
        return Vec::new();
    }
    raw.split(';').map(str::to_owned).collect()
}

/// 从未展开 PATH 字符串中仅移除指定分段（精确匹配或修剪空白/引号大小写无关匹配），
/// 严格保留其余段顺序、未展开变量（如 `%SystemRoot%`）及空段；返回 `(新字符串, 移除索引)`。
pub fn remove_segment_preserving_others(
    raw: &str,
    target_segment: &str,
) -> Option<(String, usize)> {
    let mut segments = split_path_segments_raw(raw);
    let target_norm = normalize_segment_for_match(target_segment);
    if target_norm.is_empty() {
        return None;
    }

    let pos = segments
        .iter()
        .position(|seg| seg == target_segment)
        .or_else(|| {
            segments
                .iter()
                .position(|seg| normalize_segment_for_match(seg) == target_norm)
        })?;

    segments.remove(pos);
    Some((segments.join(";"), pos))
}

/// 将被移除的 PATH 分段按原索引插回现存 PATH 字符串中（跳过尾随空段之前，避免破环分号结构）。
pub fn insert_segment_preserving_others(raw: &str, segment: &str, index: usize) -> String {
    if raw.is_empty() {
        return segment.to_owned();
    }
    let mut segments = split_path_segments_raw(raw);
    let has_trailing_empty = segments.last().is_some_and(|s| s.is_empty());
    let max_insert = if has_trailing_empty {
        segments.len().saturating_sub(1)
    } else {
        segments.len()
    };
    let pos = index.min(max_insert);
    segments.insert(pos, segment.to_owned());
    segments.join(";")
}

fn normalize_segment_for_match(seg: &str) -> String {
    seg.trim()
        .trim_matches('"')
        .trim()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase()
}

/// 将字符串编码为标准 UTF-16LE 带 `\0` 结尾字节流（供 `RegSetValueExW` 写回 `REG_EXPAND_SZ` / `REG_SZ`）。
pub fn encode_utf16_reg_bytes(s: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity((s.len() + 1) * 2);
    for unit in s.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes
}

/// 解码 Win32 注册表 UTF-16LE 字节流（去除末尾 `\0`）。
pub fn decode_utf16_reg_bytes(bytes: &[u8]) -> String {
    let (chunks, _) = bytes.as_chunks::<2>();
    let units: Vec<u16> = chunks.iter().map(|c| u16::from_le_bytes(*c)).collect();
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

/// 原始注册表字符串读取结果：`(真实值名, REG_* 类型码, 原始字节, 解码字符串)`。
pub type RawRegStringValue = (String, u32, Vec<u8>, String);

/// 使用 `RegGetValueW(..., RRF_RT_ANY | RRF_NOEXPAND, ...)` 严格不展开环境变量地读取原始值类型与字节。
pub fn read_raw_registry_string_noexpand(
    key: &Key,
    value_name: &str,
) -> Result<Option<RawRegStringValue>, QuarantineError> {
    // 先探测实际值名大小写（例如 `Path` vs `PATH`），保留原值名写回时不改变注册表键外观。
    let actual_name = key
        .values()
        .ok()
        .and_then(|mut iter| {
            iter.find(|(n, _)| n.eq_ignore_ascii_case(value_name))
                .map(|(n, _)| n)
        })
        .unwrap_or_else(|| value_name.to_owned());

    let val_h = HSTRING::from(actual_name.as_str());
    let mut reg_type = REG_VALUE_TYPE(0);
    let mut needed = 0u32;

    // SAFETY: `key.as_raw()` 为有效打开的 `HKEY`；传入 `RRF_NOEXPAND` 保证不展开 `REG_EXPAND_SZ`。
    let first: WIN32_ERROR = unsafe {
        RegGetValueW(
            HKEY(key.as_raw()),
            PCWSTR::null(),
            &val_h,
            RRF_RT_ANY | RRF_NOEXPAND,
            Some(&mut reg_type),
            None,
            Some(&mut needed),
        )
    };
    if first == ERROR_FILE_NOT_FOUND || first == ERROR_NO_MORE_ITEMS {
        return Ok(None);
    }
    if first != ERROR_SUCCESS && first != ERROR_MORE_DATA {
        return Err(QuarantineError::from_win32_code(
            "RegGetValueW(RRF_NOEXPAND, size)",
            first,
        ));
    }
    if needed == 0 {
        return Ok(Some((actual_name, reg_type.0, Vec::new(), String::new())));
    }

    let mut raw_bytes = vec![0u8; needed as usize];
    let mut actual_size = needed;
    // SAFETY: `raw_bytes` 容量精确等于 `needed`，`RRF_NOEXPAND` 保证按原始未展开字节读出。
    let second: WIN32_ERROR = unsafe {
        RegGetValueW(
            HKEY(key.as_raw()),
            PCWSTR::null(),
            &val_h,
            RRF_RT_ANY | RRF_NOEXPAND,
            Some(&mut reg_type),
            Some(raw_bytes.as_mut_ptr().cast()),
            Some(&mut actual_size),
        )
    };
    if second != ERROR_SUCCESS {
        return Err(QuarantineError::from_win32_code(
            "RegGetValueW(RRF_NOEXPAND, data)",
            second,
        ));
    }
    raw_bytes.truncate(actual_size as usize);

    if reg_type != REG_SZ && reg_type != REG_EXPAND_SZ {
        return Err(QuarantineError::InvalidArgument(format!(
            "环境变量值 \"{actual_name}\" 类型为 {:#x}，非字符串类型",
            reg_type.0
        )));
    }

    let decoded = decode_utf16_reg_bytes(&raw_bytes);
    Ok(Some((actual_name, reg_type.0, raw_bytes, decoded)))
}

/// 扫描默认 `HKCU` 与 `HKLM` PATH 环境变量中的残留路径段。
pub(crate) fn scan_env_path(
    _app: &InstalledApp,
    terms: &MatchTerms,
    ctx: &ScanContext,
) -> EnvPathScanOutput {
    if !ctx.scan_system_objects {
        return EnvPathScanOutput::default();
    }
    let targets = default_env_path_targets();
    scan_env_path_in(&targets, terms, &ctx.user_ctx, ctx.is_elevated)
}

/// 在指定的注册表环境变量目标列表中扫描匹配的 PATH 段（单测可注入 `HKCU\Software\FastUninstallerTest\...`）。
pub fn scan_env_path_in(
    targets: &[EnvPathTarget],
    terms: &MatchTerms,
    user_ctx: &UserContext,
    _is_elevated: bool,
) -> EnvPathScanOutput {
    let mut out = EnvPathScanOutput::default();
    if terms.is_empty() {
        return out;
    }

    for target in targets {
        let Ok(key) = open_reg_key_with_ctx(
            user_ctx,
            target.hive,
            RegistryView::Default,
            &target.key_path,
            false,
            false,
        ) else {
            continue;
        };

        let Ok(Some((actual_val_name, _reg_type, _raw_bytes, raw_path_str))) =
            read_raw_registry_string_noexpand(&key, &target.value_name)
        else {
            continue;
        };

        for seg in split_path_segments_raw(&raw_path_str) {
            let trimmed_seg = seg.trim();
            if trimmed_seg.is_empty() {
                continue;
            }
            if let Some(evidence) = match_env_path_segment(trimmed_seg, terms) {
                out.items.push(make_leftover_item(
                    LeftoverKind::EnvPathSegment,
                    LeftoverLocation::EnvPathSegment {
                        hive: target.hive,
                        key_path: target.key_path.clone(),
                        value_name: actual_val_name.clone(),
                        segment: seg,
                    },
                    0,
                    evidence,
                ));
            }
        }
    }

    out
}

/// 判断单个 PATH 分段（先展开环境变量）是否归属目标程序。
pub fn match_env_path_segment(raw_segment: &str, terms: &MatchTerms) -> Option<Vec<Evidence>> {
    let cleaned = raw_segment.trim().trim_matches('"').trim();
    if cleaned.is_empty() {
        return None;
    }
    let expanded = expand_env(cleaned);
    let expanded_trimmed = expanded.trim().trim_matches('"').trim();
    if expanded_trimmed.is_empty() {
        return None;
    }
    let norm_seg = normalize_path_buf(Path::new(expanded_trimmed));
    if is_unsafe_substring_anchor(&norm_seg) {
        return None;
    }

    // 1. 直接指向目标安装目录或其子目录
    if let Some(ref install_dir) = terms.normalized_install_location
        && !is_unsafe_substring_anchor(install_dir)
        && is_path_equal_or_under(&norm_seg, install_dir)
    {
        // 若分段包含用户自定义的间接环境变量（如 `%JAVA_HOME%\bin`、`%NVM_SYMLINK%`），
        // 该变量可能被多版本管理工具或其它版本复用，不得给高置信度默认勾选。
        if contains_custom_env_var(cleaned) {
            return Some(vec![Evidence::NameMatchesAppName {
                matched_term: raw_segment.to_owned(),
            }]);
        }
        return Some(vec![Evidence::EnvPathPointsToInstallDir {
            segment: raw_segment.to_owned(),
            missing_on_disk: !norm_seg.exists(),
        }]);
    }

    // 2. 路径已不存在（且驱动器根已挂载、无未解析 %VAR% 占位符）且路径分量命中软件强特征词
    // 注意：此类仅凭名称猜测的缺失路径段不再附带 EnvPathPointsToInstallDir，避免默认勾选误删。
    if !expanded_trimmed.contains('%')
        && !contains_custom_env_var(cleaned)
        && looks_absolute_win_path_buf(&norm_seg)
        && drive_root_exists(&norm_seg)
        && !norm_seg.exists()
    {
        for comp in norm_seg.components() {
            let std::path::Component::Normal(os) = comp else {
                continue;
            };
            let s = os.to_string_lossy();
            let hit = match_name_against_terms(&s, terms);
            if let Some(app_term) = hit.app_term {
                return Some(vec![Evidence::NameMatchesAppName {
                    matched_term: app_term,
                }]);
            }
            if let Some(exe) = hit.exe_name {
                return Some(vec![Evidence::ExecutableNameMatch { exe_name: exe }]);
            }
        }
    }

    None
}

fn contains_custom_env_var(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let Some(rel_end) = raw[i + 1..].find('%')
        {
            let var_name = &raw[i + 1..i + 1 + rel_end];
            if !var_name.is_empty() {
                let lower = var_name.to_ascii_lowercase();
                let is_standard_os_dir = matches!(
                    lower.as_str(),
                    "systemroot"
                        | "windir"
                        | "programfiles"
                        | "programfiles(x86)"
                        | "programw6432"
                        | "localappdata"
                        | "appdata"
                        | "userprofile"
                        | "programdata"
                        | "systemdrive"
                        | "homedrive"
                        | "homepath"
                );
                if !is_standard_os_dir {
                    return true;
                }
            }
            i += rel_end + 2;
            continue;
        }
        i += 1;
    }
    false
}

fn drive_root_exists(path: &Path) -> bool {
    let s = path.to_string_lossy();
    let b = s.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        let root = format!("{}:\\", b[0] as char);
        return Path::new(&root).exists();
    }
    // UNC 路径在离线状态下同样无法证明已删除，保守返回 false
    false
}

fn looks_absolute_win_path_buf(path: &Path) -> bool {
    let s = path.to_string_lossy();
    let b = s.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\')
        || s.starts_with(r"\\")
}

/// 广播 `WM_SETTINGCHANGE("Environment")`，通知资源管理器与新启动进程刷新环境变量。
pub fn broadcast_env_change() {
    let wide_env = HSTRING::from("Environment");
    let mut result = 0usize;
    // SAFETY: `HWND_BROADCAST` 与 `WM_SETTINGCHANGE` 通知环境变更，`wide_env` 为以 `\0` 结尾 `"Environment"`，
    // `SMTO_ABORTIFHUNG` 配合 1000ms 超时保证不会因无响应窗口卡死。
    unsafe {
        let _ = SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            WPARAM(0),
            LPARAM(wide_env.as_ptr() as isize),
            SMTO_ABORTIFHUNG,
            1000,
            Some(&mut result),
        );
    }
}

/// 备份原 PATH 值与类型、移除指定段并写回注册表（无权限时走提权 Worker）。
#[allow(clippy::too_many_arguments)]
pub(crate) fn backup_and_remove_env_path_segment(
    user_ctx: &UserContext,
    hive: RegistryHive,
    key_path: &str,
    value_name: &str,
    segment: &str,
    backup_dir: &Path,
    stem: &str,
    should_backup: bool,
    broadcast: bool,
    client: Option<&ElevatedClient>,
) -> Result<Option<PathBuf>, QuarantineError> {
    if hive == RegistryHive::Hklm && !is_current_process_elevated() {
        let Some(c) = client else {
            return Err(QuarantineError::ElevationRequired(format!(
                "修改系统环境变量 HKLM\\{key_path} 需要管理员权限"
            )));
        };
        let resp = c
            .call(Request::ModifyEnvPath {
                hive,
                key_path: key_path.to_owned(),
                value_name: value_name.to_owned(),
                remove_segment: Some(segment.to_owned()),
                insert_segment: None,
                restore_raw: None,
                broadcast,
                dry_run: false,
            })
            .map_err(crate::quarantine::map_ipc_err)?;
        return match resp {
            Response::EnvPathOpResult {
                succeeded: true,
                backup_reg_type,
                backup_raw_bytes,
                backup_value_name,
                removed_index,
                ..
            } => {
                if !should_backup || removed_index.is_none() {
                    return Ok(None);
                }
                write_env_path_snapshot(
                    backup_dir,
                    stem,
                    EnvPathBackupSnapshot {
                        hive,
                        key_path: key_path.to_owned(),
                        value_name: backup_value_name,
                        original_reg_type: backup_reg_type,
                        original_raw_bytes: backup_raw_bytes,
                        removed_segment: segment.to_owned(),
                        removed_index: removed_index.unwrap_or(0),
                    },
                )
            }
            Response::EnvPathOpResult { message, .. } => Err(QuarantineError::Win32 {
                context: "Worker ModifyEnvPath(remove)",
                code: 5,
                message,
            }),
            other => Err(QuarantineError::Win32 {
                context: "Worker ModifyEnvPath(remove)",
                code: 0,
                message: format!("非预期 PATH 操作 IPC 响应：{other:?}"),
            }),
        };
    }

    let snap =
        remove_env_path_segment_local(user_ctx, hive, key_path, value_name, segment, broadcast)?;
    match snap {
        Some(s) if should_backup => write_env_path_snapshot(backup_dir, stem, s),
        _ => Ok(None),
    }
}

fn write_env_path_snapshot(
    backup_dir: &Path,
    stem: &str,
    snap: EnvPathBackupSnapshot,
) -> Result<Option<PathBuf>, QuarantineError> {
    std::fs::create_dir_all(crate::quarantine::to_win32_long_path(backup_dir))?;
    let path = backup_dir.join(format!("{stem}.envpath.json"));
    std::fs::write(
        crate::quarantine::to_win32_long_path(&path),
        serde_json::to_vec_pretty(&snap)?,
    )?;
    Ok(Some(path))
}

/// 在本地上下文从注册表 PATH 值中无损移除指定分段，返回备份快照（若值或分段已不存在则返回 `Ok(None)`）。
pub fn remove_env_path_segment_local(
    user_ctx: &UserContext,
    hive: RegistryHive,
    key_path: &str,
    value_name: &str,
    segment: &str,
    broadcast: bool,
) -> Result<Option<EnvPathBackupSnapshot>, QuarantineError> {
    let key =
        match open_reg_key_with_ctx(user_ctx, hive, RegistryView::Default, key_path, true, false) {
            Ok(k) => k,
            Err(err) if crate::quarantine::is_not_found_code(err.code().0 as u32) => {
                return Ok(None);
            }
            Err(err) if crate::quarantine::is_access_denied_code(err.code().0 as u32) => {
                return Err(QuarantineError::AccessDenied {
                    path: PathBuf::from(key_path),
                    message: err.message(),
                });
            }
            Err(err) => {
                return Err(QuarantineError::Win32 {
                    context: "RegOpenKeyExW(EnvPath write)",
                    code: err.code().0 as u32,
                    message: err.message(),
                });
            }
        };

    let Some((actual_name, reg_type, raw_bytes, raw_str)) =
        read_raw_registry_string_noexpand(&key, value_name)?
    else {
        return Ok(None);
    };

    let Some((new_str, removed_idx)) = remove_segment_preserving_others(&raw_str, segment) else {
        return Ok(None);
    };

    write_raw_string_preserving_type(&key, &actual_name, reg_type, &new_str)?;
    if broadcast {
        broadcast_env_change();
    }

    Ok(Some(EnvPathBackupSnapshot {
        hive,
        key_path: key_path.trim_matches('\\').to_owned(),
        value_name: actual_name,
        original_reg_type: reg_type,
        original_raw_bytes: raw_bytes,
        removed_segment: segment.to_owned(),
        removed_index: removed_idx,
    }))
}

fn write_raw_string_preserving_type(
    key: &Key,
    value_name: &str,
    reg_type: u32,
    text: &str,
) -> Result<(), QuarantineError> {
    let val_h = HSTRING::from(value_name);
    let encoded = encode_utf16_reg_bytes(text);
    // SAFETY: `key.as_raw()` 为具备写权限的 `HKEY`，`encoded` 为合法 UTF-16LE `\0` 结尾字节流，
    // `REG_VALUE_TYPE(reg_type)` 严格保留原 `REG_EXPAND_SZ` / `REG_SZ` 类型不变。
    let err: WIN32_ERROR = unsafe {
        RegSetValueExW(
            HKEY(key.as_raw()),
            &val_h,
            None,
            REG_VALUE_TYPE(reg_type),
            Some(&encoded),
        )
    };
    if err == ERROR_SUCCESS {
        Ok(())
    } else if crate::quarantine::is_access_denied_code(err.0) {
        Err(QuarantineError::AccessDenied {
            path: PathBuf::from(value_name),
            message: format!("写入注册表环境变量失败（错误码 {}）", err.0),
        })
    } else {
        Err(QuarantineError::from_win32_code(
            "RegSetValueExW(EnvPath)",
            err,
        ))
    }
}

fn write_raw_bytes_preserving_type(
    key: &Key,
    value_name: &str,
    reg_type: u32,
    raw_bytes: &[u8],
) -> Result<(), QuarantineError> {
    let val_h = HSTRING::from(value_name);
    // SAFETY: 原样写回备份的 `reg_type` 与原始字节。
    let err: WIN32_ERROR = unsafe {
        RegSetValueExW(
            HKEY(key.as_raw()),
            &val_h,
            None,
            REG_VALUE_TYPE(reg_type),
            Some(raw_bytes),
        )
    };
    if err == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(QuarantineError::from_win32_code(
            "RegSetValueExW(EnvPath restore raw)",
            err,
        ))
    }
}

/// 检查快照中移除的 PATH 分段是否已存在于当前注册表 PATH 中（用于还原前冲突检测）。
pub(crate) fn check_env_segment_exists(
    user_ctx: &UserContext,
    snapshot_path: &Path,
) -> Result<bool, QuarantineError> {
    let bytes = std::fs::read(crate::quarantine::to_win32_long_path(snapshot_path))?;
    let snap: EnvPathBackupSnapshot = serde_json::from_slice(&bytes)?;
    let Ok(key) = open_reg_key_with_ctx(
        user_ctx,
        snap.hive,
        RegistryView::Default,
        &snap.key_path,
        false,
        false,
    ) else {
        return Ok(false);
    };
    let Ok(Some((_, _, _, raw_str))) = read_raw_registry_string_noexpand(&key, &snap.value_name)
    else {
        return Ok(false);
    };
    let target_norm = normalize_segment_for_match(&snap.removed_segment);
    Ok(split_path_segments_raw(&raw_str)
        .into_iter()
        .any(|s| normalize_segment_for_match(&s) == target_norm))
}

/// 从隔离区 `.envpath.json` 快照还原被移除的 PATH 分段（保留现存其他段与原值类型，并广播环境变更）。
pub(crate) fn restore_env_path_from_snapshot(
    user_ctx: &UserContext,
    snapshot_path: &Path,
    conflict_policy: ConflictPolicy,
    broadcast: bool,
    client: Option<&ElevatedClient>,
) -> Result<EnvPathRestoreOutcome, QuarantineError> {
    let bytes = std::fs::read(crate::quarantine::to_win32_long_path(snapshot_path))?;
    let snap: EnvPathBackupSnapshot = serde_json::from_slice(&bytes)?;

    let already_present = check_env_segment_exists(user_ctx, snapshot_path)?;
    if already_present {
        match conflict_policy {
            ConflictPolicy::Skip => {
                return Ok(EnvPathRestoreOutcome::Skipped {
                    reason: format!(
                        "PATH 中已包含 \"{}\"，按跳过策略保留现状",
                        snap.removed_segment
                    ),
                });
            }
            ConflictPolicy::Ask => {
                return Ok(EnvPathRestoreOutcome::Conflict {
                    target: snap.removed_segment.clone(),
                    detail: "环境变量 PATH 中已存在相同目录段".to_owned(),
                });
            }
            ConflictPolicy::Overwrite => {
                return Ok(EnvPathRestoreOutcome::Restored {
                    method: "PATH 分段已存在于当前环境（无需重复插入）".to_owned(),
                });
            }
        }
    }

    if snap.hive == RegistryHive::Hklm && !is_current_process_elevated() {
        let Some(c) = client else {
            return Err(QuarantineError::ElevationRequired(format!(
                "还原系统环境变量 HKLM\\{} 需要管理员权限",
                snap.key_path
            )));
        };
        let resp = c
            .call(Request::ModifyEnvPath {
                hive: snap.hive,
                key_path: snap.key_path.clone(),
                value_name: snap.value_name.clone(),
                remove_segment: None,
                insert_segment: Some((snap.removed_segment.clone(), snap.removed_index)),
                restore_raw: Some((snap.original_reg_type, snap.original_raw_bytes.clone())),
                broadcast,
                dry_run: false,
            })
            .map_err(crate::quarantine::map_ipc_err)?;
        return match resp {
            Response::EnvPathOpResult {
                succeeded: true,
                message,
                ..
            } => Ok(EnvPathRestoreOutcome::Restored {
                method: format!("Worker 还原 PATH（{message}）"),
            }),
            Response::EnvPathOpResult { message, .. } => Err(QuarantineError::Win32 {
                context: "Worker ModifyEnvPath(restore)",
                code: 5,
                message,
            }),
            other => Err(QuarantineError::Win32 {
                context: "Worker ModifyEnvPath(restore)",
                code: 0,
                message: format!("非预期 PATH 还原 IPC 响应：{other:?}"),
            }),
        };
    }

    restore_env_path_segment_local(user_ctx, &snap, broadcast)?;
    Ok(EnvPathRestoreOutcome::Restored {
        method: "无损写回原值类型与分段并广播 WM_SETTINGCHANGE".to_owned(),
    })
}

/// 本地执行 PATH 分段还原（保持原 `REG_EXPAND_SZ`/`REG_SZ` 类型及未展开变量）。
pub fn restore_env_path_segment_local(
    user_ctx: &UserContext,
    snap: &EnvPathBackupSnapshot,
    broadcast: bool,
) -> Result<(), QuarantineError> {
    let key = open_reg_key_with_ctx(
        user_ctx,
        snap.hive,
        RegistryView::Default,
        &snap.key_path,
        true,
        true,
    )
    .map_err(|err| QuarantineError::RegistryRestore(format!("打开环境变量键失败：{err}")))?;

    match read_raw_registry_string_noexpand(&key, &snap.value_name)? {
        Some((actual_name, current_ty, _raw_bytes, current_str)) => {
            let target_norm = normalize_segment_for_match(&snap.removed_segment);
            let exists = split_path_segments_raw(&current_str)
                .into_iter()
                .any(|s| normalize_segment_for_match(&s) == target_norm);
            if !exists {
                let updated = insert_segment_preserving_others(
                    &current_str,
                    &snap.removed_segment,
                    snap.removed_index,
                );
                let preserve_ty =
                    if current_ty == REG_EXPAND_SZ.0 || snap.original_reg_type == REG_EXPAND_SZ.0 {
                        REG_EXPAND_SZ.0
                    } else {
                        snap.original_reg_type
                    };
                write_raw_string_preserving_type(&key, &actual_name, preserve_ty, &updated)?;
            }
        }
        None => {
            write_raw_bytes_preserving_type(
                &key,
                &snap.value_name,
                snap.original_reg_type,
                &snap.original_raw_bytes,
            )?;
        }
    }

    if broadcast {
        broadcast_env_change();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use windows_registry::CURRENT_USER;

    use super::*;

    static SEQ: AtomicU64 = AtomicU64::new(0);
    const TEST_REG_ROOT: &str = r"Software\FastUninstallerTest";

    struct EnvTestRegGuard(String);

    impl EnvTestRegGuard {
        fn new(tag: &str) -> (Self, Key, String) {
            let id = format!(
                "p2_2_env_{tag}_{}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0),
                SEQ.fetch_add(1, Ordering::Relaxed)
            );
            let root = CURRENT_USER.create(TEST_REG_ROOT).unwrap();
            let key = root.create(&id).unwrap();
            let full = format!(r"{TEST_REG_ROOT}\{id}");
            (Self(id), key, full)
        }
    }

    impl Drop for EnvTestRegGuard {
        fn drop(&mut self) {
            if let Ok(root) = CURRENT_USER.options().read().write().open(TEST_REG_ROOT) {
                let _ = root.remove_tree(&self.0);
            }
        }
    }

    #[test]
    fn pure_path_split_remove_and_insert_preserves_unexpanded_vars_and_order() {
        let raw = r"%SystemRoot%\system32;D:\Apps\DemoApp\bin;%USERPROFILE%\tools;C:\Program Files\Git\cmd;";
        let (after, idx) =
            remove_segment_preserving_others(raw, r"D:\Apps\DemoApp\bin").expect("应命中目标段");
        assert_eq!(idx, 1);
        assert_eq!(
            after,
            r"%SystemRoot%\system32;%USERPROFILE%\tools;C:\Program Files\Git\cmd;"
        );

        let restored = insert_segment_preserving_others(&after, r"D:\Apps\DemoApp\bin", idx);
        assert_eq!(restored, raw);
    }

    #[test]
    fn env_path_hkcu_test_key_preserves_reg_expand_sz_on_scan_remove_and_restore() {
        let (_guard, case_key, base_path) = EnvTestRegGuard::new("expand");
        let env_key = case_key.create("Environment").unwrap();
        let env_sub = format!(r"{base_path}\Environment");

        let original_raw = r"%SystemRoot%\System32;%LocalAppData%\DemoPathApp\bin;C:\Tools\KeepMe;";
        write_raw_string_preserving_type(&env_key, "Path", REG_EXPAND_SZ.0, original_raw).unwrap();

        let app = InstalledApp {
            key_name: "DemoPathApp".into(),
            name: "DemoPathApp".into(),
            install_location: expand_env(r"%LocalAppData%\DemoPathApp"),
            ..Default::default()
        };
        let terms = crate::leftovers::match_terms(&app);
        let user_ctx = UserContext::capture_current().unwrap();

        let targets = vec![EnvPathTarget {
            hive: RegistryHive::Hkcu,
            key_path: env_sub.clone(),
            value_name: "Path".to_owned(),
        }];
        let scan_out = scan_env_path_in(&targets, &terms, &user_ctx, false);
        assert_eq!(scan_out.items.len(), 1);
        assert_eq!(scan_out.items[0].kind, LeftoverKind::EnvPathSegment);

        // 移除段并验证值类型依然是 REG_EXPAND_SZ，且 %SystemRoot% / %LocalAppData% 未被展开
        let snap = remove_env_path_segment_local(
            &user_ctx,
            RegistryHive::Hkcu,
            &env_sub,
            "Path",
            r"%LocalAppData%\DemoPathApp\bin",
            false,
        )
        .unwrap()
        .expect("应成功移除分段并生成快照");
        assert_eq!(snap.original_reg_type, REG_EXPAND_SZ.0);

        let (_, ty_after_rm, _, str_after_rm) = read_raw_registry_string_noexpand(&env_key, "Path")
            .unwrap()
            .unwrap();
        assert_eq!(ty_after_rm, REG_EXPAND_SZ.0, "必须保留 REG_EXPAND_SZ 类型");
        assert_eq!(str_after_rm, r"%SystemRoot%\System32;C:\Tools\KeepMe;");
        assert!(str_after_rm.contains("%SystemRoot%"));

        // 还原并验证与原始字节/字符串/类型完全一致
        restore_env_path_segment_local(&user_ctx, &snap, false).unwrap();
        let (_, ty_after_restore, bytes_after_restore, str_after_restore) =
            read_raw_registry_string_noexpand(&env_key, "Path")
                .unwrap()
                .unwrap();
        assert_eq!(ty_after_restore, REG_EXPAND_SZ.0);
        assert_eq!(str_after_restore, original_raw);
        assert_eq!(bytes_after_restore, snap.original_raw_bytes);
    }
}
