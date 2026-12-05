//! 自管事务隔离区（Transactional Quarantine）、注册表双备份与撤销中心。
//!
//! 本模块承担高安全清理兜底与 100% 可回滚保障：
//! - [`tx`]：事务目录管理、原子 `manifest.json` 落盘、同卷零拷贝移动与跨卷安全迁移/校验、
//!   锁定文件重启后删除调度（`MOVEFILE_DELAY_UNTIL_REBOOT`）以及粉碎/回收站模式支持；
//! - [`reg_hive`]：注册表二进制 Hive（`RegSaveKeyExW` / `RegRestoreKeyW`）+ 标准 UTF-16 LE BOM
//!   `.reg` 文本导出 + 无损结构化快照备份与冲突感知还原；
//! - [`restore_point`]：异步非阻塞 `SRSetRestorePointW` 系统还原点创建（失败/冷却仅返回状态）；
//! - [`undo`]：类型安全的 [`CleanupPlan`]（仅可由 [`SafetyApproved<LeftoverItem>`](crate::safety::SafetyApproved) 构造）、
//!   [`execute_cleanup`]、崩溃恢复检测（`Pending`）、整单/按条目还原与过期配额淘汰。

pub mod reg_hive;
pub mod restore_point;
pub mod tx;
pub mod undo;

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use thiserror::Error;
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_LOCK_VIOLATION, ERROR_NOT_SAME_DEVICE,
    ERROR_PATH_NOT_FOUND, ERROR_PRIVILEGE_NOT_HELD, ERROR_SHARING_VIOLATION, WIN32_ERROR,
};
use windows::Win32::Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom};
use windows::Win32::System::SystemInformation::{GetLocalTime, GetSystemTime};
use windows::core::Error as WinError;

pub use reg_hive::{
    RegBackupArtifact, RegKeySnapshot, RegRestoreOutcome, RegTreeSnapshot, RegValueSnapshot,
    backup_registry_key, backup_registry_value, delete_registry_key_direct,
    delete_registry_value_direct, format_reg_v5_text, restore_registry_key, restore_registry_value,
    worker_exec_backup_service_registry, worker_exec_restore_service_registry,
};
pub use restore_point::{
    RestorePointHandle, RestorePointOutcome, create_restore_point_async, create_restore_point_sync,
};
pub use tx::{
    ConflictPolicy, CrossVolumePolicy, DeleteMode, FileMetadataSnapshot, ItemExecStatus,
    QuarantinedItem, RebootDeleteOutcome, TxManifest, TxStatus, schedule_delete_on_reboot,
    schedule_delete_on_reboot_with_options,
};
pub use undo::{
    CleanupOptions, CleanupPlan, ItemRestoreOutcome, PurgeReport, RestoreConflict, RestoreOptions,
    RestoreReport, RetentionPolicy, TxReport, default_quarantine_root, execute_cleanup,
    find_pending_transactions, find_pending_transactions_in, list_transactions,
    list_transactions_in, purge, purge_expired, purge_expired_at, purge_expired_in, purge_in,
    restore_all, restore_all_in, restore_items, restore_items_in, resume_pending_transaction,
    resume_pending_transaction_in, total_quarantine_size, total_quarantine_size_in,
};

/// 临时文件原子序列号。
static QUARANTINE_SEQ: AtomicU64 = AtomicU64::new(0);

/// 事务隔离区与撤销中心统一错误类型。
#[derive(Debug, Error)]
pub enum QuarantineError {
    /// 文件系统 I/O 错误。
    #[error("隔离区文件 I/O 失败：{0}")]
    Io(#[from] std::io::Error),

    /// 清单或注册表快照 JSON 序列化/反序列化错误。
    #[error("事务清单 JSON 解析或序列化失败：{0}")]
    Json(#[from] serde_json::Error),

    /// Win32 API 系统调用失败。
    #[error("Windows 系统调用失败（{context}，错误码 {code:#010x}）：{message}")]
    Win32 {
        /// 调用上下文描述。
        context: &'static str,
        /// Win32 错误码或 HRESULT。
        code: u32,
        /// 系统错误详情。
        message: String,
    },

    /// 安全引擎策略拒绝或路径未通过校验。
    #[error("安全策略阻止操作：{0}")]
    Safety(#[from] crate::safety::SafetyError),

    /// 与提权 Worker 通信或执行失败。
    #[error("提权工作进程调用失败：{0}")]
    Ipc(#[from] crate::ipc::IpcError),

    /// 需要管理员权限但未提供提权客户端。
    #[error("当前操作需要管理员权限，请通过提权助手执行：{0}")]
    ElevationRequired(String),

    /// 用户在 UAC 授权对话框中取消了提权。
    #[error("已取消提权")]
    ElevationCancelled,

    /// 输入参数或事务 ID 格式非法。
    #[error("无效的隔离区参数：{0}")]
    InvalidArgument(String),

    /// 指定事务目录或清单不存在。
    #[error("未找到指定的隔离区事务：{0}")]
    TransactionNotFound(String),

    /// 事务中找不到指定条目 ID。
    #[error("事务 {tx_id} 中不存在条目 {item_id}")]
    ItemNotFound {
        /// 事务 ID。
        tx_id: String,
        /// 条目 ID。
        item_id: String,
    },

    /// 还原目标已存在且策略要求交互确认。
    #[error("还原目标已存在冲突（{target}）：{detail}")]
    Conflict {
        /// 发生冲突的原始目标路径或注册表位置。
        target: String,
        /// 冲突描述信息。
        detail: String,
    },

    /// 跨卷复制后的目标文件字节数与源文件不一致。
    #[error("跨卷复制校验失败（{}）：期望 {expected} 字节，实际 {actual} 字节", path.display())]
    CopySizeMismatch {
        /// 校验失败的文件路径。
        path: PathBuf,
        /// 源文件字节数。
        expected: u64,
        /// 目标文件字节数。
        actual: u64,
    },

    /// 文件正在被其他进程占用（`ERROR_SHARING_VIOLATION` / `ERROR_LOCK_VIOLATION`）。
    #[error("文件正被其他进程占用（{}）：{message}", path.display())]
    SharingViolation {
        /// 被占用的路径。
        path: PathBuf,
        /// 详细说明。
        message: String,
    },

    /// 拒绝访问（`ERROR_ACCESS_DENIED`）。
    #[error("访问被拒绝（{}）：{message}", path.display())]
    AccessDenied {
        /// 受限路径。
        path: PathBuf,
        /// 详细说明。
        message: String,
    },

    /// 注册表备份或导出失败。
    #[error("注册表备份失败：{0}")]
    RegistryBackup(String),

    /// 注册表还原失败。
    #[error("注册表还原失败：{0}")]
    RegistryRestore(String),

    /// 事务清单损坏或结构无效。
    #[error("事务清单损坏（{}）：{message}", path.display())]
    CorruptManifest {
        /// 清单文件路径。
        path: PathBuf,
        /// 详细错误信息。
        message: String,
    },
}

impl QuarantineError {
    pub(crate) fn from_win32_error(context: &'static str, err: WinError) -> Self {
        Self::Win32 {
            context,
            code: err.code().0 as u32,
            message: err.message(),
        }
    }

    pub(crate) fn from_win32_code(context: &'static str, code: WIN32_ERROR) -> Self {
        let win_err = WinError::from_hresult(code.to_hresult());
        Self::Win32 {
            context,
            code: code.0,
            message: win_err.message(),
        }
    }
}

/// 解析进程内单调递增序列号，用于隔离临时文件名去重。
pub(crate) fn next_seq() -> u64 {
    QUARANTINE_SEQ.fetch_add(1, Ordering::Relaxed)
}

/// 使用 Windows 系统首选 CSPRNG 生成指定字节数的小写十六进制随机串。
pub(crate) fn random_hex(byte_len: usize) -> String {
    let mut buf = vec![0u8; byte_len];
    // SAFETY: `buf` 为有效可写切片，使用 `BCRYPT_USE_SYSTEM_PREFERRED_RNG` 不需要算法句柄。
    let status = unsafe { BCryptGenRandom(None, &mut buf, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    if status.0 < 0 {
        let fallback = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0)
            ^ next_seq();
        return format!("{fallback:08x}");
    }
    let mut out = String::with_capacity(byte_len * 2);
    for b in buf {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// 采集当前本地时间目录名戳（`yyyyMMdd_HHmmss`）、可读本地时间、可读 UTC 时间与 Unix 秒数。
pub(crate) fn capture_timestamps() -> (String, String, String, u64) {
    // SAFETY: `GetLocalTime` 与 `GetSystemTime` 均为无前置条件的线程安全 Win32 API。
    let (local, utc) = unsafe { (GetLocalTime(), GetSystemTime()) };
    let dir_stamp = format!(
        "{:04}{:02}{:02}_{:02}{:02}{:02}",
        local.wYear, local.wMonth, local.wDay, local.wHour, local.wMinute, local.wSecond
    );
    let local_iso = format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        local.wYear, local.wMonth, local.wDay, local.wHour, local.wMinute, local.wSecond
    );
    let utc_iso = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        utc.wYear, utc.wMonth, utc.wDay, utc.wHour, utc.wMinute, utc.wSecond
    );
    let epoch_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    (dir_stamp, local_iso, utc_iso, epoch_secs)
}

/// 将 Windows 绝对路径转换为支持超长路径（> 260 字符）的 `\\?\` 或 `\\?\UNC\` 格式。
pub(crate) fn to_win32_long_path(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('/', "\\");
    if raw.starts_with(r"\\?\") {
        return raw;
    }
    if let Some(unc) = raw.strip_prefix(r"\\") {
        return format!(r"\\?\UNC\{unc}");
    }
    let bytes = raw.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        return format!(r"\\?\{raw}");
    }
    raw
}

/// 剥离 `\\?\` / `\\?\UNC\` 长路径前缀（用于不接受逐字前缀的 Shell API，如 `SHFileOperationW`）。
pub(crate) fn strip_win32_long_prefix(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy().replace('/', "\\");
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{unc}"))
    } else if let Some(local) = raw.strip_prefix(r"\\?\") {
        PathBuf::from(local)
    } else {
        PathBuf::from(raw)
    }
}

/// 将 Win32 错误码或 HRESULT 提取为标准低 16 位 Win32 错误码（若属于 `FACILITY_WIN32`）。
#[inline]
pub(crate) fn extract_win32_code(raw: u32) -> u32 {
    if (raw & 0xFFFF_0000) == 0x8007_0000 {
        raw & 0x0000_FFFF
    } else {
        raw
    }
}

#[inline]
pub(crate) fn is_sharing_violation_code(code: u32) -> bool {
    let w = extract_win32_code(code);
    w == ERROR_SHARING_VIOLATION.0 || w == ERROR_LOCK_VIOLATION.0
}

#[inline]
pub(crate) fn is_access_denied_code(code: u32) -> bool {
    let w = extract_win32_code(code);
    w == ERROR_ACCESS_DENIED.0 || w == ERROR_PRIVILEGE_NOT_HELD.0
}

#[inline]
pub(crate) fn is_not_found_code(code: u32) -> bool {
    let w = extract_win32_code(code);
    w == ERROR_FILE_NOT_FOUND.0 || w == ERROR_PATH_NOT_FOUND.0
}

#[inline]
pub(crate) fn is_not_same_device_code(code: u32) -> bool {
    extract_win32_code(code) == ERROR_NOT_SAME_DEVICE.0
}

pub(crate) fn map_ipc_err(err: crate::ipc::IpcError) -> QuarantineError {
    match err {
        crate::ipc::IpcError::ElevationCancelled => QuarantineError::ElevationCancelled,
        other => QuarantineError::Ipc(other),
    }
}

pub(crate) fn io_code(err: &std::io::Error) -> Option<u32> {
    err.raw_os_error().map(|c| c as u32)
}

/// 将应用名清洗为合法的 Windows 事务目录名片段。
pub(crate) fn sanitize_tx_name(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_underscore = false;
    for ch in raw.trim().chars() {
        let bad = ch.is_control()
            || matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
            || ch.is_whitespace();
        if bad {
            if !prev_underscore && !out.is_empty() {
                out.push('_');
                prev_underscore = true;
            }
        } else {
            out.push(ch);
            prev_underscore = ch == '_';
        }
        if out.chars().count() >= 40 {
            break;
        }
    }
    let trimmed = out.trim_matches(|c| c == '_' || c == '.');
    let candidate = if trimmed.is_empty() {
        "App".to_owned()
    } else {
        trimmed.to_owned()
    };

    let upper = candidate.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    ) {
        format!("app_{candidate}")
    } else {
        candidate
    }
}

/// 将字节数格式化为人类可读的简体中文体积字符串。
pub fn format_bytes_human(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

/// 供提权 Worker 处理 [`Request::QuarantineBackupRegHive`](crate::ipc::Request::QuarantineBackupRegHive)。
pub fn worker_exec_backup_reg_hive(
    user_ctx: &crate::ipc::UserContext,
    hive: crate::ipc::RegistryHive,
    view: crate::ipc::RegistryView,
    raw_path: &str,
    output_hive_path: &str,
    dry_run: bool,
) -> Result<crate::ipc::Response, crate::ipc::IpcError> {
    let norm_key = crate::ipc::validate_and_normalize_reg_path(hive, raw_path)?;
    if hive == crate::ipc::RegistryHive::Hkcu {
        crate::ipc::pipe::validate_sid_str(&user_ctx.user_sid)?;
    }
    let out_norm = crate::ipc::validate_quarantine_managed_path(user_ctx, output_hive_path)?;

    if dry_run {
        let exists = crate::ipc::check_registry_key_exists(user_ctx, hive, view, &norm_key)?;
        return Ok(crate::ipc::Response::QuarantineBackupRegHiveResult {
            saved: false,
            dry_run: true,
            message: format!(
                "[演练模式] 将启用 SeBackupPrivilege 导出 {norm_key} 至 {}（键存在={exists}）",
                out_norm.as_str()
            ),
        });
    }

    if let Some(parent) = out_norm.as_path().parent() {
        std::fs::create_dir_all(to_win32_long_path(parent))?;
    }

    match reg_hive::save_binary_hive_local(user_ctx, hive, view, &norm_key, out_norm.as_path()) {
        Ok(()) => Ok(crate::ipc::Response::QuarantineBackupRegHiveResult {
            saved: true,
            dry_run: false,
            message: format!("已导出二进制注册表 Hive：{}", out_norm.as_str()),
        }),
        Err(reason) => Ok(crate::ipc::Response::QuarantineBackupRegHiveResult {
            saved: false,
            dry_run: false,
            message: reason,
        }),
    }
}

/// 供提权 Worker 处理 [`Request::QuarantineRestoreRegHive`](crate::ipc::Request::QuarantineRestoreRegHive)。
pub fn worker_exec_restore_reg_hive(
    user_ctx: &crate::ipc::UserContext,
    hive: crate::ipc::RegistryHive,
    view: crate::ipc::RegistryView,
    raw_path: &str,
    input_hive_path: &str,
    force_overwrite: bool,
    dry_run: bool,
) -> Result<crate::ipc::Response, crate::ipc::IpcError> {
    let norm_key = crate::ipc::validate_and_normalize_reg_path(hive, raw_path)?;
    if hive == crate::ipc::RegistryHive::Hkcu {
        crate::ipc::pipe::validate_sid_str(&user_ctx.user_sid)?;
    }
    let in_norm = crate::ipc::validate_quarantine_managed_path(user_ctx, input_hive_path)?;

    if dry_run {
        let file_exists = in_norm.as_path().is_file();
        return Ok(crate::ipc::Response::QuarantineRestoreRegHiveResult {
            restored: false,
            dry_run: true,
            message: format!(
                "[演练模式] 将从 {} 恢复注册表键 {norm_key}（备份文件存在={file_exists}）",
                in_norm.as_str()
            ),
        });
    }

    match reg_hive::restore_binary_hive_local(
        user_ctx,
        hive,
        view,
        &norm_key,
        in_norm.as_path(),
        force_overwrite,
    ) {
        Ok(()) => Ok(crate::ipc::Response::QuarantineRestoreRegHiveResult {
            restored: true,
            dry_run: false,
            message: format!("已通过 RegRestoreKeyW 恢复注册表键：{norm_key}"),
        }),
        Err(reason) => Ok(crate::ipc::Response::QuarantineRestoreRegHiveResult {
            restored: false,
            dry_run: false,
            message: reason,
        }),
    }
}

/// 供提权 Worker 处理 [`Request::PrivilegedRegDeleteValue`](crate::ipc::Request::PrivilegedRegDeleteValue)。
pub fn worker_exec_reg_delete_value(
    user_ctx: &crate::ipc::UserContext,
    hive: crate::ipc::RegistryHive,
    view: crate::ipc::RegistryView,
    raw_key_path: &str,
    value_name: &str,
    dry_run: bool,
) -> Result<crate::ipc::Response, crate::ipc::IpcError> {
    let norm_key = crate::ipc::validate_and_normalize_reg_value_parent(hive, raw_key_path)?;
    if hive == crate::ipc::RegistryHive::Hkcu {
        crate::ipc::pipe::validate_sid_str(&user_ctx.user_sid)?;
    }

    if dry_run {
        return Ok(crate::ipc::Response::PrivilegedRegDeleteValueResult {
            deleted: false,
            dry_run: true,
            message: format!("[演练模式] 将删除注册表值 {norm_key} -> \"{value_name}\""),
        });
    }

    let key = match reg_hive::open_reg_key_with_ctx(user_ctx, hive, view, &norm_key, true, false) {
        Ok(k) => k,
        Err(err) if is_not_found_code(err.code().0 as u32) => {
            return Ok(crate::ipc::Response::PrivilegedRegDeleteValueResult {
                deleted: false,
                dry_run: false,
                message: format!("父键不存在，无需删除：{norm_key}"),
            });
        }
        Err(err) => {
            return Err(crate::ipc::IpcError::Win32 {
                context: "RegOpenKeyExW(value parent)",
                code: err.code().0 as u32,
                message: err.message(),
            });
        }
    };

    match key.remove_value(value_name) {
        Ok(()) => Ok(crate::ipc::Response::PrivilegedRegDeleteValueResult {
            deleted: true,
            dry_run: false,
            message: format!("已删除注册表值：{norm_key} -> \"{value_name}\""),
        }),
        Err(err) if is_not_found_code(err.code().0 as u32) => {
            Ok(crate::ipc::Response::PrivilegedRegDeleteValueResult {
                deleted: false,
                dry_run: false,
                message: format!("注册表值不存在，无需删除：{norm_key} -> \"{value_name}\""),
            })
        }
        Err(err) => Err(crate::ipc::IpcError::Win32 {
            context: "RegDeleteValueW",
            code: err.code().0 as u32,
            message: err.message(),
        }),
    }
}

/// 供提权 Worker 处理 [`Request::PrivilegedRegWrite`](crate::ipc::Request::PrivilegedRegWrite)。
pub fn worker_exec_reg_write(
    user_ctx: &crate::ipc::UserContext,
    hive: crate::ipc::RegistryHive,
    view: crate::ipc::RegistryView,
    raw_key_path: &str,
    entries: &[crate::ipc::IpcRegKeyEntry],
    clear_existing_tree: bool,
    dry_run: bool,
) -> Result<crate::ipc::Response, crate::ipc::IpcError> {
    let norm_key = if clear_existing_tree {
        crate::ipc::validate_and_normalize_reg_path(hive, raw_key_path)?
    } else {
        let validated = crate::ipc::validate_and_normalize_reg_value_parent(hive, raw_key_path)?;
        // 若父键本身是受保护容器键（如 Run / SharedDLLs / `.ext`），仅允许单值写回，严禁借 `subkey_rel` 在其下创建子键。
        if crate::ipc::validate_and_normalize_reg_path(hive, &validated).is_err()
            && entries.iter().any(|e| !e.subkey_rel.trim().is_empty())
        {
            return Err(crate::ipc::IpcError::ProtectedTarget(format!(
                "禁止在受保护注册表容器键下写入子键：{validated}"
            )));
        }
        validated
    };
    if hive == crate::ipc::RegistryHive::Hkcu {
        crate::ipc::pipe::validate_sid_str(&user_ctx.user_sid)?;
    }

    if dry_run {
        let total_vals: u64 = entries.iter().map(|e| e.values.len() as u64).sum();
        return Ok(crate::ipc::Response::PrivilegedRegWriteResult {
            keys_written: entries.len() as u64,
            values_written: total_vals,
            dry_run: true,
            message: format!(
                "[演练模式] 将写回注册表 {norm_key}（{} 个键、{} 个值）",
                entries.len(),
                total_vals
            ),
        });
    }

    if clear_existing_tree {
        let _ = crate::ipc::execute_delete_registry_key(user_ctx, hive, view, &norm_key, false)?;
    }

    let (keys_written, values_written) = reg_hive::write_ipc_entries_local(
        user_ctx, hive, view, &norm_key, entries,
    )
    .map_err(|e| crate::ipc::IpcError::Win32 {
        context: "PrivilegedRegWrite",
        code: 5,
        message: e.to_string(),
    })?;

    Ok(crate::ipc::Response::PrivilegedRegWriteResult {
        keys_written,
        values_written,
        dry_run: false,
        message: format!("已写回 {keys_written} 个键与 {values_written} 个值到 {norm_key}"),
    })
}

/// 供提权 Worker 处理 [`Request::ScheduleDeleteOnReboot`](crate::ipc::Request::ScheduleDeleteOnReboot)。
pub fn worker_exec_schedule_delete_on_reboot(
    user_ctx: &crate::ipc::UserContext,
    raw_path: &str,
    dry_run: bool,
) -> Result<crate::ipc::Response, crate::ipc::IpcError> {
    let blacklist = crate::safety::KnownFoldersBlacklist::from_user_context(user_ctx);
    let whitelist = crate::safety::CoreWhitelist::new_builtin();
    let norm =
        crate::safety::verify_path_against_guards(Path::new(raw_path), &blacklist, &whitelist)
            .map_err(|e| {
                crate::ipc::IpcError::ProtectedTarget(format!("禁止对受保护路径安排重启删除：{e}"))
            })?;

    // 非空目录直接登记 MoveFileExW(dir, NULL, MOVEFILE_DELAY_UNTIL_REBOOT) 在开机时无法安全删除，且存在破坏风险。
    if let Ok(meta) = std::fs::symlink_metadata(norm.as_path())
        && meta.is_dir()
        && !meta.file_type().is_symlink()
        && std::fs::read_dir(norm.as_path())
            .map(|mut rd| rd.next().is_some())
            .unwrap_or(true)
    {
        return Err(crate::ipc::IpcError::InvalidArgument(format!(
            "禁止直接对非空目录登记重启后删除（请逐个锁定文件处理）：{}",
            norm.as_str()
        )));
    }

    if dry_run {
        return Ok(crate::ipc::Response::ScheduleDeleteOnRebootResult {
            scheduled: false,
            dry_run: true,
            message: format!("[演练模式] 将登记重启后删除：{}", norm.as_str()),
        });
    }

    tx::schedule_delete_on_reboot_local(norm.as_path()).map_err(|e| {
        crate::ipc::IpcError::Win32 {
            context: "MoveFileExW(MOVEFILE_DELAY_UNTIL_REBOOT)",
            code: 5,
            message: e.to_string(),
        }
    })?;

    Ok(crate::ipc::Response::ScheduleDeleteOnRebootResult {
        scheduled: true,
        dry_run: false,
        message: format!("已加入重启删除队列：{}", norm.as_str()),
    })
}

/// 供提权 Worker 处理 [`Request::QuarantineMoveOrDelete`](crate::ipc::Request::QuarantineMoveOrDelete)。
pub fn worker_exec_quarantine_file_op(
    user_ctx: &crate::ipc::UserContext,
    source_path: &str,
    dest_path: Option<&str>,
    mode: crate::ipc::IpcFileOpMode,
    dry_run: bool,
) -> Result<crate::ipc::Response, crate::ipc::IpcError> {
    let blacklist = crate::safety::KnownFoldersBlacklist::from_user_context(user_ctx);
    let whitelist = crate::safety::CoreWhitelist::new_builtin();

    let src_norm = if matches!(
        mode,
        crate::ipc::IpcFileOpMode::RestoreFromQuarantine { .. }
    ) {
        crate::ipc::validate_quarantine_managed_path(user_ctx, source_path)?
    } else {
        crate::safety::verify_path_against_guards(Path::new(source_path), &blacklist, &whitelist)
            .map_err(|e| {
                crate::ipc::IpcError::ProtectedTarget(format!("禁止提权清理受保护路径：{e}"))
            })?
    };

    let dst_norm = match dest_path {
        Some(raw_dst) => {
            let n = match mode {
                crate::ipc::IpcFileOpMode::MoveToQuarantine => {
                    crate::ipc::validate_quarantine_managed_path(user_ctx, raw_dst)?
                }
                crate::ipc::IpcFileOpMode::RestoreFromQuarantine { .. } => {
                    crate::safety::verify_path_against_guards(
                        Path::new(raw_dst),
                        &blacklist,
                        &whitelist,
                    )
                    .map_err(|e| {
                        crate::ipc::IpcError::ProtectedTarget(format!(
                            "禁止还原覆盖受保护系统路径：{e}"
                        ))
                    })?
                }
                _ => crate::safety::verify_path_against_guards(
                    Path::new(raw_dst),
                    &blacklist,
                    &whitelist,
                )
                .map_err(|e| crate::ipc::IpcError::ProtectedTarget(e.to_string()))?,
            };
            Some(n)
        }
        None => None,
    };

    let bytes = tx::measure_path_bytes(src_norm.as_path());

    if dry_run {
        return Ok(crate::ipc::Response::QuarantineMoveOrDeleteResult {
            succeeded: false,
            bytes_affected: bytes,
            used_cross_volume_copy: false,
            sharing_violation: false,
            access_denied: false,
            dry_run: true,
            message: format!(
                "[演练模式] 将执行提权文件操作 {:?}：{}",
                mode,
                src_norm.as_str()
            ),
        });
    }

    let op_res: Result<bool, QuarantineError> = match mode {
        crate::ipc::IpcFileOpMode::MoveToQuarantine => {
            let dst = dst_norm.as_ref().ok_or_else(|| {
                crate::ipc::IpcError::InvalidArgument("MoveToQuarantine 缺少目标路径".to_owned())
            })?;
            let snap = tx::capture_fs_metadata(src_norm.as_path()).map_err(|e| {
                crate::ipc::IpcError::Win32 {
                    context: "capture_fs_metadata",
                    code: 5,
                    message: e.to_string(),
                }
            })?;
            if tx::is_same_volume(src_norm.as_path(), dst.as_path()) {
                tx::move_same_volume(src_norm.as_path(), dst.as_path()).map(|()| false)
            } else {
                tx::copy_verify_and_delete_source(src_norm.as_path(), dst.as_path(), &snap)
                    .map(|()| true)
            }
        }
        crate::ipc::IpcFileOpMode::RestoreFromQuarantine { overwrite } => {
            let dst = dst_norm.as_ref().ok_or_else(|| {
                crate::ipc::IpcError::InvalidArgument(
                    "RestoreFromQuarantine 缺少目标还原路径".to_owned(),
                )
            })?;
            let dummy_item = tx::QuarantinedItem {
                id: "worker_restore".to_owned(),
                kind: crate::model::LeftoverKind::Dir,
                location: crate::model::LeftoverLocation::Path(dst.to_path_buf()),
                quarantine_path: Some(src_norm.to_path_buf()),
                external_quarantine: false,
                reg_backup: None,
                size_bytes: bytes,
                original_metadata: tx::capture_fs_metadata(src_norm.as_path()).ok(),
                status: tx::ItemExecStatus::Done,
                error_message: None,
                pending_reboot: false,
                used_elevation: true,
                confidence: crate::model::Confidence::High,
                data_nature: crate::model::DataNature::ProgramResidue,
                evidence: Vec::new(),
            };
            let policy = if overwrite {
                ConflictPolicy::Overwrite
            } else {
                ConflictPolicy::Skip
            };
            match tx::restore_fs_item(&dummy_item, policy, false, None) {
                Ok(tx::FsRestoreOutcome::Restored {
                    used_cross_volume_copy,
                }) => Ok(used_cross_volume_copy),
                Ok(tx::FsRestoreOutcome::Skipped { reason }) => {
                    return Ok(crate::ipc::Response::QuarantineMoveOrDeleteResult {
                        succeeded: false,
                        bytes_affected: 0,
                        used_cross_volume_copy: false,
                        sharing_violation: false,
                        access_denied: false,
                        dry_run: false,
                        message: reason,
                    });
                }
                Ok(tx::FsRestoreOutcome::Conflict { detail, .. }) => {
                    return Ok(crate::ipc::Response::QuarantineMoveOrDeleteResult {
                        succeeded: false,
                        bytes_affected: 0,
                        used_cross_volume_copy: false,
                        sharing_violation: false,
                        access_denied: false,
                        dry_run: false,
                        message: detail,
                    });
                }
                Err(e) => Err(e),
            }
        }
        crate::ipc::IpcFileOpMode::PermanentDelete => {
            tx::delete_path_recursive(src_norm.as_path()).map(|()| false)
        }
        crate::ipc::IpcFileOpMode::Shred => {
            tx::shred_path_recursive(src_norm.as_path()).map(|()| false)
        }
    };

    match op_res {
        Ok(used_cross) => Ok(crate::ipc::Response::QuarantineMoveOrDeleteResult {
            succeeded: true,
            bytes_affected: bytes,
            used_cross_volume_copy: used_cross,
            sharing_violation: false,
            access_denied: false,
            dry_run: false,
            message: format!("提权文件操作完成：{}", src_norm.as_str()),
        }),
        Err(QuarantineError::SharingViolation { message, .. }) => {
            Ok(crate::ipc::Response::QuarantineMoveOrDeleteResult {
                succeeded: false,
                bytes_affected: 0,
                used_cross_volume_copy: false,
                sharing_violation: true,
                access_denied: false,
                dry_run: false,
                message,
            })
        }
        Err(QuarantineError::AccessDenied { message, .. }) => {
            Ok(crate::ipc::Response::QuarantineMoveOrDeleteResult {
                succeeded: false,
                bytes_affected: 0,
                used_cross_volume_copy: false,
                sharing_violation: false,
                access_denied: true,
                dry_run: false,
                message,
            })
        }
        Err(err) => Ok(crate::ipc::Response::QuarantineMoveOrDeleteResult {
            succeeded: false,
            bytes_affected: 0,
            used_cross_volume_copy: false,
            sharing_violation: false,
            access_denied: false,
            dry_run: false,
            message: err.to_string(),
        }),
    }
}

/// 供提权 Worker 处理 [`Request::DeleteService`](crate::ipc::Request::DeleteService)。
pub fn worker_exec_delete_service(
    service_name: &str,
    stop_timeout_ms: u64,
    dry_run: bool,
) -> Result<crate::ipc::Response, crate::ipc::IpcError> {
    let (clean_name, _) = crate::ipc::validate_service_mutation_allowed(service_name, true)?;
    if dry_run {
        let exists = crate::leftovers::services::check_service_exists(&clean_name).unwrap_or(false);
        return Ok(crate::ipc::Response::ServiceOpResult {
            succeeded: true,
            marked_for_reboot: false,
            message: format!("[演练模式] 将停止并删除服务 \"{clean_name}\"（当前存在={exists}）"),
        });
    }
    match crate::leftovers::services::stop_and_delete_service_local(&clean_name, stop_timeout_ms) {
        Ok(marked_for_reboot) => Ok(crate::ipc::Response::ServiceOpResult {
            succeeded: true,
            marked_for_reboot,
            message: if marked_for_reboot {
                format!("服务 \"{clean_name}\" 已停止并标记删除（需重启系统后彻底释放）")
            } else {
                format!("服务 \"{clean_name}\" 已停止并删除")
            },
        }),
        Err(err) => Ok(crate::ipc::Response::ServiceOpResult {
            succeeded: false,
            marked_for_reboot: false,
            message: err.to_string(),
        }),
    }
}

/// 供提权 Worker 处理 [`Request::BackupAndDeleteTask`](crate::ipc::Request::BackupAndDeleteTask)。
pub fn worker_exec_backup_and_delete_task(
    task_path: &str,
    dry_run: bool,
) -> Result<crate::ipc::Response, crate::ipc::IpcError> {
    let (norm_folder, norm_name) = crate::leftovers::tasks::split_task_path(task_path)
        .map_err(|e| crate::ipc::IpcError::InvalidArgument(e.to_string()))?;
    if crate::leftovers::tasks::is_protected_system_task_folder(&norm_folder) {
        return Err(crate::ipc::IpcError::ProtectedTarget(format!(
            "禁止删除受保护 Windows 系统计划任务：{task_path}"
        )));
    }
    let clean_task_path = if norm_folder == "\\" {
        format!("\\{norm_name}")
    } else {
        format!("{norm_folder}\\{norm_name}")
    };
    if dry_run {
        let exists =
            crate::leftovers::tasks::check_task_exists_local(&clean_task_path).unwrap_or(false);
        return Ok(crate::ipc::Response::TaskOpResult {
            succeeded: true,
            task_xml: None,
            message: format!(
                "[演练模式] 将备份并删除计划任务 {clean_task_path}（当前存在={exists}）"
            ),
        });
    }
    match crate::leftovers::tasks::backup_and_delete_task_local(&clean_task_path, true) {
        Ok(xml) => Ok(crate::ipc::Response::TaskOpResult {
            succeeded: true,
            task_xml: xml,
            message: format!("已备份并删除计划任务：{clean_task_path}"),
        }),
        Err(err) => Ok(crate::ipc::Response::TaskOpResult {
            succeeded: false,
            task_xml: None,
            message: err.to_string(),
        }),
    }
}

/// 供提权 Worker 处理 [`Request::RestoreTask`](crate::ipc::Request::RestoreTask)。
pub fn worker_exec_restore_task(
    task_path: &str,
    xml: &str,
    overwrite: bool,
    dry_run: bool,
) -> Result<crate::ipc::Response, crate::ipc::IpcError> {
    let (norm_folder, norm_name) = crate::leftovers::tasks::split_task_path(task_path)
        .map_err(|e| crate::ipc::IpcError::InvalidArgument(e.to_string()))?;
    if crate::leftovers::tasks::is_protected_system_task_folder(&norm_folder) {
        return Err(crate::ipc::IpcError::ProtectedTarget(format!(
            "禁止向受保护 Windows 系统计划任务目录写入或覆盖任务：{task_path}"
        )));
    }
    let clean_task_path = if norm_folder == "\\" {
        format!("\\{norm_name}")
    } else {
        format!("{norm_folder}\\{norm_name}")
    };
    let exists =
        crate::leftovers::tasks::check_task_exists_local(&clean_task_path).unwrap_or(false);
    if dry_run {
        return Ok(crate::ipc::Response::TaskOpResult {
            succeeded: true,
            task_xml: None,
            message: format!(
                "[演练模式] 将重新注册计划任务 {clean_task_path}（当前存在={exists}）"
            ),
        });
    }
    if exists && !overwrite {
        return Ok(crate::ipc::Response::TaskOpResult {
            succeeded: false,
            task_xml: None,
            message: format!("计划任务已存在且未授权覆盖：{clean_task_path}"),
        });
    }
    match crate::leftovers::tasks::restore_task_local(&clean_task_path, xml, overwrite) {
        Ok(()) => Ok(crate::ipc::Response::TaskOpResult {
            succeeded: true,
            task_xml: None,
            message: format!("已恢复计划任务：{clean_task_path}"),
        }),
        Err(err) => Ok(crate::ipc::Response::TaskOpResult {
            succeeded: false,
            task_xml: None,
            message: err.to_string(),
        }),
    }
}

/// 供提权 Worker 处理 [`Request::BackupAndDeleteFirewallRule`](crate::ipc::Request::BackupAndDeleteFirewallRule)。
pub fn worker_exec_backup_and_delete_firewall_rule(
    rule_name: &str,
    application_name: &str,
    direction: &str,
    protocol: Option<i32>,
    dry_run: bool,
) -> Result<crate::ipc::Response, crate::ipc::IpcError> {
    if rule_name.trim().is_empty() {
        return Err(crate::ipc::IpcError::InvalidArgument(
            "防火墙规则名称不能为空".to_owned(),
        ));
    }
    let app_clean = application_name.trim().trim_matches('"').trim();
    if app_clean.eq_ignore_ascii_case("system") {
        return Err(crate::ipc::IpcError::ProtectedTarget(format!(
            "禁止删除 System 防火墙规则：{rule_name}"
        )));
    }
    if !app_clean.is_empty() {
        let expanded = crate::uninstall::expand_env(app_clean);
        let blacklist = crate::safety::KnownFoldersBlacklist::capture_current();
        let whitelist = crate::safety::CoreWhitelist::new_builtin();
        if Path::new(&expanded).is_absolute()
            && let Err(err) = crate::safety::verify_path_against_guards(
                Path::new(&expanded),
                &blacklist,
                &whitelist,
            )
        {
            return Err(crate::ipc::IpcError::ProtectedTarget(format!(
                "禁止删除受保护系统组件对应的防火墙规则（{err}）：{rule_name}"
            )));
        }
    }
    if dry_run {
        let exists = crate::leftovers::firewall::check_firewall_rule_exists_local(rule_name)
            .unwrap_or(false);
        return Ok(crate::ipc::Response::FirewallOpResult {
            succeeded: true,
            snapshot_json: None,
            message: format!(
                "[演练模式] 将备份并删除防火墙规则 \"{rule_name}\"（当前存在={exists}）"
            ),
        });
    }
    match crate::leftovers::firewall::backup_and_delete_firewall_rule_local(
        rule_name,
        application_name,
        direction,
        protocol,
        true,
    ) {
        Ok(opt_snap) => {
            let snapshot_json = opt_snap.and_then(|s| serde_json::to_string(&s).ok());
            Ok(crate::ipc::Response::FirewallOpResult {
                succeeded: true,
                snapshot_json,
                message: format!("已备份并删除防火墙规则：{rule_name}"),
            })
        }
        Err(err) => Ok(crate::ipc::Response::FirewallOpResult {
            succeeded: false,
            snapshot_json: None,
            message: err.to_string(),
        }),
    }
}

/// 供提权 Worker 处理 [`Request::RestoreFirewallRule`](crate::ipc::Request::RestoreFirewallRule)。
pub fn worker_exec_restore_firewall_rule(
    snapshot_json: &str,
    overwrite: bool,
    dry_run: bool,
) -> Result<crate::ipc::Response, crate::ipc::IpcError> {
    let snap: crate::leftovers::firewall::FirewallRuleSnapshot =
        serde_json::from_str(snapshot_json)
            .map_err(|e| crate::ipc::IpcError::Deserialize(e.to_string()))?;
    if dry_run {
        let exists = crate::leftovers::firewall::check_firewall_rule_exists_local(&snap.name)
            .unwrap_or(false);
        return Ok(crate::ipc::Response::FirewallOpResult {
            succeeded: true,
            snapshot_json: None,
            message: format!(
                "[演练模式] 将还原防火墙规则 \"{}\"（当前存在={exists}）",
                snap.name
            ),
        });
    }
    match crate::leftovers::firewall::restore_firewall_rule_local(&snap, overwrite) {
        Ok(()) => Ok(crate::ipc::Response::FirewallOpResult {
            succeeded: true,
            snapshot_json: None,
            message: format!("已还原防火墙规则：{}", snap.name),
        }),
        Err(err) => Ok(crate::ipc::Response::FirewallOpResult {
            succeeded: false,
            snapshot_json: None,
            message: err.to_string(),
        }),
    }
}

/// 供提权 Worker 处理 [`Request::ModifyEnvPath`](crate::ipc::Request::ModifyEnvPath)。
#[allow(clippy::too_many_arguments)]
pub fn worker_exec_modify_env_path(
    user_ctx: &crate::ipc::UserContext,
    hive: crate::ipc::RegistryHive,
    key_path: &str,
    value_name: &str,
    remove_segment: Option<&str>,
    insert_segment: Option<(&str, usize)>,
    restore_raw: Option<(u32, &[u8])>,
    broadcast: bool,
    dry_run: bool,
) -> Result<crate::ipc::Response, crate::ipc::IpcError> {
    let norm_key = crate::ipc::validate_env_path_reg_target(hive, key_path, value_name)?;
    if hive == crate::ipc::RegistryHive::Hkcu {
        crate::ipc::pipe::validate_sid_str(&user_ctx.user_sid)?;
    }

    if dry_run {
        return Ok(crate::ipc::Response::EnvPathOpResult {
            succeeded: true,
            backup_reg_type: 0,
            backup_raw_bytes: Vec::new(),
            backup_value_name: value_name.to_owned(),
            removed_index: None,
            message: format!("[演练模式] 将更新环境变量 {hive:?}\\{norm_key}\\{value_name}"),
        });
    }

    if let Some(seg) = remove_segment {
        let cleaned = seg.trim().trim_matches('"').trim();
        if crate::safety::whitelist::is_protected_system_path_segment(cleaned) {
            return Err(crate::ipc::IpcError::ProtectedTarget(format!(
                "禁止从 PATH 中移除受保护系统核心路径段：{seg}"
            )));
        }
        let expanded = crate::uninstall::expand_env(cleaned);
        if Path::new(&expanded).is_absolute() {
            let blacklist = crate::safety::KnownFoldersBlacklist::from_user_context(user_ctx);
            let whitelist = crate::safety::CoreWhitelist::new_builtin();
            if let Err(err) = crate::safety::verify_path_against_guards(
                Path::new(&expanded),
                &blacklist,
                &whitelist,
            ) {
                return Err(crate::ipc::IpcError::ProtectedTarget(format!(
                    "禁止从 PATH 中移除系统核心路径（{err}）：{seg}"
                )));
            }
        }
        match crate::leftovers::env_path::remove_env_path_segment_local(
            user_ctx, hive, &norm_key, value_name, seg, broadcast,
        ) {
            Ok(Some(snap)) => Ok(crate::ipc::Response::EnvPathOpResult {
                succeeded: true,
                backup_reg_type: snap.original_reg_type,
                backup_raw_bytes: snap.original_raw_bytes,
                backup_value_name: snap.value_name,
                removed_index: Some(snap.removed_index),
                message: format!("已从 PATH 移除分段：{}", snap.removed_segment),
            }),
            Ok(None) => Ok(crate::ipc::Response::EnvPathOpResult {
                succeeded: true,
                backup_reg_type: 0,
                backup_raw_bytes: Vec::new(),
                backup_value_name: value_name.to_owned(),
                removed_index: None,
                message: "目标 PATH 分段或注册表值已不存在".to_owned(),
            }),
            Err(err) => Ok(crate::ipc::Response::EnvPathOpResult {
                succeeded: false,
                backup_reg_type: 0,
                backup_raw_bytes: Vec::new(),
                backup_value_name: value_name.to_owned(),
                removed_index: None,
                message: err.to_string(),
            }),
        }
    } else if let Some((seg, idx)) = insert_segment {
        let (orig_ty, orig_bytes) = restore_raw
            .map(|(ty, bytes)| (ty, bytes.to_vec()))
            .unwrap_or((2u32, Vec::new()));
        let snap = crate::leftovers::env_path::EnvPathBackupSnapshot {
            hive,
            key_path: norm_key,
            value_name: value_name.to_owned(),
            original_reg_type: orig_ty,
            original_raw_bytes: orig_bytes,
            removed_segment: seg.to_owned(),
            removed_index: idx,
        };
        match crate::leftovers::env_path::restore_env_path_segment_local(user_ctx, &snap, broadcast)
        {
            Ok(()) => Ok(crate::ipc::Response::EnvPathOpResult {
                succeeded: true,
                backup_reg_type: snap.original_reg_type,
                backup_raw_bytes: snap.original_raw_bytes,
                backup_value_name: snap.value_name,
                removed_index: Some(idx),
                message: format!("已无损还原 PATH 分段：{seg}"),
            }),
            Err(err) => Ok(crate::ipc::Response::EnvPathOpResult {
                succeeded: false,
                backup_reg_type: 0,
                backup_raw_bytes: Vec::new(),
                backup_value_name: value_name.to_owned(),
                removed_index: None,
                message: err.to_string(),
            }),
        }
    } else {
        Err(crate::ipc::IpcError::InvalidArgument(
            "ModifyEnvPath 必须指定 remove_segment 或 insert_segment".to_owned(),
        ))
    }
}

/// 供提权 Worker（仅 Debug 模式）创建或清理 `FastUninstallerTest_*` 管理员手工测试对象。
#[cfg(debug_assertions)]
pub fn worker_exec_debug_setup_test_objects(
    install_dir: &str,
    cleanup_only: bool,
) -> Result<crate::ipc::Response, crate::ipc::IpcError> {
    let dir = Path::new(install_dir);
    let rep = if cleanup_only {
        crate::leftovers::debug_fixtures::cleanup_debug_test_objects_local(Some(dir))
    } else {
        crate::leftovers::debug_fixtures::create_debug_test_objects_local(dir)
    }
    .map_err(|e| crate::ipc::IpcError::Win32 {
        context: "DebugSetupTestObjects",
        code: 0,
        message: e.to_string(),
    })?;
    Ok(crate::ipc::Response::DebugTestObjectsResult {
        created: rep.created,
        cleaned: rep.cleaned,
        message: rep.message,
    })
}
