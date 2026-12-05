//! 文件占用安全解除与连带清理动作模块。
//!
//! # 核心安全防线（对应 PLAN.md 8.2）
//! 1. **硬编码系统关键进程禁区**（不可通过任何配置关闭）：
//!    `System` (PID 4)、`Registry`、`smss.exe`、`csrss.exe`、`wininit.exe`、`services.exe`、
//!    `lsass.exe`、`winlogon.exe`、`fontdrvhost.exe`、`dwm.exe` 以及所有不可打开的内核 PPL 受保护进程。
//!    在触碰任何进程句柄或终结进程 API 之前，必须先调用 [`ensure_process_action_allowed`] 同时核验
//!    `System32` 完整规范路径与进程名（既防伪装绕过，也防止误拦非 `System32` 目录的同名普通程序）。
//!    命中关键进程时直接拒绝 `close_handle` 与 `end_process`，仅允许登记重启后删除/重命名。
//! 2. **安全解除分级**：
//!    - [`close_handle`]：`DuplicateHandle(..., DUPLICATE_CLOSE_SOURCE)`（支持 Worker 提权与演练模式）；
//!    - [`end_process`]：优先 `RmShutdown` / `PostMessageW(WM_CLOSE)` 等待 3 秒，仅在调用方确认 `force_kill` 后执行 `TerminateProcess`；
//!    - [`delete_on_reboot`] / [`rename_on_reboot`]：`MoveFileExW(..., MOVEFILE_DELAY_UNTIL_REBOOT)`；
//!    - [`restart_explorer`]：通过 Restart Manager（`RmShutdown` + `RmRestart`）安全重启资源管理器并恢复已打开目录窗口；
//!    - [`unlock_then`]：解除占用后立刻执行隔离区删除 / 重命名 / 移动，压缩二次重锁时间窗；失败时明确建议改走重启后执行。

use std::fs;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{
    DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_ACCESS_DENIED,
    ERROR_INVALID_HANDLE, ERROR_INVALID_PARAMETER, ERROR_NOT_SAME_DEVICE, ERROR_SHARING_VIOLATION,
    HANDLE,
};
use windows::Win32::Storage::FileSystem::{
    FILE_TYPE_DISK, GetFileType, GetFinalPathNameByHandleW, MOVE_FILE_FLAGS, MOVEFILE_COPY_ALLOWED,
    MOVEFILE_DELAY_UNTIL_REBOOT, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    VOLUME_NAME_DOS,
};
use windows::Win32::System::RestartManager::{
    RM_UNIQUE_PROCESS, RmForceShutdown, RmRegisterResources, RmRestart, RmShutdown,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetProcessInformation, IsProcessCritical, OpenProcess, PROCESS_DUP_HANDLE,
    PROCESS_PROTECTION_LEVEL_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROTECTION_LEVEL_NONE,
    ProcessProtectionLevelInfo,
};
use windows::core::{BOOL, HSTRING, PCWSTR};

use crate::ipc::client::ElevatedClient;
use crate::ipc::protocol::{Request, Response};
use crate::ipc::{IpcError, OwnedHandle, validate_service_mutation_allowed};
use crate::model::InstalledApp;
use crate::quarantine::reg_hive::is_current_process_elevated;
use crate::quarantine::tx::{capture_fs_metadata, copy_verify_and_delete_source};
use crate::quarantine::{
    CleanupOptions, CleanupPlan, DeleteMode, QuarantineError, RebootDeleteOutcome, TxReport,
    execute_cleanup, schedule_delete_on_reboot_with_options,
};
use crate::safety::{
    CoreWhitelist, KnownFoldersBlacklist, approve_user_selected_unlock_target, normalize_path,
    ordinal_eq, ordinal_starts_with_components, resolve_final_target_path,
    verify_path_against_guards,
};

use super::rm::{
    Locker, LockerAppType, RmSession, UnlockError, is_critical_system_process,
    is_system_explorer_process, is_target_process_alive, query_handle_creation_time,
    query_process_exe_path, send_wm_close_to_pid, snapshot_process_exe_names,
    strip_verbatim_prefix, terminate_target_process, u64_to_filetime, wait_for_processes_exit,
    windows_root_dir_lower,
};

/// `end_process` 平滑关闭（`RmShutdown` / `WM_CLOSE`）等待超时（3 秒）。
pub const END_PROCESS_GRACEFUL_TIMEOUT: Duration = Duration::from_secs(3);

const EXPLORER_RESTART_WAIT_TIMEOUT: Duration = Duration::from_secs(2);

/// 通过系统关键进程与 PPL 保护校验的进程身份信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessSafetyInfo {
    /// 进程 PID
    pub pid: u32,
    /// 解析后的进程名称
    pub name: String,
    /// 解析后的进程完整路径（若可查询）
    pub exe_path: Option<String>,
    /// 进程创建时间（`FILETIME` 64 位整数，若可查询）
    pub creation_time: u64,
}

/// 关闭远程句柄操作结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloseHandleOutcome {
    /// 是否实际关闭了目标句柄
    pub closed: bool,
    /// 是否为演练模式
    pub dry_run: bool,
    /// 是否经由提权 Worker 执行
    pub via_worker: bool,
    /// 面向界面的简体中文结果说明
    pub message: String,
}

/// 结束进程操作结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndProcessOutcome {
    /// 目标进程当前是否已退出
    pub exited: bool,
    /// 是否通过 `RmShutdown` / `WM_CLOSE` 平滑退出
    pub closed_gracefully: bool,
    /// 是否通过 `TerminateProcess` 强制结束
    pub terminated_forcefully: bool,
    /// 是否因未响应平滑退出而需要用户确认强制结束
    pub needs_force_confirmation: bool,
    /// 是否为演练模式
    pub dry_run: bool,
    /// 是否经由提权 Worker 执行
    pub via_worker: bool,
    /// 面向界面的简体中文结果说明
    pub message: String,
}

/// 重启后重命名/移动操作结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebootRenameOutcome {
    /// 是否已实际登记 `PendingFileRenameOperations`
    pub scheduled: bool,
    /// 是否为演练模式
    pub dry_run: bool,
    /// 是否经由提权 Worker 执行
    pub via_worker: bool,
    /// 源路径
    pub from_path: PathBuf,
    /// 目标路径
    pub to_path: PathBuf,
    /// 面向界面的简体中文结果说明
    pub message: String,
}

/// 重启 Windows 资源管理器（`explorer.exe`）结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestartExplorerOutcome {
    /// 是否成功重启资源管理器
    pub restarted: bool,
    /// 参与重启的 `explorer.exe` PID 列表
    pub affected_pids: Vec<u32>,
    /// 是否为演练模式
    pub dry_run: bool,
    /// 面向界面的简体中文结果说明
    pub message: String,
}

/// `unlock_then` 指定要执行的解锁后连带文件动作。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PostUnlockAction {
    /// 解除占用后立刻执行删除（默认通过 `DeleteMode::Quarantine` 移入 P1-5 事务隔离区）。
    Delete {
        /// 删除模式（隔离区 / 回收站 / 永久删除 / 粉碎）
        mode: DeleteMode,
        /// 可选隔离区根目录覆盖（测试用于隔离临时目录）
        quarantine_root: Option<PathBuf>,
    },
    /// 解除占用后立刻执行重命名或移动到新路径。
    RenameOrMove {
        /// 新文件名或新目标完整路径
        destination: PathBuf,
        /// 若目标已存在是否允许覆盖
        replace_existing: bool,
    },
}

/// 待关闭的单条远程句柄定位信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandleCloseTarget {
    pub pid: u32,
    pub creation_time: u64,
    pub handle_value: u64,
    pub process_name: Option<String>,
    pub exe_path: Option<String>,
    /// 预期该句柄指向的文件或目录路径（关闭前先只读复核，防止 Handle Recycling 错杀其他句柄）。
    pub expected_path: Option<String>,
}

/// 待结束的单个进程定位信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessEndTarget {
    pub pid: u32,
    pub creation_time: u64,
    pub process_name: String,
    pub exe_path: Option<String>,
    pub app_type: LockerAppType,
    pub service_short_name: Option<String>,
}

/// `unlock_then` 复合请求参数。
#[derive(Debug, Clone)]
pub struct UnlockThenRequest {
    /// 需要删除、重命名或移动的目标文件/目录路径
    pub target_path: PathBuf,
    /// 解锁阶段需要关闭的句柄列表
    pub handles_to_close: Vec<HandleCloseTarget>,
    /// 解锁阶段需要结束的进程列表
    pub processes_to_end: Vec<ProcessEndTarget>,
    /// 若进程未响应平滑退出，是否允许强杀
    pub force_kill: bool,
    /// 解锁后立刻执行的目标动作
    pub action: PostUnlockAction,
    /// 是否为演练模式
    pub dry_run: bool,
}

/// `unlock_then` 复合操作结果。
#[derive(Debug, Clone)]
pub struct UnlockThenOutcome {
    /// 目标删除/重命名/移动是否最终成功
    pub succeeded: bool,
    /// 解锁阶段成功关闭的句柄数量
    pub handles_closed: usize,
    /// 解锁阶段成功退出的进程数量
    pub processes_ended: usize,
    /// 解锁阶段产生的错误或跳过提示
    pub unlock_errors: Vec<String>,
    /// 是否因仍被占用或拒访而建议用户改走「重启后删除 / 重命名」
    pub suggest_reboot: bool,
    /// 若执行了 P1-5 隔离区清理，附带事务报告
    pub quarantine_report: Option<TxReport>,
    /// 是否为演练模式
    pub dry_run: bool,
    /// 面向界面的简体中文总结果说明
    pub message: String,
}

/// 在触碰任何进程句柄或终止 API 之前，强制校验目标进程是否受系统关键进程 / PPL 保护。
///
/// 判定流程（硬编码不可绕过）：
/// 1. `pid == 0` / `pid == 4` 直接拒绝；
/// 2. `pid == current_pid` 直接拒绝；
/// 3. 若调用方提供了 `known_exe_path`，先做路径 + 名称判定（确认是否位于 `System32`）；
/// 4. 若对应实时进程仍在运行，仅申请 `PROCESS_QUERY_LIMITED_INFORMATION` 核验其真实映像路径、
///    ToolHelp32 进程名以及内核 PPL 保护级别（`ProcessProtectionLevelInfo`）：
///    - 若进程存在且连受限查询都返回 `ERROR_ACCESS_DENIED`，视为受保护进程直接拒绝；
///    - 既确保真实 `System32\csrss.exe` 等绝对不可触碰，又确保 `C:\Temp\csrss.exe` 等非系统路径同名进程不会被误拦。
pub fn ensure_process_action_allowed(
    pid: u32,
    known_name: Option<&str>,
    known_exe_path: Option<&str>,
) -> Result<ProcessSafetyInfo, UnlockError> {
    ensure_process_action_allowed_inner(pid, known_name, known_exe_path, false)
}

fn ensure_process_action_allowed_inner(
    pid: u32,
    known_name: Option<&str>,
    known_exe_path: Option<&str>,
    allow_elevation_fallback: bool,
) -> Result<ProcessSafetyInfo, UnlockError> {
    if pid == 0 || pid == 4 {
        return Err(UnlockError::CriticalSystemProcessProtected {
            pid,
            name: if pid == 4 {
                "System".to_owned()
            } else {
                "System Idle Process".to_owned()
            },
        });
    }

    if pid == std::process::id() {
        return Err(UnlockError::InvalidArgument(
            "禁止对当前卸载工具自身进程执行关闭句柄或结束进程操作".to_owned(),
        ));
    }

    let known_name_clean = known_name.map(str::trim).filter(|s| !s.is_empty());
    let known_path_clean = known_exe_path.map(str::trim).filter(|s| !s.is_empty());

    // 先检查已知上下文路径（防止调用方直接传入 System32\csrss.exe 模拟/缓存记录时触发底层句柄访问）。
    if let Some(path) = known_path_clean
        && is_critical_system_process(pid, known_name_clean.unwrap_or(path), Some(path))
    {
        return Err(UnlockError::CriticalSystemProcessProtected {
            pid,
            name: known_name_clean
                .unwrap_or_else(|| path.rsplit(['\\', '/']).next().unwrap_or(path))
                .to_owned(),
        });
    }

    // 再从实时系统状态复核（仅用受限只读查询，绝不先打开 DUP_HANDLE 或 TERMINATE）。
    let snap_names = snapshot_process_exe_names();
    let th_name = snap_names.get(&pid).map(String::as_str);

    // SAFETY: 仅申请 `PROCESS_QUERY_LIMITED_INFORMATION` 以查询真实路径、创建时间与 PPL 保护级别。
    let open_limited = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) };
    match open_limited {
        Ok(raw) => {
            let Some(handle) = OwnedHandle::from_raw(raw) else {
                return Err(UnlockError::Win32 {
                    context: "OpenProcess(QueryLimited)",
                    code: 0,
                    message: "返回无效受限进程句柄".to_owned(),
                });
            };
            let live_exe = query_process_exe_path(pid);
            let effective_exe = live_exe.as_deref().or(known_path_clean);
            let effective_name = effective_exe
                .and_then(|p| p.rsplit(['\\', '/']).next())
                .filter(|s| !s.is_empty())
                .or(th_name)
                .or(known_name_clean)
                .map(str::to_owned)
                .unwrap_or_else(|| format!("PID {pid}"));

            if is_critical_system_process(pid, &effective_name, effective_exe)
                || (effective_exe.is_none()
                    && th_name.is_some_and(|n| is_critical_system_process(pid, n, None)))
            {
                return Err(UnlockError::CriticalSystemProcessProtected {
                    pid,
                    name: effective_name,
                });
            }

            if is_handle_critical_process(&handle) {
                return Err(UnlockError::CriticalSystemProcessProtected {
                    pid,
                    name: effective_name,
                });
            }

            if is_handle_ppl_protected(&handle) {
                return Err(UnlockError::ProtectedProcess {
                    pid,
                    name: effective_name,
                    reason: "进程运行在 Windows PPL（Protected Process Light）受保护级别，严禁强杀或关闭句柄".to_owned(),
                });
            }

            let creation_time = query_handle_creation_time(&handle).unwrap_or(0);
            Ok(ProcessSafetyInfo {
                pid,
                name: effective_name,
                exe_path: effective_exe.map(str::to_owned),
                creation_time,
            })
        }
        Err(err) if err.code() == ERROR_ACCESS_DENIED.to_hresult() => {
            let effective_name = th_name
                .or(known_name_clean)
                .map(str::to_owned)
                .unwrap_or_else(|| format!("PID {pid}"));
            if is_critical_system_process(pid, &effective_name, known_path_clean) {
                return Err(UnlockError::CriticalSystemProcessProtected {
                    pid,
                    name: effective_name,
                });
            }
            if allow_elevation_fallback
                && !crate::quarantine::reg_hive::is_current_process_elevated()
            {
                return Err(UnlockError::ElevationRequired(format!(
                    "访问进程 {effective_name} (PID={pid}) 需要管理员权限"
                )));
            }
            Err(UnlockError::ProtectedProcess {
                pid,
                name: effective_name,
                reason: "进程受系统保护或权限不足（拒绝受限查询），禁止远程关闭句柄或结束进程"
                    .to_owned(),
            })
        }
        Err(err) if err.code() == ERROR_INVALID_PARAMETER.to_hresult() => {
            // 目标 PID 当前不在存活列表中（可能已退出，或为离线/单测传入的虚拟参数）。
            let effective_name = th_name
                .or(known_name_clean)
                .map(str::to_owned)
                .unwrap_or_else(|| format!("PID {pid}"));
            if is_critical_system_process(pid, &effective_name, known_path_clean) {
                return Err(UnlockError::CriticalSystemProcessProtected {
                    pid,
                    name: effective_name,
                });
            }
            Ok(ProcessSafetyInfo {
                pid,
                name: effective_name,
                exe_path: known_path_clean.map(str::to_owned),
                creation_time: 0,
            })
        }
        Err(err) => {
            let effective_name = th_name
                .or(known_name_clean)
                .map(str::to_owned)
                .unwrap_or_else(|| format!("PID {pid}"));
            if is_critical_system_process(pid, &effective_name, known_path_clean) {
                return Err(UnlockError::CriticalSystemProcessProtected {
                    pid,
                    name: effective_name,
                });
            }
            Err(UnlockError::from_win32_error(
                "OpenProcess(QueryLimited)",
                err,
            ))
        }
    }
}

fn is_handle_critical_process(proc_handle: &OwnedHandle) -> bool {
    let mut critical = BOOL(0);
    // SAFETY: `proc_handle` 持有 `PROCESS_QUERY_LIMITED_INFORMATION`，`critical` 指向有效栈变量。
    let ok = unsafe { IsProcessCritical(proc_handle.raw(), &raw mut critical) }.is_ok();
    ok && critical.as_bool()
}

fn is_handle_ppl_protected(proc_handle: &OwnedHandle) -> bool {
    let mut info = PROCESS_PROTECTION_LEVEL_INFORMATION {
        ProtectionLevel: PROTECTION_LEVEL_NONE,
    };
    // SAFETY: `proc_handle` 持有 `PROCESS_QUERY_LIMITED_INFORMATION`，`info` 结构体大小合法。
    let ok = unsafe {
        GetProcessInformation(
            proc_handle.raw(),
            ProcessProtectionLevelInfo,
            (&raw mut info).cast(),
            size_of::<PROCESS_PROTECTION_LEVEL_INFORMATION>() as u32,
        )
    }
    .is_ok();
    ok && info.ProtectionLevel != PROTECTION_LEVEL_NONE
}

/// 远程关闭指定进程持有的单个句柄（`DuplicateHandle(..., DUPLICATE_CLOSE_SOURCE)`）。
///
/// # 风险提示（必须在界面提示用户）
/// 强行从宿主进程地址空间关闭句柄会使其持有的内核句柄突然失效：若目标程序稍后继续使用该句柄
/// 读写数据，或新打开的句柄复用了同一句柄数值（Handle Recycling Race），可能导致目标程序状态错乱、
/// 未保存数据丢失甚至直接崩溃。常规第三方软件应优先选择平滑退出进程。
///
/// # 安全限制
/// 在触碰任何进程句柄前先调用 [`ensure_process_action_allowed`]；若为系统关键进程或 PPL 受保护进程，
/// 直接返回错误并严禁调用 `DuplicateHandle`。
pub fn close_handle(
    pid: u32,
    handle_value: u64,
    dry_run: bool,
    client: Option<&ElevatedClient>,
) -> Result<CloseHandleOutcome, UnlockError> {
    close_handle_with_hint(pid, handle_value, None, None, dry_run, client)
}

const EXPLORER_DIRECT_ACTION_BLOCKED_REASON: &str = "Windows 资源管理器（explorer.exe）不允许强关句柄或直接结束进程，请使用「重启资源管理器」安全恢复桌面外壳";
const HANDLE_PRECHECK_TIMEOUT: Duration = Duration::from_millis(150);

fn reject_if_system_explorer(safety: &ProcessSafetyInfo) -> Result<(), UnlockError> {
    if is_system_explorer_process(safety.pid, &safety.name, safety.exe_path.as_deref()) {
        return Err(UnlockError::ProtectedProcess {
            pid: safety.pid,
            name: safety.name.clone(),
            reason: EXPLORER_DIRECT_ACTION_BLOCKED_REASON.to_owned(),
        });
    }
    Ok(())
}

fn validate_handle_value(handle_value: u64) -> Result<usize, UnlockError> {
    if handle_value == 0 {
        return Err(UnlockError::InvalidArgument("句柄值不能为 0".to_owned()));
    }
    if handle_value >= 0x8000_0000 {
        return Err(UnlockError::InvalidArgument(format!(
            "拒绝关闭非法或内核/伪句柄值：0x{handle_value:X}"
        )));
    }
    usize::try_from(handle_value).map_err(|_| {
        UnlockError::InvalidArgument(format!("句柄值超出当前平台范围：{handle_value}"))
    })
}

fn query_disk_handle_path_with_timeout(probe: OwnedHandle) -> Option<String> {
    let (tx, rx) = std::sync::mpsc::sync_channel::<Option<String>>(1);
    let spawn_res = std::thread::Builder::new()
        .name("fu-handle-verify".to_owned())
        .spawn(move || {
            let mut buf = vec![0u16; 1024];
            // SAFETY: `probe` 为当前进程拥有的有效磁盘文件句柄，`buf` 为合法可写 UTF-16 缓冲区。
            let len = unsafe { GetFinalPathNameByHandleW(probe.raw(), &mut buf, VOLUME_NAME_DOS) };
            let path = if len > 0 && (len as usize) < buf.len() {
                let raw = String::from_utf16_lossy(&buf[..len as usize]);
                let clean = strip_verbatim_prefix(&raw);
                (!clean.is_empty()).then_some(clean)
            } else if (len as usize) >= buf.len() && (len as usize) <= 32_768 {
                let mut big = vec![0u16; len as usize + 1];
                // SAFETY: 扩容后再次查询完整路径。
                let len2 =
                    unsafe { GetFinalPathNameByHandleW(probe.raw(), &mut big, VOLUME_NAME_DOS) };
                if len2 > 0 && (len2 as usize) < big.len() {
                    let raw = String::from_utf16_lossy(&big[..len2 as usize]);
                    let clean = strip_verbatim_prefix(&raw);
                    (!clean.is_empty()).then_some(clean)
                } else {
                    None
                }
            } else {
                None
            };
            drop(probe);
            let _ = tx.send(path);
        });
    if spawn_res.is_err() {
        return None;
    }
    rx.recv_timeout(HANDLE_PRECHECK_TIMEOUT).ok().flatten()
}

fn handle_path_matches_expected(actual_raw: &str, expected_raw: &str) -> bool {
    let Ok(actual_norm) = normalize_path(Path::new(actual_raw)) else {
        return false;
    };
    let Ok(expected_norm) = normalize_path(Path::new(expected_raw)) else {
        return false;
    };
    if ordinal_eq(actual_norm.as_str(), expected_norm.as_str())
        || ordinal_starts_with_components(actual_norm.as_path(), expected_norm.as_path())
    {
        return true;
    }
    if let Some(expected_final) = resolve_final_target_path(&expected_norm) {
        return ordinal_eq(actual_norm.as_str(), expected_final.as_str())
            || ordinal_starts_with_components(actual_norm.as_path(), expected_final.as_path());
    }
    false
}

/// 附带已知进程名与路径提示的远程关闭句柄入口（便于先通过已知路径拒绝关键进程）。
pub fn close_handle_with_hint(
    pid: u32,
    handle_value: u64,
    known_name: Option<&str>,
    known_exe_path: Option<&str>,
    dry_run: bool,
    client: Option<&ElevatedClient>,
) -> Result<CloseHandleOutcome, UnlockError> {
    let target = HandleCloseTarget {
        pid,
        creation_time: 0,
        handle_value,
        process_name: known_name.map(str::to_owned),
        exe_path: known_exe_path.map(str::to_owned),
        expected_path: None,
    };
    close_handle_verified(&target, dry_run, client)
}

/// 携带进程创建时间与目标路径预检的远程关闭句柄入口（防 PID 复用与句柄复用错杀）。
pub fn close_handle_verified(
    target: &HandleCloseTarget,
    dry_run: bool,
    client: Option<&ElevatedClient>,
) -> Result<CloseHandleOutcome, UnlockError> {
    let _ = validate_handle_value(target.handle_value)?;

    let safety = match ensure_process_action_allowed_inner(
        target.pid,
        target.process_name.as_deref(),
        target.exe_path.as_deref(),
        client.is_some() && !dry_run,
    ) {
        Ok(info) => info,
        Err(UnlockError::ElevationRequired(_)) if !dry_run => {
            if let Some(c) = client {
                return close_handle_via_worker(
                    c,
                    target.pid,
                    target.creation_time,
                    target.handle_value,
                    target.expected_path.as_deref(),
                );
            }
            return Err(UnlockError::ElevationRequired(format!(
                "关闭 PID={} 的句柄 0x{:X} 需要管理员权限",
                target.pid, target.handle_value
            )));
        }
        Err(err) => return Err(err),
    };
    reject_if_system_explorer(&safety)?;

    if dry_run {
        return Ok(CloseHandleOutcome {
            closed: false,
            dry_run: true,
            via_worker: false,
            message: format!(
                "[演练模式] 将远程关闭 {} (PID={}) 的句柄 0x{:X}",
                safety.name, target.pid, target.handle_value
            ),
        });
    }

    let expected_ct = if target.creation_time != 0 {
        target.creation_time
    } else {
        safety.creation_time
    };
    match close_handle_local_verified(
        target.pid,
        expected_ct,
        target.handle_value,
        target.expected_path.as_deref(),
    ) {
        Ok(outcome) => Ok(outcome),
        Err(UnlockError::Win32 { code, .. }) if is_win32_access_denied(code) => {
            let Some(c) = client else {
                return Err(UnlockError::ElevationRequired(format!(
                    "关闭 {} (PID={}) 的句柄 0x{:X} 需要管理员权限",
                    safety.name, target.pid, target.handle_value
                )));
            };
            close_handle_via_worker(
                c,
                target.pid,
                expected_ct,
                target.handle_value,
                target.expected_path.as_deref(),
            )
        }
        Err(err) => Err(err),
    }
}

fn close_handle_via_worker(
    client: &ElevatedClient,
    pid: u32,
    creation_time: u64,
    handle_value: u64,
    expected_path: Option<&str>,
) -> Result<CloseHandleOutcome, UnlockError> {
    let resp = client
        .call(Request::UnlockCloseHandle {
            pid,
            creation_time,
            handle_value,
            expected_path: expected_path.map(str::to_owned),
            dry_run: false,
        })
        .map_err(map_ipc_err)?;
    match resp {
        Response::UnlockActionResult {
            succeeded: true,
            message,
            ..
        } => Ok(CloseHandleOutcome {
            closed: true,
            dry_run: false,
            via_worker: true,
            message,
        }),
        Response::UnlockActionResult {
            succeeded: false,
            message,
            ..
        } => Err(UnlockError::Win32 {
            context: "Worker UnlockCloseHandle",
            code: 0,
            message,
        }),
        other => Err(UnlockError::Win32 {
            context: "Worker UnlockCloseHandle",
            code: 0,
            message: format!("Worker 返回非预期关闭句柄响应：{other:?}"),
        }),
    }
}

/// 本地直接执行远程关闭句柄（需已通过 [`ensure_process_action_allowed`] 校验，或由 Worker 内部校验后调用）。
pub fn close_handle_local(pid: u32, handle_value: u64) -> Result<CloseHandleOutcome, UnlockError> {
    close_handle_local_verified(pid, 0, handle_value, None)
}

/// 本地直接执行带 PID 创建时间与磁盘句柄身份预检的远程关闭句柄。
pub fn close_handle_local_verified(
    pid: u32,
    expected_creation_time: u64,
    handle_value: u64,
    expected_path: Option<&str>,
) -> Result<CloseHandleOutcome, UnlockError> {
    let handle_usize = validate_handle_value(handle_value)?;
    let safety = ensure_process_action_allowed(pid, None, None)?;
    reject_if_system_explorer(&safety)?;

    // SAFETY: 目标已通过系统关键进程、IsProcessCritical、Explorer 与 PPL 校验，
    // 申请 `PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION` 以便复核创建时间并关闭句柄。
    let raw_proc = unsafe {
        OpenProcess(
            PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            pid,
        )
    }
    .map_err(|e| UnlockError::from_win32_error("OpenProcess(PROCESS_DUP_HANDLE)", e))?;
    let proc_handle = OwnedHandle::from_raw(raw_proc).ok_or_else(|| UnlockError::Win32 {
        context: "OpenProcess(PROCESS_DUP_HANDLE)",
        code: 0,
        message: "返回无效进程句柄".to_owned(),
    })?;

    if expected_creation_time != 0
        && let Some(actual_ct) = query_handle_creation_time(&proc_handle)
        && actual_ct != expected_creation_time
    {
        return Ok(CloseHandleOutcome {
            closed: true,
            dry_run: false,
            via_worker: false,
            message: format!(
                "进程 {} (PID={pid}) 已退出（PID 已被新进程复用），已跳过关闭句柄 0x{handle_value:X}",
                safety.name
            ),
        });
    }

    // 在触发不可逆的 `DUPLICATE_CLOSE_SOURCE` 之前，先只读复制一次核验句柄类型与目标路径，
    // 防止 Handle Recycling 竞态误关非磁盘句柄或其他业务文件句柄导致宿主进程崩溃或数据损坏。
    let mut probe_dup = HANDLE::default();
    // SAFETY: 仅使用 `DUPLICATE_SAME_ACCESS`（不含 `DUPLICATE_CLOSE_SOURCE`）做无副作用只读复制。
    let probe_res = unsafe {
        DuplicateHandle(
            proc_handle.raw(),
            HANDLE(handle_usize as *mut core::ffi::c_void),
            GetCurrentProcess(),
            &mut probe_dup,
            0,
            false,
            DUPLICATE_SAME_ACCESS,
        )
    };
    match probe_res {
        Ok(()) => {
            let Some(probe_guard) = OwnedHandle::from_raw(probe_dup) else {
                return Ok(CloseHandleOutcome {
                    closed: false,
                    dry_run: false,
                    via_worker: false,
                    message: format!(
                        "{} (PID={pid}) 的句柄 0x{handle_value:X} 校验副本无效，已安全跳过",
                        safety.name
                    ),
                });
            };
            // SAFETY: `probe_guard` 为有效本地句柄，`GetFileType` 不阻塞。
            let file_type = unsafe { GetFileType(probe_guard.raw()) };
            if file_type != FILE_TYPE_DISK {
                return Ok(CloseHandleOutcome {
                    closed: false,
                    dry_run: false,
                    via_worker: false,
                    message: format!(
                        "{} (PID={pid}) 的句柄 0x{handle_value:X} 已不再指向磁盘文件（疑似已被进程复用），已安全跳过",
                        safety.name
                    ),
                });
            }
            if let Some(exp) = expected_path.map(str::trim).filter(|s| !s.is_empty()) {
                let actual = query_disk_handle_path_with_timeout(probe_guard);
                let matched = actual
                    .as_deref()
                    .is_some_and(|act| handle_path_matches_expected(act, exp));
                if !matched {
                    return Ok(CloseHandleOutcome {
                        closed: false,
                        dry_run: false,
                        via_worker: false,
                        message: format!(
                            "{} (PID={pid}) 的句柄 0x{handle_value:X} 当前不再指向目标路径（疑似已复用），已安全跳过",
                            safety.name
                        ),
                    });
                }
            }
        }
        Err(err) if err.code() == ERROR_INVALID_HANDLE.to_hresult() => {
            return Ok(CloseHandleOutcome {
                closed: true,
                dry_run: false,
                via_worker: false,
                message: format!(
                    "{} (PID={pid}) 的句柄 0x{handle_value:X} 已自行释放或不再有效",
                    safety.name
                ),
            });
        }
        Err(err) => {
            return Err(UnlockError::from_win32_error(
                "DuplicateHandle(Precheck)",
                err,
            ));
        }
    }

    let mut local_dup = HANDLE::default();
    // SAFETY: `GetCurrentProcess` 返回伪句柄，`proc_handle` 具备 `PROCESS_DUP_HANDLE`，
    // `DUPLICATE_CLOSE_SOURCE` 会关闭源进程中的句柄并把本地副本交由 `OwnedHandle` 立即释放。
    let dup_res = unsafe {
        DuplicateHandle(
            proc_handle.raw(),
            HANDLE(handle_usize as *mut core::ffi::c_void),
            GetCurrentProcess(),
            &mut local_dup,
            0,
            false,
            DUPLICATE_CLOSE_SOURCE,
        )
    };
    let _dup_guard = OwnedHandle::from_raw(local_dup);

    match dup_res {
        Ok(()) => Ok(CloseHandleOutcome {
            closed: true,
            dry_run: false,
            via_worker: false,
            message: format!(
                "已关闭 {} (PID={pid}) 的句柄 0x{handle_value:X}",
                safety.name
            ),
        }),
        Err(err) if err.code() == ERROR_INVALID_HANDLE.to_hresult() => Ok(CloseHandleOutcome {
            closed: true,
            dry_run: false,
            via_worker: false,
            message: format!(
                "{} (PID={pid}) 的句柄 0x{handle_value:X} 已自行释放或不再有效",
                safety.name
            ),
        }),
        Err(err) => Err(UnlockError::from_win32_error(
            "DuplicateHandle(DUPLICATE_CLOSE_SOURCE)",
            err,
        )),
    }
}

/// 分级安全结束指定进程：先尝试 `RmShutdown` / `PostMessageW(WM_CLOSE)` 并等待 3 秒；
/// 仅当 `force_kill == true` 时在确认后执行 `TerminateProcess`。
pub fn end_process(
    target: &ProcessEndTarget,
    force_kill: bool,
    dry_run: bool,
    client: Option<&ElevatedClient>,
) -> Result<EndProcessOutcome, UnlockError> {
    if let Some(svc) = target
        .service_short_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && let Err(err) = validate_service_mutation_allowed(svc, false)
    {
        return Err(UnlockError::ProtectedProcess {
            pid: target.pid,
            name: target.process_name.clone(),
            reason: format!("受保护系统服务（{svc}）禁止停止或终止：{err}"),
        });
    }

    let safety = match ensure_process_action_allowed_inner(
        target.pid,
        Some(&target.process_name),
        target.exe_path.as_deref(),
        client.is_some() && !dry_run,
    ) {
        Ok(info) => info,
        Err(UnlockError::ElevationRequired(_)) if !dry_run => {
            if let Some(c) = client {
                return end_process_via_worker(
                    c,
                    target.pid,
                    target.creation_time,
                    target.app_type,
                    target.service_short_name.as_deref(),
                    force_kill,
                );
            }
            return Err(UnlockError::ElevationRequired(format!(
                "结束进程 {} (PID={}) 需要管理员权限",
                target.process_name, target.pid
            )));
        }
        Err(err) => return Err(err),
    };
    reject_if_system_explorer(&safety)?;
    let creation_time = if target.creation_time != 0 {
        target.creation_time
    } else {
        safety.creation_time
    };

    if dry_run {
        return Ok(EndProcessOutcome {
            exited: false,
            closed_gracefully: false,
            terminated_forcefully: false,
            needs_force_confirmation: false,
            dry_run: true,
            via_worker: false,
            message: format!(
                "[演练模式] 将平滑关闭进程 {} (PID={})（等待 3 秒，force_kill={force_kill}）",
                safety.name, target.pid
            ),
        });
    }

    if !is_target_process_alive(target.pid, creation_time) {
        return Ok(EndProcessOutcome {
            exited: true,
            closed_gracefully: true,
            terminated_forcefully: false,
            needs_force_confirmation: false,
            dry_run: false,
            via_worker: false,
            message: format!("进程 {} (PID={}) 已退出", safety.name, target.pid),
        });
    }

    // 1) 若为 GUI 窗口、Explorer 或服务，优先尝试 Restart Manager RmShutdown；
    //    跳过 Console/Unknown 以免波及共享控制台宿主。
    if matches!(
        target.app_type,
        LockerAppType::MainWindow
            | LockerAppType::OtherWindow
            | LockerAppType::Explorer
            | LockerAppType::Service
    ) && let Ok(session) = RmSession::start()
    {
        if let Some(svc) = &target.service_short_name {
            let svc_h = HSTRING::from(svc.as_str());
            let ptrs = [PCWSTR(svc_h.as_ptr())];
            // SAFETY: `session.handle` 与 `ptrs` 均有效。
            if unsafe { RmRegisterResources(session.handle, None, None, Some(&ptrs)) }
                == windows::Win32::Foundation::ERROR_SUCCESS
            {
                // SAFETY: 不传 `RmForceShutdown`，优先平滑通知服务/程序退出。
                let _ = unsafe { RmShutdown(session.handle, 0, None) };
            }
        } else if creation_time != 0 {
            let apps = [RM_UNIQUE_PROCESS {
                dwProcessId: target.pid,
                ProcessStartTime: u64_to_filetime(creation_time),
            }];
            // SAFETY: `session.handle` 与 `apps` 均有效。
            if unsafe { RmRegisterResources(session.handle, None, Some(&apps), None) }
                == windows::Win32::Foundation::ERROR_SUCCESS
            {
                // SAFETY: 平滑通知关闭。
                let _ = unsafe { RmShutdown(session.handle, 0, None) };
            }
        }
    }

    if !is_target_process_alive(target.pid, creation_time) {
        return Ok(EndProcessOutcome {
            exited: true,
            closed_gracefully: true,
            terminated_forcefully: false,
            needs_force_confirmation: false,
            dry_run: false,
            via_worker: false,
            message: format!(
                "已通过 Restart Manager 平滑关闭 {} (PID={})",
                safety.name, target.pid
            ),
        });
    }

    // 2) 向目标进程顶层窗口发送 `WM_CLOSE` 并等待最多 3 秒。
    let dummy_locker = Locker {
        pid: target.pid,
        creation_time,
        name: safety.name.clone(),
        exe_path: safety.exe_path.clone(),
        app_type: target.app_type,
        service_short_name: target.service_short_name.clone(),
        is_critical_system: false,
    };
    if send_wm_close_to_pid(target.pid) {
        wait_for_processes_exit(&[&dummy_locker], END_PROCESS_GRACEFUL_TIMEOUT);
    }

    if !is_target_process_alive(target.pid, creation_time) {
        return Ok(EndProcessOutcome {
            exited: true,
            closed_gracefully: true,
            terminated_forcefully: false,
            needs_force_confirmation: false,
            dry_run: false,
            via_worker: false,
            message: format!("进程 {} (PID={}) 已响应关闭并退出", safety.name, target.pid),
        });
    }

    if !force_kill {
        return Ok(EndProcessOutcome {
            exited: false,
            closed_gracefully: false,
            terminated_forcefully: false,
            needs_force_confirmation: true,
            dry_run: false,
            via_worker: false,
            message: format!(
                "进程 {} (PID={}) 未在 3 秒内响应平滑退出，请确认是否强制终止（TerminateProcess）",
                safety.name, target.pid
            ),
        });
    }

    // 3) 用户已确认强杀：最后一次复核关键进程保护后执行 `TerminateProcess`。
    let _ =
        ensure_process_action_allowed(target.pid, Some(&safety.name), safety.exe_path.as_deref())?;

    match terminate_target_process(target.pid, creation_time) {
        Ok(()) => Ok(EndProcessOutcome {
            exited: true,
            closed_gracefully: false,
            terminated_forcefully: true,
            needs_force_confirmation: false,
            dry_run: false,
            via_worker: false,
            message: format!("已强制结束进程 {} (PID={})", safety.name, target.pid),
        }),
        Err(UnlockError::Win32 { code, .. }) if is_win32_access_denied(code) => {
            let Some(c) = client else {
                return Err(UnlockError::ElevationRequired(format!(
                    "强制结束进程 {} (PID={}) 需要管理员权限",
                    safety.name, target.pid
                )));
            };
            end_process_via_worker(
                c,
                target.pid,
                creation_time,
                target.app_type,
                target.service_short_name.as_deref(),
                true,
            )
        }
        Err(err) => Err(err),
    }
}

fn end_process_via_worker(
    client: &ElevatedClient,
    pid: u32,
    creation_time: u64,
    app_type: LockerAppType,
    service_short_name: Option<&str>,
    force_kill: bool,
) -> Result<EndProcessOutcome, UnlockError> {
    let resp = client
        .call(Request::UnlockEndProcess {
            pid,
            creation_time,
            app_type,
            service_short_name: service_short_name.map(str::to_owned),
            force_kill,
            dry_run: false,
        })
        .map_err(map_ipc_err)?;
    match resp {
        Response::UnlockEndProcessResult {
            exited,
            closed_gracefully,
            terminated_forcefully,
            needs_force_confirmation,
            message,
            ..
        } => Ok(EndProcessOutcome {
            exited,
            closed_gracefully,
            terminated_forcefully,
            needs_force_confirmation,
            dry_run: false,
            via_worker: true,
            message,
        }),
        other => Err(UnlockError::Win32 {
            context: "Worker UnlockEndProcess",
            code: 0,
            message: format!("Worker 返回非预期结束进程响应：{other:?}"),
        }),
    }
}

/// 登记系统重启后自动删除（`MoveFileExW(..., MOVEFILE_DELAY_UNTIL_REBOOT)`，支持 Worker 提权）。
pub fn delete_on_reboot(
    path: &Path,
    dry_run: bool,
    client: Option<&ElevatedClient>,
) -> Result<RebootDeleteOutcome, UnlockError> {
    Ok(schedule_delete_on_reboot_with_options(
        path, dry_run, client,
    )?)
}

/// 登记系统重启后自动重命名或移动（`MoveFileExW(..., MOVEFILE_DELAY_UNTIL_REBOOT)`，支持 Worker 提权）。
pub fn rename_on_reboot(
    from: &Path,
    to: &Path,
    replace_existing: bool,
    dry_run: bool,
    client: Option<&ElevatedClient>,
) -> Result<RebootRenameOutcome, UnlockError> {
    let from_norm = normalize_path(from)?;
    let to_norm = normalize_path(to)?;
    let blacklist = KnownFoldersBlacklist::capture_current();
    let whitelist = CoreWhitelist::new_builtin();
    verify_path_against_guards(from_norm.as_path(), &blacklist, &whitelist)?;
    verify_path_against_guards(to_norm.as_path(), &blacklist, &whitelist)?;

    if dry_run {
        return Ok(RebootRenameOutcome {
            scheduled: false,
            dry_run: true,
            via_worker: false,
            from_path: from_norm.to_path_buf(),
            to_path: to_norm.to_path_buf(),
            message: format!(
                "[演练模式] 将登记重启后移动/重命名：{} -> {}",
                from_norm.as_str(),
                to_norm.as_str()
            ),
        });
    }

    match rename_on_reboot_local(from_norm.as_path(), to_norm.as_path(), replace_existing) {
        Ok(()) => Ok(RebootRenameOutcome {
            scheduled: true,
            dry_run: false,
            via_worker: false,
            from_path: from_norm.to_path_buf(),
            to_path: to_norm.to_path_buf(),
            message: format!(
                "已登记重启后重命名/移动：{} -> {}",
                from_norm.as_str(),
                to_norm.as_str()
            ),
        }),
        Err(UnlockError::Win32 { code, .. }) if is_win32_access_denied(code) => {
            let Some(c) = client else {
                return Err(UnlockError::ElevationRequired(format!(
                    "登记重启后重命名 {} 需要管理员权限",
                    from_norm.as_str()
                )));
            };
            let resp = c
                .call(Request::UnlockRenameOnReboot {
                    from_path: from_norm.as_str().to_owned(),
                    to_path: to_norm.as_str().to_owned(),
                    replace_existing,
                    dry_run: false,
                })
                .map_err(map_ipc_err)?;
            match resp {
                Response::UnlockActionResult {
                    succeeded: true,
                    message,
                    ..
                } => Ok(RebootRenameOutcome {
                    scheduled: true,
                    dry_run: false,
                    via_worker: true,
                    from_path: from_norm.to_path_buf(),
                    to_path: to_norm.to_path_buf(),
                    message,
                }),
                Response::UnlockActionResult {
                    succeeded: false,
                    message,
                    ..
                } => Err(UnlockError::Win32 {
                    context: "Worker UnlockRenameOnReboot",
                    code: 5,
                    message,
                }),
                other => Err(UnlockError::Win32 {
                    context: "Worker UnlockRenameOnReboot",
                    code: 0,
                    message: format!("Worker 返回非预期重启重命名响应：{other:?}"),
                }),
            }
        }
        Err(err) => Err(err),
    }
}

pub(crate) fn rename_on_reboot_local(
    from: &Path,
    to: &Path,
    replace_existing: bool,
) -> Result<(), UnlockError> {
    let from_h = HSTRING::from(from.as_os_str());
    let to_h = HSTRING::from(to.as_os_str());
    let mut flags = MOVEFILE_DELAY_UNTIL_REBOOT;
    if replace_existing {
        flags |= MOVEFILE_REPLACE_EXISTING;
    }
    // SAFETY: `from_h` 与 `to_h` 为有效的以 `\0` 结尾宽路径字符串，由操作系统登记 `PendingFileRenameOperations`。
    unsafe { MoveFileExW(&from_h, &to_h, flags) }
        .map_err(|e| UnlockError::from_win32_error("MoveFileExW(MOVEFILE_DELAY_UNTIL_REBOOT)", e))
}

/// 通过 Restart Manager 安全关闭并拉起 Windows 资源管理器（`explorer.exe`），尽量恢复已打开目录窗口。
pub fn restart_explorer(dry_run: bool) -> Result<RestartExplorerOutcome, UnlockError> {
    let explorers = find_running_explorer_processes();
    let pids: Vec<u32> = explorers.iter().map(|e| e.dwProcessId).collect();

    if dry_run {
        return Ok(RestartExplorerOutcome {
            restarted: false,
            affected_pids: pids.clone(),
            dry_run: true,
            message: format!(
                "[演练模式] 将通过 Restart Manager 重启资源管理器（当前运行实例 PIDs={pids:?}）"
            ),
        });
    }

    if is_current_process_elevated() {
        return Err(UnlockError::ProtectedProcess {
            pid: 0,
            name: "explorer.exe".to_owned(),
            reason: "当前进程处于管理员提权状态，禁止直接重启资源管理器以免拉起高权限桌面外壳；请在普通权限桌面进程中执行或通过任务管理器重启".to_owned(),
        });
    }

    if explorers.is_empty() {
        launch_explorer_fallback()?;
        return Ok(RestartExplorerOutcome {
            restarted: true,
            affected_pids: Vec::new(),
            dry_run: false,
            message: "未检测到运行中的资源管理器，已直接重新启动 explorer.exe".to_owned(),
        });
    }

    let session = RmSession::start()?;
    // SAFETY: `session.handle` 与 `explorers` 均有效。
    let reg_err = unsafe { RmRegisterResources(session.handle, None, Some(&explorers), None) };
    if reg_err != windows::Win32::Foundation::ERROR_SUCCESS {
        return Err(UnlockError::from_rm_error(
            "RmRegisterResources(Explorer)",
            reg_err,
        ));
    }

    // SAFETY: 先尝试平滑通知 Restart Manager 关闭 Explorer 以便保存打开的目录窗口状态。
    let mut shut_err = unsafe { RmShutdown(session.handle, 0, None) };
    if shut_err != windows::Win32::Foundation::ERROR_SUCCESS {
        // SAFETY: 若平滑关闭未完成，使用 `RmForceShutdown` 结束卡死的外壳实例，随后立即调用 `RmRestart`。
        shut_err = unsafe { RmShutdown(session.handle, RmForceShutdown.0 as u32, None) };
    }
    if shut_err != windows::Win32::Foundation::ERROR_SUCCESS {
        return Err(UnlockError::from_rm_error("RmShutdown(Explorer)", shut_err));
    }

    // SAFETY: `session.handle` 已完成 `RmShutdown`，调用 `RmRestart` 重建桌面外壳与文件夹窗口。
    let restart_err = unsafe { RmRestart(session.handle, Some(0), None) };

    let deadline = Instant::now() + EXPLORER_RESTART_WAIT_TIMEOUT;
    while Instant::now() < deadline {
        if !find_running_explorer_processes().is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(80));
    }

    if find_running_explorer_processes().is_empty() {
        launch_explorer_fallback()?;
    }

    if restart_err != windows::Win32::Foundation::ERROR_SUCCESS {
        return Ok(RestartExplorerOutcome {
            restarted: true,
            affected_pids: pids,
            dry_run: false,
            message: format!(
                "已重启资源管理器（RmRestart 返回码 {}，已通过兜底拉起 explorer.exe）",
                restart_err.0
            ),
        });
    }

    Ok(RestartExplorerOutcome {
        restarted: true,
        affected_pids: pids,
        dry_run: false,
        message: "已通过 Restart Manager 安全重启资源管理器并恢复外壳状态".to_owned(),
    })
}

fn find_running_explorer_processes() -> Vec<RM_UNIQUE_PROCESS> {
    let expected_explorer_path = format!(r"{}\explorer.exe", windows_root_dir_lower());
    let snap = snapshot_process_exe_names();
    let mut out = Vec::new();
    for (pid, name) in snap {
        if !name.eq_ignore_ascii_case("explorer.exe") {
            continue;
        }
        if let Some(exe) = query_process_exe_path(pid)
            && exe
                .replace('/', "\\")
                .eq_ignore_ascii_case(&expected_explorer_path)
            && let Some(ct) = super::rm::query_process_creation_time(pid)
        {
            out.push(RM_UNIQUE_PROCESS {
                dwProcessId: pid,
                ProcessStartTime: u64_to_filetime(ct),
            });
        }
    }
    out
}

fn launch_explorer_fallback() -> Result<(), UnlockError> {
    let explorer_exe = format!(r"{}\explorer.exe", windows_root_dir_lower());
    Command::new(explorer_exe).spawn()?;
    Ok(())
}

/// 解除占用后立刻执行删除（默认移入 P1-5 隔离区）、重命名或移动，以最大程度缩短二次占用窗口。
pub fn unlock_then(
    request: &UnlockThenRequest,
    client: Option<&ElevatedClient>,
) -> Result<UnlockThenOutcome, UnlockError> {
    unlock_then_with_blacklist(request, client, None)
}

/// 支持注入自定义目录黑名单的 [`unlock_then`] 内部可测版本（生产环境传 `None` 使用系统黑名单）。
pub fn unlock_then_with_blacklist(
    request: &UnlockThenRequest,
    client: Option<&ElevatedClient>,
    blacklist_override: Option<&KnownFoldersBlacklist>,
) -> Result<UnlockThenOutcome, UnlockError> {
    let target_norm = normalize_path(&request.target_path)?;
    let default_bl;
    let blacklist = match blacklist_override {
        Some(b) => b,
        None => {
            default_bl = KnownFoldersBlacklist::capture_current();
            &default_bl
        }
    };

    let whitelist = CoreWhitelist::new_builtin();
    verify_path_against_guards(target_norm.as_path(), blacklist, &whitelist)?;

    if let PostUnlockAction::RenameOrMove { destination, .. } = &request.action {
        let dest_norm = normalize_path(destination)?;
        verify_path_against_guards(dest_norm.as_path(), blacklist, &whitelist)?;
    }

    // 动作开始前，先对所有拟解除的句柄/进程执行系统关键进程与 PPL 校验。
    let allow_elev = client.is_some() && !request.dry_run;
    for h in &request.handles_to_close {
        match ensure_process_action_allowed_inner(
            h.pid,
            h.process_name.as_deref(),
            h.exe_path.as_deref(),
            allow_elev,
        ) {
            Ok(_) => {}
            Err(UnlockError::ElevationRequired(_)) if allow_elev => {}
            Err(err) => return Err(err),
        }
    }
    for p in &request.processes_to_end {
        match ensure_process_action_allowed_inner(
            p.pid,
            Some(&p.process_name),
            p.exe_path.as_deref(),
            allow_elev,
        ) {
            Ok(_) => {}
            Err(UnlockError::ElevationRequired(_)) if allow_elev => {}
            Err(err) => return Err(err),
        }
    }

    if request.dry_run {
        let action_desc = match &request.action {
            PostUnlockAction::Delete { mode, .. } => {
                format!("删除（模式={}）", mode.label())
            }
            PostUnlockAction::RenameOrMove { destination, .. } => {
                format!("重命名/移动至 {}", destination.display())
            }
        };
        return Ok(UnlockThenOutcome {
            succeeded: false,
            handles_closed: 0,
            processes_ended: 0,
            unlock_errors: Vec::new(),
            suggest_reboot: false,
            quarantine_report: None,
            dry_run: true,
            message: format!(
                "[演练模式] 将关闭 {} 个句柄、结束 {} 个进程后立刻执行{}：{}",
                request.handles_to_close.len(),
                request.processes_to_end.len(),
                action_desc,
                target_norm.as_str()
            ),
        });
    }

    // 1) 集中解除占用的同时尽可能紧凑衔接文件动作
    let mut handles_closed = 0usize;
    let mut processes_ended = 0usize;
    let mut unlock_errors = Vec::new();

    for h in &request.handles_to_close {
        match close_handle_verified(h, false, client) {
            Ok(res) if res.closed => handles_closed += 1,
            Ok(res) => unlock_errors.push(res.message),
            Err(err) => unlock_errors.push(err.to_string()),
        }
    }

    for p in &request.processes_to_end {
        match end_process(p, request.force_kill, false, client) {
            Ok(res) if res.exited => processes_ended += 1,
            Ok(res) => unlock_errors.push(res.message),
            Err(err) => unlock_errors.push(err.to_string()),
        }
    }

    // 2) 解除后立刻执行目标文件操作（不引入多余延迟，压缩二次抢锁窗口）
    match &request.action {
        PostUnlockAction::Delete {
            mode,
            quarantine_root,
        } => execute_post_unlock_delete(
            target_norm.as_path(),
            *mode,
            quarantine_root.as_deref(),
            handles_closed,
            processes_ended,
            unlock_errors,
            client,
        ),
        PostUnlockAction::RenameOrMove {
            destination,
            replace_existing,
        } => {
            let dest_norm = normalize_path(destination)?;
            execute_post_unlock_rename_or_move(
                target_norm.as_path(),
                dest_norm.as_path(),
                *replace_existing,
                handles_closed,
                processes_ended,
                unlock_errors,
                client,
            )
        }
    }
}

fn execute_post_unlock_delete(
    target_path: &Path,
    mode: DeleteMode,
    quarantine_root: Option<&Path>,
    handles_closed: usize,
    processes_ended: usize,
    unlock_errors: Vec<String>,
    client: Option<&ElevatedClient>,
) -> Result<UnlockThenOutcome, UnlockError> {
    if !target_path.exists() && fs::symlink_metadata(target_path).is_err() {
        return Ok(UnlockThenOutcome {
            succeeded: true,
            handles_closed,
            processes_ended,
            unlock_errors,
            suggest_reboot: false,
            quarantine_report: None,
            dry_run: false,
            message: format!(
                "目标已不存在（可能随进程退出已释放）：{}",
                target_path.display()
            ),
        });
    }

    let is_dir = fs::symlink_metadata(target_path)
        .map(|m| m.is_dir())
        .unwrap_or(false);
    let size_bytes = if is_dir {
        0
    } else {
        fs::metadata(target_path).map(|m| m.len()).unwrap_or(0)
    };

    // 由安全引擎内部受控函数强制执行路径规范化、KnownFoldersBlacklist 与 CoreWhitelist 校验后再颁发许可。
    let approved = approve_user_selected_unlock_target(target_path, is_dir, size_bytes)?;
    let app_name = target_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "文件解锁清理".to_owned());
    let pseudo_app = InstalledApp {
        key_name: format!("FastUnlock_{app_name}"),
        name: format!("解除占用清理：{app_name}"),
        ..Default::default()
    };

    let report = execute_cleanup(
        CleanupPlan::from_approved(pseudo_app, vec![approved]),
        &CleanupOptions {
            quarantine_root: quarantine_root.map(Path::to_path_buf),
            delete_mode: mode,
            ..Default::default()
        },
        client,
    )?;

    if report.failed_count == 0 {
        let mode_hint = if mode == DeleteMode::Quarantine {
            format!(
                "已移入事务隔离区（事务 {}，可在撤销中心还原）",
                report.manifest.tx_id
            )
        } else {
            format!("已完成{}清理", mode.label())
        };
        Ok(UnlockThenOutcome {
            succeeded: true,
            handles_closed,
            processes_ended,
            unlock_errors,
            suggest_reboot: false,
            quarantine_report: Some(report),
            dry_run: false,
            message: format!(
                "解锁后清理成功（关闭句柄 {handles_closed}、结束进程 {processes_ended}），{mode_hint}"
            ),
        })
    } else {
        let err_detail = report
            .manifest
            .items
            .first()
            .and_then(|i| i.error_message.clone())
            .unwrap_or_else(|| "目标仍被进程占用或访问被拒绝".to_owned());
        Ok(UnlockThenOutcome {
            succeeded: false,
            handles_closed,
            processes_ended,
            unlock_errors,
            suggest_reboot: true,
            quarantine_report: Some(report),
            dry_run: false,
            message: format!(
                "已尝试解除占用（关闭句柄 {handles_closed}、结束进程 {processes_ended}），但删除仍然失败（{err_detail}）。可能已被守护进程重新锁定或由内核/系统进程持有，建议改用「重启后删除」。"
            ),
        })
    }
}

fn execute_post_unlock_rename_or_move(
    from: &Path,
    to: &Path,
    replace_existing: bool,
    handles_closed: usize,
    processes_ended: usize,
    unlock_errors: Vec<String>,
    client: Option<&ElevatedClient>,
) -> Result<UnlockThenOutcome, UnlockError> {
    match move_or_rename_local(from, to, replace_existing) {
        Ok(()) => Ok(UnlockThenOutcome {
            succeeded: true,
            handles_closed,
            processes_ended,
            unlock_errors,
            suggest_reboot: false,
            quarantine_report: None,
            dry_run: false,
            message: format!(
                "解锁并移动/重命名成功：{} -> {}",
                from.display(),
                to.display()
            ),
        }),
        Err(MoveLocalError::AccessDenied(detail)) => {
            if let Some(c) = client {
                let resp = c
                    .call(Request::UnlockMoveOrRename {
                        from_path: from.display().to_string(),
                        to_path: to.display().to_string(),
                        replace_existing,
                        dry_run: false,
                    })
                    .map_err(map_ipc_err)?;
                match resp {
                    Response::UnlockMoveResult {
                        succeeded: true,
                        message,
                        ..
                    } => {
                        return Ok(UnlockThenOutcome {
                            succeeded: true,
                            handles_closed,
                            processes_ended,
                            unlock_errors,
                            suggest_reboot: false,
                            quarantine_report: None,
                            dry_run: false,
                            message,
                        });
                    }
                    Response::UnlockMoveResult {
                        succeeded: false,
                        message,
                        ..
                    } => {
                        return Ok(UnlockThenOutcome {
                            succeeded: false,
                            handles_closed,
                            processes_ended,
                            unlock_errors,
                            suggest_reboot: true,
                            quarantine_report: None,
                            dry_run: false,
                            message: format!(
                                "提权移动/重命名仍然失败（{message}），建议改用「重启后重命名/移动」"
                            ),
                        });
                    }
                    other => {
                        return Err(UnlockError::Win32 {
                            context: "Worker UnlockMoveOrRename",
                            code: 0,
                            message: format!("Worker 返回非预期移动响应：{other:?}"),
                        });
                    }
                }
            }
            Ok(UnlockThenOutcome {
                succeeded: false,
                handles_closed,
                processes_ended,
                unlock_errors,
                suggest_reboot: true,
                quarantine_report: None,
                dry_run: false,
                message: format!(
                    "移动/重命名权限不足（{detail}），建议提权或改用「重启后重命名/移动」"
                ),
            })
        }
        Err(MoveLocalError::SharingViolation(detail)) => Ok(UnlockThenOutcome {
            succeeded: false,
            handles_closed,
            processes_ended,
            unlock_errors,
            suggest_reboot: true,
            quarantine_report: None,
            dry_run: false,
            message: format!(
                "解除占用后目标仍被锁定（{detail}），可能已被迅速重新打开，建议改用「重启后重命名/移动」"
            ),
        }),
        Err(MoveLocalError::Other(err)) => Err(err),
    }
}

pub(crate) enum MoveLocalError {
    SharingViolation(String),
    AccessDenied(String),
    Other(UnlockError),
}

pub(crate) fn move_or_rename_local(
    from: &Path,
    to: &Path,
    replace_existing: bool,
) -> Result<(), MoveLocalError> {
    if let Some(parent) = to.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| MoveLocalError::Other(UnlockError::Io(e)))?;
    }

    let from_h = HSTRING::from(from.as_os_str());
    let to_h = HSTRING::from(to.as_os_str());
    let mut flags: MOVE_FILE_FLAGS = MOVEFILE_COPY_ALLOWED | MOVEFILE_WRITE_THROUGH;
    if replace_existing {
        flags |= MOVEFILE_REPLACE_EXISTING;
    }

    // SAFETY: `from_h` 与 `to_h` 为有效的以 `\0` 结尾宽路径字符串。
    match unsafe { MoveFileExW(&from_h, &to_h, flags) } {
        Ok(()) => Ok(()),
        Err(err) => {
            let code = extract_win32_code(err.code().0 as u32);
            if code == ERROR_NOT_SAME_DEVICE.0 && from.is_dir() {
                let snap = capture_fs_metadata(from)
                    .map_err(|e| MoveLocalError::Other(UnlockError::Quarantine(e)))?;
                return copy_verify_and_delete_source(from, to, &snap).map_err(|e| match e {
                    QuarantineError::SharingViolation { message, .. } => {
                        MoveLocalError::SharingViolation(message)
                    }
                    QuarantineError::AccessDenied { message, .. } => {
                        MoveLocalError::AccessDenied(message)
                    }
                    other => MoveLocalError::Other(UnlockError::Quarantine(other)),
                });
            }
            if code == ERROR_SHARING_VIOLATION.0 || code == 33 {
                return Err(MoveLocalError::SharingViolation(err.message()));
            }
            if code == ERROR_ACCESS_DENIED.0 {
                return Err(MoveLocalError::AccessDenied(err.message()));
            }
            Err(MoveLocalError::Other(UnlockError::from_win32_error(
                "MoveFileExW",
                err,
            )))
        }
    }
}

fn extract_win32_code(raw: u32) -> u32 {
    if (raw & 0xFFFF_0000) == 0x8007_0000 {
        raw & 0x0000_FFFF
    } else {
        raw
    }
}

fn is_win32_access_denied(code: u32) -> bool {
    let w = extract_win32_code(code);
    w == ERROR_ACCESS_DENIED.0 || w == 1314
}

fn map_ipc_err(err: IpcError) -> UnlockError {
    match err {
        IpcError::ElevationCancelled => UnlockError::ElevationCancelled,
        other => UnlockError::Ipc(other),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Child, Command, Stdio};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let unique = format!(
                "{prefix}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos())
            );
            let dir = std::env::temp_dir().join(unique);
            fs::create_dir_all(&dir).expect("创建临时测试目录失败");
            Self(dir)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct ChildGuard(Option<Child>);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if let Some(mut child) = self.0.take() {
                if let Ok(None) = child.try_wait() {
                    let _ = child.kill();
                }
                let _ = child.wait();
            }
        }
    }

    fn spawn_file_locking_powershell(file_path: &Path) -> Child {
        use std::os::windows::process::CommandExt;

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let escaped = file_path.to_string_lossy().replace('\'', "''");
        let script = format!(
            "$fs = [System.IO.File]::Open('{escaped}', 'Open', 'ReadWrite', 'None'); \
             [Console]::Out.WriteLine('READY'); \
             [Console]::Out.Flush(); \
             [Console]::In.ReadLine() | Out-Null; \
             $fs.Dispose()"
        );
        let mut child = Command::new("powershell.exe")
            .args(["-NoProfile", "-Command", &script])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("启动测试子进程失败");

        let stdout = child.stdout.take().unwrap();
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "READY");
        child
    }

    #[test]
    fn stability_4_critical_system_process_guard_blocks_csrss_before_touching_handles_and_allows_non_system32_spoof()
     {
        // 1) 从系统真实进程快照查找真正的 csrss.exe PID（若存在），验证 close_handle 与 end_process 直接在校验层拒绝
        let snap = snapshot_process_exe_names();
        if let Some((&csrss_pid, csrss_name)) = snap
            .iter()
            .find(|(_, name)| name.eq_ignore_ascii_case("csrss.exe"))
        {
            let err_handle = close_handle(csrss_pid, 4, false, None)
                .expect_err("必须拒绝关闭真实 csrss.exe 的句柄");
            eprintln!(
                "[P3-2 稳定性4] 真实 csrss.exe (PID={csrss_pid}, name={csrss_name}) 关句柄拒绝结果：{err_handle}"
            );
            assert!(matches!(
                err_handle,
                UnlockError::CriticalSystemProcessProtected { .. }
            ));

            let err_end = end_process(
                &ProcessEndTarget {
                    pid: csrss_pid,
                    creation_time: 0,
                    process_name: "csrss.exe".to_owned(),
                    exe_path: None,
                    app_type: LockerAppType::Unknown,
                    service_short_name: None,
                },
                true,
                false,
                None,
            )
            .expect_err("即使 force_kill=true 也必须拒绝结束真实 csrss.exe");
            assert!(matches!(
                err_end,
                UnlockError::CriticalSystemProcessProtected { .. }
            ));
        }

        // 2) 模拟 System32\csrss.exe（即使 PID 不存在于实时进程表）也必须被判定拦截
        let sys_csrss = format!(r"{}\csrss.exe", super::super::rm::system32_dir_lower());
        let err_sim = ensure_process_action_allowed(999_991, Some("csrss.exe"), Some(&sys_csrss))
            .expect_err("模拟 System32\\csrss.exe 必须被拦截");
        assert!(matches!(
            err_sim,
            UnlockError::CriticalSystemProcessProtected { .. }
        ));

        // 3) 全部 10 个核心系统进程保护校验（System PID 4, Registry, smss, csrss, wininit, services, lsass, winlogon, fontdrvhost, dwm）
        assert!(matches!(
            ensure_process_action_allowed(4, Some("System"), None),
            Err(UnlockError::CriticalSystemProcessProtected { .. })
        ));
        assert!(matches!(
            ensure_process_action_allowed(999_992, Some("Registry"), None),
            Err(UnlockError::CriticalSystemProcessProtected { .. })
        ));
        for exe in [
            "smss.exe",
            "csrss.exe",
            "wininit.exe",
            "services.exe",
            "lsass.exe",
            "winlogon.exe",
            "fontdrvhost.exe",
            "dwm.exe",
        ] {
            let p = format!(r"{}\{exe}", super::super::rm::system32_dir_lower());
            assert!(
                matches!(
                    ensure_process_action_allowed(999_993, Some(exe), Some(&p)),
                    Err(UnlockError::CriticalSystemProcessProtected { .. })
                ),
                "{exe} 位于 System32 时必须被强制保护"
            );
        }

        // 4) 伪装在非 System32 下的同名 csrss.exe 绝不能被误判拦截（含静态路径与真实运行子进程）
        let fake_path = r"C:\Temp\csrss.exe";
        assert!(
            ensure_process_action_allowed(999_994, Some("csrss.exe"), Some(fake_path)).is_ok(),
            "非 System32 下的同名 csrss.exe 不应被误拦"
        );

        // 复制无害系统 cmd.exe 到临时目录并改名为 csrss.exe 实际运行，验证真实进程也不会被误拦
        let dir = TempDirGuard::new("fu_spoof_csrss");
        let spoof_exe = dir.0.join("csrss.exe");
        let sys_cmd = PathBuf::from(super::super::rm::system32_dir_lower()).join("cmd.exe");
        if sys_cmd.is_file() {
            fs::copy(&sys_cmd, &spoof_exe).unwrap();
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let mut child = ChildGuard(Some(
                Command::new(&spoof_exe)
                    .args(["/c", "ping", "-n", "6", "127.0.0.1"])
                    .creation_flags(CREATE_NO_WINDOW)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .expect("启动伪装名临时测试进程失败"),
            ));
            let spoof_pid = child.0.as_ref().unwrap().id();
            let safety = ensure_process_action_allowed(spoof_pid, None, None)
                .expect("位于临时目录的同名 csrss.exe 不应被系统关键进程保护误拦");
            assert!(
                safety
                    .exe_path
                    .as_deref()
                    .is_some_and(|p| p.to_ascii_lowercase().ends_with(r"\csrss.exe"))
            );
            let end_res = end_process(
                &ProcessEndTarget {
                    pid: spoof_pid,
                    creation_time: safety.creation_time,
                    process_name: safety.name,
                    exe_path: safety.exe_path,
                    app_type: LockerAppType::Console,
                    service_short_name: None,
                },
                true,
                false,
                None,
            )
            .expect("非 System32 下的临时伪装进程应允许结束");
            assert!(end_res.exited);
            if let Some(mut c) = child.0.take() {
                let _ = c.wait();
            }
        }
    }

    #[test]
    fn unlock_then_quarantine_delete_and_rename_work_on_locked_temp_files() {
        let dir = TempDirGuard::new("fu_unlock_then");
        let q_root = dir.0.join("Quarantine");
        let locked_file = dir.0.join("payload.dat");
        fs::write(&locked_file, b"important-payload").unwrap();

        let mut child = ChildGuard(Some(spawn_file_locking_powershell(&locked_file)));
        let child_pid = child.0.as_ref().unwrap().id();

        let handles = crate::unlock::handles::find_file_handle_lockers(
            std::slice::from_ref(&locked_file),
            &[],
        )
        .unwrap();
        let target_handles: Vec<HandleCloseTarget> = handles
            .matches
            .into_iter()
            .filter(|m| m.pid == child_pid)
            .map(|m| HandleCloseTarget {
                pid: m.pid,
                creation_time: m.creation_time,
                handle_value: m.handle_value,
                process_name: Some(m.process_name),
                exe_path: m.exe_path,
                expected_path: Some(m.opened_path),
            })
            .collect();
        assert!(!target_handles.is_empty());

        // dry_run 不应修改文件也不应关闭句柄
        let dry_res = unlock_then(
            &UnlockThenRequest {
                target_path: locked_file.clone(),
                handles_to_close: target_handles.clone(),
                processes_to_end: Vec::new(),
                force_kill: false,
                action: PostUnlockAction::Delete {
                    mode: DeleteMode::Quarantine,
                    quarantine_root: Some(q_root.clone()),
                },
                dry_run: true,
            },
            None,
        )
        .unwrap();
        assert!(dry_res.dry_run);
        assert!(locked_file.exists());

        // 实操：关闭句柄后立即移入 P1-5 隔离区
        let res = unlock_then(
            &UnlockThenRequest {
                target_path: locked_file.clone(),
                handles_to_close: target_handles,
                processes_to_end: Vec::new(),
                force_kill: false,
                action: PostUnlockAction::Delete {
                    mode: DeleteMode::Quarantine,
                    quarantine_root: Some(q_root.clone()),
                },
                dry_run: false,
            },
            None,
        )
        .unwrap();
        assert!(res.succeeded, "解锁后移入隔离区应成功：{:?}", res.message);
        assert!(!locked_file.exists());
        assert!(res.quarantine_report.is_some());

        // 测试 unlock_then 重命名
        let file2 = dir.0.join("rename_src.dat");
        let file2_dst = dir.0.join("rename_dst.dat");
        fs::write(&file2, b"rename-me").unwrap();
        let mut child2 = ChildGuard(Some(spawn_file_locking_powershell(&file2)));
        let pid2 = child2.0.as_ref().unwrap().id();
        let handles2 =
            crate::unlock::handles::find_file_handle_lockers(std::slice::from_ref(&file2), &[])
                .unwrap();
        let targets2: Vec<HandleCloseTarget> = handles2
            .matches
            .into_iter()
            .filter(|m| m.pid == pid2)
            .map(|m| HandleCloseTarget {
                pid: m.pid,
                creation_time: m.creation_time,
                handle_value: m.handle_value,
                process_name: Some(m.process_name),
                exe_path: m.exe_path,
                expected_path: Some(m.opened_path),
            })
            .collect();
        let rename_res = unlock_then(
            &UnlockThenRequest {
                target_path: file2.clone(),
                handles_to_close: targets2,
                processes_to_end: Vec::new(),
                force_kill: false,
                action: PostUnlockAction::RenameOrMove {
                    destination: file2_dst.clone(),
                    replace_existing: true,
                },
                dry_run: false,
            },
            None,
        )
        .unwrap();
        assert!(rename_res.succeeded);
        assert!(!file2.exists());
        assert_eq!(fs::read(&file2_dst).unwrap(), b"rename-me");

        // 清理测试子进程
        for ch in [&mut child, &mut child2] {
            if let Some(c) = ch.0.as_mut()
                && let Some(mut stdin) = c.stdin.take()
            {
                let _ = writeln!(stdin);
            }
            if let Some(mut c) = ch.0.take() {
                let _ = c.wait();
            }
        }
    }

    #[test]
    fn dry_run_reboot_and_explorer_actions_do_not_mutate_system() {
        let dir = TempDirGuard::new("fu_dry_actions");
        let f1 = dir.0.join("a.txt");
        let f2 = dir.0.join("b.txt");
        fs::write(&f1, b"1").unwrap();

        let del_dry = delete_on_reboot(&f1, true, None).unwrap();
        assert!(matches!(del_dry, RebootDeleteOutcome::DryRun { .. }));

        let ren_dry = rename_on_reboot(&f1, &f2, false, true, None).unwrap();
        assert!(ren_dry.dry_run && !ren_dry.scheduled);

        let exp_dry = restart_explorer(true).unwrap();
        assert!(exp_dry.dry_run && !exp_dry.restarted);
    }

    #[test]
    fn approve_user_selected_unlock_target_enforces_safety_and_blocks_system_paths() {
        let dir = TempDirGuard::new("fu_unlock_safety_gate");
        let benign = dir.0.join("removable_lock.txt");
        fs::write(&benign, b"safe").unwrap();

        let ok = approve_user_selected_unlock_target(&benign, false, 4)
            .expect("普通临时文件应通过安全边界校验并取得 SafetyApproved");
        assert_eq!(
            ok.inner().location,
            crate::model::LeftoverLocation::Path(benign)
        );

        let sys_dir = PathBuf::from(r"C:\Windows\System32");
        let denied = approve_user_selected_unlock_target(&sys_dir, true, 0);
        assert!(
            matches!(denied, Err(crate::safety::SafetyError::RejectedByPolicy(_))),
            "系统核心目录必须被 approve_user_selected_unlock_target 拒绝: {denied:?}"
        );
    }
}
