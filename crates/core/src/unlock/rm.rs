//! 基于 Windows Restart Manager（通道 A）的卸载前占用探测与安全解除。
//!
//! # 设计要点（对应 PLAN.md 第八章 8.1 / 8.2）
//! - 无需管理员权限即可在毫秒级探测出占用目标文件或安装目录的第三方进程与 Windows 服务；
//! - 对目录入参执行受控浅层展开（受 [`MAX_RM_DIR_DEPTH`] 与 [`MAX_RM_FILES`] 限制，且跳过重解析点），防止巨型目录卡死；
//! - 所有 Restart Manager 会话均通过 RAII [`RmSession`] 管理，离开作用域自动调用 `RmEndSession`；
//! - 硬编码系统关键进程保护（`System` PID 4、`Registry`、`smss.exe`、`csrss.exe`、`wininit.exe`、`services.exe`、
//!   `lsass.exe`、`winlogon.exe`、`fontdrvhost.exe`、`dwm.exe`），结合真实 `System32` 目录路径与 PID 判断，
//!   既严禁被结束/强关句柄，也防止 `C:\Temp\csrss.exe` 等同名伪造进程逃逸或误判。

use std::collections::HashSet;
use std::fs;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use windows::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS, FILETIME, HWND, LPARAM, WPARAM};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::RestartManager::{
    CCH_RM_SESSION_KEY, RM_APP_TYPE, RM_PROCESS_INFO, RM_UNIQUE_PROCESS, RmConsole, RmCritical,
    RmEndSession, RmExplorer, RmGetList, RmMainWindow, RmOtherWindow, RmRebootReasonNone,
    RmRegisterResources, RmService, RmShutdown, RmStartSession,
};
use windows::Win32::System::SystemInformation::{GetSystemDirectoryW, GetWindowsDirectoryW};
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, QueryFullProcessImageNameW, TerminateProcess,
    WaitForSingleObject,
};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowThreadProcessId, PostMessageW, WM_CLOSE,
};
use windows::core::{BOOL, Error as WinError, HSTRING, PCWSTR, PWSTR};

use crate::ipc::OwnedHandle;

/// 目录参数展开为文件列表时的最大递归深度。
pub const MAX_RM_DIR_DEPTH: usize = 4;

/// 单次 Restart Manager 探测允许注册的最大文件数量，防止巨型目录卡顿。
pub const MAX_RM_FILES: usize = 512;

const WM_CLOSE_WAIT_TIMEOUT: Duration = Duration::from_millis(1500);
const TERMINATE_WAIT_MS: u32 = 1000;
const RM_GET_LIST_MAX_RETRIES: usize = 16;

const CRITICAL_SYSTEM_EXE_NAMES: &[&str] = &[
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "winlogon.exe",
    "fontdrvhost.exe",
    "dwm.exe",
    "svchost.exe",
    "lsm.exe",
    "sihost.exe",
    "lsaiso.exe",
    "taskhostw.exe",
    "searchindexer.exe",
    "spoolsv.exe",
    "trustedinstaller.exe",
    "tiworker.exe",
];

/// 文件占用探测与解除过程中的错误类型。
#[derive(Debug, Error)]
pub enum UnlockError {
    /// 试图关闭句柄或强杀受硬编码保护的系统关键进程。
    #[error("安全策略禁止操作系统关键进程：{name}（PID={pid}），仅允许安排重启后删除/重命名")]
    CriticalSystemProcessProtected { pid: u32, name: String },

    /// 目标进程受内核 PPL（Protected Process Light）或权限边界保护。
    #[error("目标进程受系统保护（{name}，PID={pid}）：{reason}")]
    ProtectedProcess {
        pid: u32,
        name: String,
        reason: String,
    },

    /// 传入参数不合法（例如试图结束卸载器自身进程或空句柄）。
    #[error("非法解锁参数：{0}")]
    InvalidArgument(String),

    /// 当前操作需要管理员权限但未提供提权客户端。
    #[error("当前操作需要管理员权限：{0}")]
    ElevationRequired(String),

    /// 用户在 UAC 授权提示中取消了提权。
    #[error("已取消管理员提权")]
    ElevationCancelled,

    /// 提权 Worker IPC 通信或远端执行失败。
    #[error("提权工作进程调用失败：{0}")]
    Ipc(#[from] crate::ipc::IpcError),

    /// 事务隔离区文件操作失败。
    #[error("隔离区清理失败：{0}")]
    Quarantine(#[from] crate::quarantine::QuarantineError),

    /// 安全策略（如系统目录黑名单/白名单）阻止了目标文件操作。
    #[error("安全策略阻止操作：{0}")]
    Safety(#[from] crate::safety::SafetyError),

    /// Restart Manager API 调用失败。
    #[error("Restart Manager 调用失败（{context}，错误码 {code}）：{message}")]
    RestartManager {
        context: &'static str,
        code: u32,
        message: String,
    },

    /// NT 内核原生 API 返回失败状态码。
    #[error("NT 内核调用失败（{context}，NTSTATUS={status:#010x}）：{message}")]
    NtStatus {
        context: &'static str,
        status: i32,
        message: String,
    },

    /// 底层 Win32 API 调用失败。
    #[error("Windows 系统调用失败（{context}，错误码 {code:#010x}）：{message}")]
    Win32 {
        context: &'static str,
        code: u32,
        message: String,
    },

    /// 文件系统 I/O 错误。
    #[error("文件系统操作失败：{0}")]
    Io(#[from] std::io::Error),
}

impl UnlockError {
    pub(crate) fn from_rm_error(
        context: &'static str,
        err: windows::Win32::Foundation::WIN32_ERROR,
    ) -> Self {
        let win_err = WinError::from(err);
        Self::RestartManager {
            context,
            code: err.0,
            message: win_err.message(),
        }
    }

    pub(crate) fn from_win32_error(context: &'static str, err: WinError) -> Self {
        Self::Win32 {
            context,
            code: err.code().0 as u32,
            message: err.message(),
        }
    }
}

/// Restart Manager 识别到的占用应用类型（对应 `RM_APP_TYPE`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LockerAppType {
    /// 未知或无法分类的应用（`RmUnknownApp`）
    Unknown,
    /// 拥有主窗口的桌面程序（`RmMainWindow`）
    MainWindow,
    /// 持有辅助窗口或托盘窗口的程序（`RmOtherWindow`）
    OtherWindow,
    /// Windows 系统服务（`RmService`）
    Service,
    /// Windows 资源管理器进程（`RmExplorer`）
    Explorer,
    /// 控制台应用程序（`RmConsole`）
    Console,
    /// 需要重启才能替换/释放的关键系统组件（`RmCritical`）
    Critical,
}

impl From<RM_APP_TYPE> for LockerAppType {
    fn from(value: RM_APP_TYPE) -> Self {
        match value {
            x if x == RmMainWindow => Self::MainWindow,
            x if x == RmOtherWindow => Self::OtherWindow,
            x if x == RmService => Self::Service,
            x if x == RmExplorer => Self::Explorer,
            x if x == RmConsole => Self::Console,
            x if x == RmCritical => Self::Critical,
            _ => Self::Unknown,
        }
    }
}

/// 单个正在占用目标资源（文件/目录）的进程或服务描述。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Locker {
    /// 进程 ID
    pub pid: u32,
    /// 进程创建时间（`FILETIME` 合并为 64 位整数，用于精准校验进程身份防止 PID 复用误杀）
    pub creation_time: u64,
    /// 应用显示名或进程名称
    pub name: String,
    /// 进程可执行文件完整路径（权限不足或内核进程时可能为 `None`）
    pub exe_path: Option<String>,
    /// Restart Manager 识别的应用类型
    pub app_type: LockerAppType,
    /// 若占用方为 Windows 服务，则为服务短名
    pub service_short_name: Option<String>,
    /// 是否为受保护的系统关键进程（`true` 时禁止结束或强关句柄）
    pub is_critical_system: bool,
}

/// 单个占用进程关闭失败的记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShutdownFailure {
    /// 进程 ID
    pub pid: u32,
    /// 进程名称
    pub name: String,
    /// 失败原因说明
    pub reason: String,
}

/// 批量关闭占用进程的汇总报告。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ShutdownReport {
    /// Restart Manager `RmShutdown` 是否返回成功
    pub rm_shutdown_succeeded: bool,
    /// 通过 `RmShutdown` 或 `WM_CLOSE` 平滑退出的进程 PID 列表
    pub closed_gracefully: Vec<u32>,
    /// 在启用 `force_kill` 后通过 `TerminateProcess` 强制结束的进程 PID 列表
    pub terminated_forcefully: Vec<u32>,
    /// 未能关闭的进程列表及原因
    pub failed: Vec<ShutdownFailure>,
}

/// RAII 包装 Restart Manager 会话句柄，析构时自动调用 `RmEndSession`。
pub(crate) struct RmSession {
    pub(crate) handle: u32,
}

impl RmSession {
    pub(crate) fn start() -> Result<Self, UnlockError> {
        let mut handle = 0u32;
        let mut session_key = [0u16; (CCH_RM_SESSION_KEY as usize) + 1];
        // SAFETY: `handle` 为有效可写 `u32`，`session_key` 长度满足 `CCH_RM_SESSION_KEY + 1`。
        let err = unsafe { RmStartSession(&mut handle, Some(0), PWSTR(session_key.as_mut_ptr())) };
        if err != ERROR_SUCCESS {
            return Err(UnlockError::from_rm_error("RmStartSession", err));
        }
        Ok(Self { handle })
    }
}

impl Drop for RmSession {
    fn drop(&mut self) {
        // SAFETY: `self.handle` 由 `RmStartSession` 成功分配且仅在此处释放一次。
        unsafe {
            let _ = RmEndSession(self.handle);
        }
    }
}

/// 判断指定进程是否为受保护的系统关键进程（严禁结束或远程关闭句柄）。
///
/// 判定规则（参考 PLAN.md 8.2 安全红线）：
/// 1. `pid == 0`（System Idle）或 `pid == 4`（`System`）始终返回 `true`；
/// 2. 当提供 `exe_path` 时，仅当其可执行文件名为系统核心列表（`smss.exe`、`csrss.exe`、`wininit.exe`、
///    `services.exe`、`lsass.exe`、`winlogon.exe`、`fontdrvhost.exe`、`dwm.exe`）且**位于真实 `System32` 目录下**才返回 `true`，
///    防止 `C:\Temp\csrss.exe` 等同名伪造进程被误判；
/// 3. 当 `exe_path` 为 `None`（例如无磁盘镜像的内核 `Registry` 进程，或低权限进程无法打开受保护 PPL 进程查询路径）时，
///    回退匹配 `System` / `Registry` 与上述关键进程名。
pub fn is_critical_system_process(pid: u32, name: &str, exe_path: Option<&str>) -> bool {
    if pid == 0 || pid == 4 {
        return true;
    }

    if let Some(raw_path) = exe_path.map(str::trim).filter(|s| !s.is_empty()) {
        let normalized = normalize_win_path_for_system_check(raw_path);
        if let Some((parent, file_name)) = normalized.rsplit_once('\\') {
            if CRITICAL_SYSTEM_EXE_NAMES.contains(&file_name) {
                return is_windows_system32_dir(parent);
            }
            return false;
        }
        // 若传入的路径不含目录分隔符（非完整路径），继续回退按文件名判断。
    }

    let name_lower = name.trim().to_ascii_lowercase();
    if matches!(
        name_lower.as_str(),
        "system" | "registry" | "memcompression" | "secure system" | "vmmem"
    ) {
        return true;
    }
    let file_only = name_lower.rsplit(['\\', '/']).next().unwrap_or(&name_lower);
    CRITICAL_SYSTEM_EXE_NAMES.contains(&file_only)
}

/// 判断目标进程是否为真实的 Windows 资源管理器（`%SystemRoot%\explorer.exe`）。
///
/// 防止将 `C:\Temp\explorer.exe` 等非系统路径伪造进程误判为系统外壳，
/// 同时当进程映像路径不可读时按文件名回退保护真实 `explorer.exe`。
pub fn is_system_explorer_process(pid: u32, name: &str, exe_path: Option<&str>) -> bool {
    if pid == 0 || pid == 4 {
        return false;
    }

    if let Some(raw_path) = exe_path.map(str::trim).filter(|s| !s.is_empty()) {
        let normalized = normalize_win_path_for_system_check(raw_path);
        if normalized.contains('\\') {
            let expected = format!(r"{}\explorer.exe", windows_root_dir_lower());
            return normalized == expected;
        }
    }

    let name_lower = name.trim().to_ascii_lowercase();
    let file_only = name_lower.rsplit(['\\', '/']).next().unwrap_or(&name_lower);
    file_only == "explorer.exe"
}

/// 探测占用指定文件或目录的进程与服务列表（通道 A：Restart Manager）。
///
/// - 若 `paths` 中包含目录，会自动以最大深度 [`MAX_RM_DIR_DEPTH`]、最大文件数 [`MAX_RM_FILES`]
///   安全展开其中的文件（跳过符号链接与目录联接点）；
/// - 若目标路径下不存在任何可注册文件，直接返回空列表 `Ok(Vec::new())`。
pub fn find_lockers(paths: &[PathBuf]) -> Result<Vec<Locker>, UnlockError> {
    let target_files = collect_target_files(paths);
    if target_files.is_empty() {
        return Ok(Vec::new());
    }

    let session = RmSession::start()?;
    let file_hstrings: Vec<HSTRING> = target_files
        .iter()
        .map(|p| HSTRING::from(p.as_str()))
        .collect();
    let file_ptrs: Vec<PCWSTR> = file_hstrings.iter().map(|h| PCWSTR(h.as_ptr())).collect();

    // SAFETY: `session.handle` 有效，`file_hstrings` 在调用期间存活，使 `file_ptrs` 中的指针全部有效。
    let reg_err = unsafe { RmRegisterResources(session.handle, Some(&file_ptrs), None, None) };
    if reg_err != ERROR_SUCCESS {
        return Err(UnlockError::from_rm_error("RmRegisterResources", reg_err));
    }

    let mut proc_info_needed: u32 = 0;
    let mut reboot_reasons: u32 = RmRebootReasonNone.0 as u32;
    let mut buffer: Vec<RM_PROCESS_INFO> = Vec::new();

    let mut retries = 0usize;
    loop {
        let mut proc_info_count = buffer.len() as u32;
        let ptr = if buffer.is_empty() {
            None
        } else {
            Some(buffer.as_mut_ptr())
        };
        // SAFETY: `ptr` 与 `proc_info_count` 对应 `buffer` 的实际可用容量。
        let err = unsafe {
            RmGetList(
                session.handle,
                &mut proc_info_needed,
                &mut proc_info_count,
                ptr,
                &mut reboot_reasons,
            )
        };
        if err == ERROR_MORE_DATA {
            retries += 1;
            if retries > RM_GET_LIST_MAX_RETRIES {
                return Err(UnlockError::from_rm_error("RmGetList(retry_limit)", err));
            }
            let new_len = (proc_info_needed as usize).saturating_add(8);
            buffer.resize(new_len, RM_PROCESS_INFO::default());
            continue;
        }
        if err != ERROR_SUCCESS {
            return Err(UnlockError::from_rm_error("RmGetList", err));
        }
        buffer.truncate(proc_info_count as usize);
        break;
    }

    if buffer.is_empty() {
        return Ok(Vec::new());
    }

    let snapshot_names = snapshot_process_exe_names();
    let mut lockers = Vec::with_capacity(buffer.len());
    let mut seen_pids = HashSet::new();

    for info in buffer {
        let pid = info.Process.dwProcessId;
        if !seen_pids.insert(pid) {
            continue;
        }
        let creation_time = filetime_to_u64(info.Process.ProcessStartTime);
        let exe_path = query_process_exe_path(pid);
        let rm_name = utf16_array_to_string(&info.strAppName);
        let toolhelp_name = snapshot_names.get(&pid).cloned();

        let name = if !rm_name.is_empty() {
            rm_name
        } else if let Some(path) = &exe_path {
            path.rsplit(['\\', '/']).next().unwrap_or(path).to_owned()
        } else if let Some(th_name) = &toolhelp_name {
            th_name.clone()
        } else {
            format!("PID {pid}")
        };

        let svc_name = utf16_array_to_string(&info.strServiceShortName);
        let service_short_name = (!svc_name.is_empty()).then_some(svc_name);
        let app_type = LockerAppType::from(info.ApplicationType);

        // 若因权限不足未能拿到完整 exe_path，同时结合 RM 名称与 ToolHelp 可执行文件名复核，
        // 避免非英文系统下 RM 返回本地化应用描述而漏判 `csrss.exe` 等受保护进程。
        let critical_by_path_or_name = is_critical_system_process(pid, &name, exe_path.as_deref());
        let critical_by_toolhelp = exe_path.is_none()
            && toolhelp_name
                .as_deref()
                .is_some_and(|th| is_critical_system_process(pid, th, None));
        let is_critical_system =
            critical_by_path_or_name || critical_by_toolhelp || app_type == LockerAppType::Critical;

        lockers.push(Locker {
            pid,
            creation_time,
            name,
            exe_path,
            app_type,
            service_short_name,
            is_critical_system,
        });
    }

    Ok(lockers)
}

/// 尝试关闭指定的占用进程列表。
///
/// 安全分级策略（PLAN.md 8.2）：
/// 1. 在执行任何操作前校验所有条目：只要命中任何系统关键进程（`is_critical_system` / `RmCritical` /
///    [`is_critical_system_process`]），立即拒绝并返回 [`UnlockError::CriticalSystemProcessProtected`]；
/// 2. 优先通过 Restart Manager `RmShutdown` 平滑关闭已注册的普通进程与服务；
/// 3. 对仍存活的进程枚举顶层窗口发送 `WM_CLOSE` 并等待退出；
/// 4. 若仍未退出且 `force_kill == true`，校验进程创建时间匹配后执行 `TerminateProcess`。
pub fn shutdown_lockers(
    _paths: &[PathBuf],
    lockers: &[Locker],
    force_kill: bool,
) -> Result<ShutdownReport, UnlockError> {
    if lockers.is_empty() {
        return Ok(ShutdownReport::default());
    }

    let self_pid = std::process::id();
    for locker in lockers {
        if locker.is_critical_system
            || locker.app_type == LockerAppType::Critical
            || is_critical_system_process(locker.pid, &locker.name, locker.exe_path.as_deref())
        {
            return Err(UnlockError::CriticalSystemProcessProtected {
                pid: locker.pid,
                name: locker.name.clone(),
            });
        }
        if locker.pid == self_pid {
            return Err(UnlockError::InvalidArgument(
                "禁止关闭当前卸载工具自身进程".to_owned(),
            ));
        }
    }

    let mut report = ShutdownReport::default();

    // 1) 优先使用 Restart Manager RmShutdown（仅注册 GUI 窗口、Explorer 与服务；
    //    跳过 Console/Unknown 进程，防止 RmShutdown 误向共享控制台/ConPTY 宿主发关闭信号波及调用端终端）。
    let mut rm_apps = Vec::new();
    let mut rm_service_names = Vec::new();
    for locker in lockers {
        if let Some(svc) = &locker.service_short_name {
            rm_service_names.push(HSTRING::from(svc.as_str()));
        } else if matches!(
            locker.app_type,
            LockerAppType::MainWindow | LockerAppType::OtherWindow | LockerAppType::Explorer
        ) && let Some(creation_time) = resolve_creation_time(locker)
        {
            rm_apps.push(RM_UNIQUE_PROCESS {
                dwProcessId: locker.pid,
                ProcessStartTime: u64_to_filetime(creation_time),
            });
        }
    }

    if !rm_apps.is_empty() || !rm_service_names.is_empty() {
        let session = RmSession::start()?;
        let svc_ptrs: Vec<PCWSTR> = rm_service_names
            .iter()
            .map(|h| PCWSTR(h.as_ptr()))
            .collect();
        let apps_opt = (!rm_apps.is_empty()).then_some(rm_apps.as_slice());
        let svcs_opt = (!svc_ptrs.is_empty()).then_some(svc_ptrs.as_slice());

        // SAFETY: `session.handle`、`rm_apps` 与 `svc_ptrs`（指向 `rm_service_names`）在调用期间均有效。
        let reg_err = unsafe { RmRegisterResources(session.handle, None, apps_opt, svcs_opt) };
        if reg_err == ERROR_SUCCESS {
            // SAFETY: `session.handle` 已成功注册资源；不传 `RmForceShutdown` 优先平滑退出。
            let shut_err = unsafe { RmShutdown(session.handle, 0, None) };
            report.rm_shutdown_succeeded = shut_err == ERROR_SUCCESS;
        }
    }

    // 筛选出尚未退出的进程；已退出的计入平滑关闭。
    let mut remaining: Vec<&Locker> = Vec::new();
    for locker in lockers {
        if is_target_process_alive(locker.pid, locker.creation_time) {
            remaining.push(locker);
        } else {
            report.closed_gracefully.push(locker.pid);
        }
    }

    if remaining.is_empty() {
        return Ok(report);
    }

    // 2) 对仍存活的普通进程尝试发送 WM_CLOSE 并短暂等待其主动保存退出。
    let mut posted_any_wm_close = false;
    for locker in &remaining {
        if send_wm_close_to_pid(locker.pid) {
            posted_any_wm_close = true;
        }
    }

    if posted_any_wm_close {
        wait_for_processes_exit(&remaining, WM_CLOSE_WAIT_TIMEOUT);
    }

    let mut still_alive: Vec<&Locker> = Vec::new();
    for locker in remaining {
        if is_target_process_alive(locker.pid, locker.creation_time) {
            still_alive.push(locker);
        } else {
            report.closed_gracefully.push(locker.pid);
        }
    }

    // 3) 仅在 `force_kill == true` 时对仍存活的普通进程执行 `TerminateProcess`。
    for locker in still_alive {
        if !force_kill {
            report.failed.push(ShutdownFailure {
                pid: locker.pid,
                name: locker.name.clone(),
                reason: "进程未响应平滑关闭（未启用强制结束）".to_owned(),
            });
            continue;
        }

        // 终结前最后一次复核关键进程保护。
        if is_critical_system_process(locker.pid, &locker.name, locker.exe_path.as_deref()) {
            return Err(UnlockError::CriticalSystemProcessProtected {
                pid: locker.pid,
                name: locker.name.clone(),
            });
        }

        match terminate_target_process(locker.pid, locker.creation_time) {
            Ok(()) => report.terminated_forcefully.push(locker.pid),
            Err(err) => report.failed.push(ShutdownFailure {
                pid: locker.pid,
                name: locker.name.clone(),
                reason: err.to_string(),
            }),
        }
    }

    Ok(report)
}

fn collect_target_files(paths: &[PathBuf]) -> Vec<String> {
    let mut files = Vec::new();
    let mut seen_lower = HashSet::new();

    for path in paths {
        if files.len() >= MAX_RM_FILES {
            break;
        }
        let Ok(meta) = fs::symlink_metadata(path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_file() {
            push_unique_win32_path(path, &mut files, &mut seen_lower);
        } else if meta.is_dir() {
            let mut stack = vec![(path.clone(), 0usize)];
            while let Some((dir, depth)) = stack.pop() {
                if files.len() >= MAX_RM_FILES || depth > MAX_RM_DIR_DEPTH {
                    continue;
                }
                let Ok(entries) = fs::read_dir(&dir) else {
                    continue;
                };
                for entry in entries.flatten() {
                    if files.len() >= MAX_RM_FILES {
                        break;
                    }
                    let entry_path = entry.path();
                    let Ok(entry_meta) = fs::symlink_metadata(&entry_path) else {
                        continue;
                    };
                    if entry_meta.file_type().is_symlink() {
                        continue;
                    }
                    if entry_meta.is_file() {
                        push_unique_win32_path(&entry_path, &mut files, &mut seen_lower);
                    } else if entry_meta.is_dir() && depth < MAX_RM_DIR_DEPTH {
                        stack.push((entry_path, depth + 1));
                    }
                }
            }
        }
    }

    files
}

fn push_unique_win32_path(path: &Path, out: &mut Vec<String>, seen_lower: &mut HashSet<String>) {
    if out.len() >= MAX_RM_FILES {
        return;
    }
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let s = strip_verbatim_prefix(&abs.to_string_lossy());
    if s.is_empty() {
        return;
    }
    let key = s.to_ascii_lowercase();
    if seen_lower.insert(key) {
        out.push(s);
    }
}

pub(crate) fn strip_verbatim_prefix(path: &str) -> String {
    if let Some(unc) = path.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(rest) = path.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        path.to_owned()
    }
}

pub(crate) fn query_process_exe_path(pid: u32) -> Option<String> {
    if pid == 0 || pid == 4 {
        return None;
    }
    // SAFETY: 仅申请 `PROCESS_QUERY_LIMITED_INFORMATION`，句柄交由 `OwnedHandle` 管理。
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let proc_handle = OwnedHandle::from_raw(raw)?;

    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    // SAFETY: `proc_handle` 有效，`buf` 可写且 `len` 准确记录容量。
    unsafe {
        QueryFullProcessImageNameW(
            proc_handle.raw(),
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &raw mut len,
        )
        .ok()?;
    }
    Some(String::from_utf16_lossy(&buf[..len as usize]))
}

pub(crate) fn snapshot_process_exe_names() -> std::collections::HashMap<u32, String> {
    let mut map = std::collections::HashMap::new();
    // SAFETY: 创建全系统进程快照，返回句柄由 `OwnedHandle` 管理。
    let Ok(raw_snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return map;
    };
    let Some(snap) = OwnedHandle::from_raw(raw_snap) else {
        return map;
    };

    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    // SAFETY: `snap` 为有效的进程快照句柄，`entry.dwSize` 已正确初始化。
    if unsafe { Process32FirstW(snap.raw(), &raw mut entry) }.is_err() {
        return map;
    }

    loop {
        let exe = utf16_array_to_string(&entry.szExeFile);
        if !exe.is_empty() {
            map.insert(entry.th32ProcessID, exe);
        }
        // SAFETY: 遍历下一条进程记录。
        if unsafe { Process32NextW(snap.raw(), &raw mut entry) }.is_err() {
            break;
        }
    }

    map
}

pub(crate) fn query_process_creation_time(pid: u32) -> Option<u64> {
    // SAFETY: 仅申请 `PROCESS_QUERY_LIMITED_INFORMATION`，由 `OwnedHandle` 释放。
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let handle = OwnedHandle::from_raw(raw)?;
    query_handle_creation_time(&handle)
}

pub(crate) fn query_handle_creation_time(handle: &OwnedHandle) -> Option<u64> {
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: `handle` 有效，4 个 `FILETIME` 输出指针均有效。
    unsafe {
        GetProcessTimes(
            handle.raw(),
            &raw mut creation,
            &raw mut exit,
            &raw mut kernel,
            &raw mut user,
        )
        .ok()?;
    }
    Some(filetime_to_u64(creation))
}

fn resolve_creation_time(locker: &Locker) -> Option<u64> {
    if locker.creation_time != 0 {
        Some(locker.creation_time)
    } else {
        query_process_creation_time(locker.pid)
    }
}

pub(crate) fn is_target_process_alive(pid: u32, expected_creation_time: u64) -> bool {
    // SAFETY: 仅申请同步与有限查询权限，句柄由 `OwnedHandle` 接管。
    let Ok(raw) = (unsafe {
        OpenProcess(
            PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            pid,
        )
    }) else {
        return false;
    };
    let Some(handle) = OwnedHandle::from_raw(raw) else {
        return false;
    };

    if expected_creation_time != 0
        && let Some(actual_ct) = query_handle_creation_time(&handle)
        && actual_ct != expected_creation_time
    {
        // PID 已被操作系统复用给新进程，原目标进程实际已退出。
        return false;
    }

    // SAFETY: 超时时间为 0 的非阻塞存活检查。
    unsafe { WaitForSingleObject(handle.raw(), 0) == windows::Win32::Foundation::WAIT_TIMEOUT }
}

pub(crate) fn wait_for_processes_exit(lockers: &[&Locker], max_wait: Duration) {
    let start = Instant::now();
    while start.elapsed() < max_wait {
        if lockers
            .iter()
            .all(|l| !is_target_process_alive(l.pid, l.creation_time))
        {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

pub(crate) fn terminate_target_process(
    pid: u32,
    expected_creation_time: u64,
) -> Result<(), UnlockError> {
    // SAFETY: 申请终结与查询/同步权限，句柄交由 `OwnedHandle` 管理。
    let raw = unsafe {
        OpenProcess(
            PROCESS_TERMINATE | PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            pid,
        )
    }
    .map_err(|e| UnlockError::from_win32_error("OpenProcess(Terminate)", e))?;
    let handle = OwnedHandle::from_raw(raw).ok_or_else(|| UnlockError::Win32 {
        context: "OpenProcess(Terminate)",
        code: 0,
        message: "返回无效进程句柄".to_owned(),
    })?;

    if expected_creation_time != 0
        && let Some(actual_ct) = query_handle_creation_time(&handle)
        && actual_ct != expected_creation_time
    {
        return Ok(());
    }

    // SAFETY: 已校验目标非关键系统进程且创建时间一致，安全执行终结。
    unsafe {
        TerminateProcess(handle.raw(), 1)
            .map_err(|e| UnlockError::from_win32_error("TerminateProcess", e))?;
        let _ = WaitForSingleObject(handle.raw(), TERMINATE_WAIT_MS);
    }
    Ok(())
}

struct EnumWindowsState {
    target_pid: u32,
    posted: bool,
}

/// # Safety
/// 由 Win32 `EnumWindows` 同步枚举回调触发，调用方必须确保 `lparam` 指向仍存活且独占的 [`EnumWindowsState`]。
unsafe extern "system" fn enum_window_post_close(hwnd: HWND, lparam: LPARAM) -> BOOL {
    // SAFETY: `lparam` 由 `send_wm_close_to_pid` 传入并指向有效的栈上 `EnumWindowsState`。
    let state = unsafe { &mut *(lparam.0 as *mut EnumWindowsState) };
    let mut win_pid = 0u32;
    // SAFETY: `hwnd` 为系统枚举的窗口句柄，`win_pid` 为有效可写 `u32`。
    unsafe {
        GetWindowThreadProcessId(hwnd, Some(&raw mut win_pid));
    }
    if win_pid != 0 && win_pid == state.target_pid {
        // SAFETY: 异步投递 `WM_CLOSE`，不阻塞等待目标消息循环。
        if unsafe { PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0)) }.is_ok() {
            state.posted = true;
        }
    }
    BOOL(1)
}

pub(crate) fn send_wm_close_to_pid(pid: u32) -> bool {
    let mut state = EnumWindowsState {
        target_pid: pid,
        posted: false,
    };
    let lparam = LPARAM((&raw mut state) as isize);
    // SAFETY: `enum_window_post_close` 在 `EnumWindows` 同步执行期间读取/修改有效的 `state`。
    let _ = unsafe { EnumWindows(Some(enum_window_post_close), lparam) };
    state.posted
}

pub(crate) fn utf16_array_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end]).trim().to_owned()
}

pub(crate) fn filetime_to_u64(ft: FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
}

pub(crate) fn u64_to_filetime(val: u64) -> FILETIME {
    FILETIME {
        dwLowDateTime: (val & 0xFFFF_FFFF) as u32,
        dwHighDateTime: (val >> 32) as u32,
    }
}

fn normalize_win_path_for_system_check(raw: &str) -> String {
    let mut p = raw.trim().trim_matches('"').replace('/', "\\");
    if let Some(rest) = p.strip_prefix(r"\\?\") {
        p = rest.to_owned();
    }
    let lower = p.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix(r"\systemroot\") {
        return format!("{}\\{}", windows_root_dir_lower(), rest);
    }
    lower
}

fn is_windows_system32_dir(parent_lower: &str) -> bool {
    let sys32 = system32_dir_lower();
    let trimmed = parent_lower.trim_end_matches('\\');
    trimmed == sys32
}

pub(crate) fn system32_dir_lower() -> &'static str {
    static SYS32: OnceLock<String> = OnceLock::new();
    SYS32
        .get_or_init(|| {
            let mut buf = vec![0u16; 512];
            // SAFETY: `buf` 为有效可写 UTF-16 缓冲区。
            let len = unsafe { GetSystemDirectoryW(Some(&mut buf)) } as usize;
            if len > 0 && len <= buf.len() {
                return String::from_utf16_lossy(&buf[..len])
                    .trim_end_matches('\\')
                    .to_ascii_lowercase();
            }
            format!(r"{}\system32", windows_root_dir_lower())
        })
        .as_str()
}

pub(crate) fn windows_root_dir_lower() -> &'static str {
    static WINDIR: OnceLock<String> = OnceLock::new();
    WINDIR
        .get_or_init(|| {
            let mut buf = vec![0u16; 512];
            // SAFETY: `buf` 为有效可写 UTF-16 缓冲区。
            let len = unsafe { GetWindowsDirectoryW(Some(&mut buf)) } as usize;
            if len > 0 && len <= buf.len() {
                return String::from_utf16_lossy(&buf[..len])
                    .trim_end_matches('\\')
                    .to_ascii_lowercase();
            }
            std::env::var("SystemRoot")
                .unwrap_or_else(|_| r"C:\Windows".to_owned())
                .trim_end_matches('\\')
                .to_ascii_lowercase()
        })
        .as_str()
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Child, Command, Stdio};
    use std::time::SystemTime;

    use super::*;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let unique = format!(
                "{prefix}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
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
            .expect("启动持锁测试子进程失败");

        let stdout = child.stdout.take().expect("获取子进程 stdout 失败");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .expect("等待测试子进程就绪信号失败");
        assert_eq!(line.trim(), "READY", "未收到预期 READY 信号：{line:?}");
        child
    }

    #[test]
    fn find_lockers_detects_child_process_holding_temp_file() {
        let dir_guard = TempDirGuard::new("fu_rm_detect");
        let file_path = dir_guard.0.join("locked_payload.dat");
        fs::write(&file_path, b"lock-test").expect("创建测试文件失败");

        let mut child_guard = ChildGuard(Some(spawn_file_locking_powershell(&file_path)));
        let child_pid = child_guard.0.as_ref().expect("子进程不存在").id();

        // 1) 按文件精确查找
        let t0 = Instant::now();
        let lockers = find_lockers(std::slice::from_ref(&file_path)).expect("find_lockers 失败");
        let detect_elapsed = t0.elapsed();
        let found = lockers
            .iter()
            .find(|l| l.pid == child_pid)
            .expect("应准确查出持有临时文件锁的子进程 PID");
        eprintln!(
            "[P1-2 实测] Restart Manager 占用探测：elapsed={:?}, lockers={}, matched_pid={}, name={}, app_type={:?}",
            detect_elapsed,
            lockers.len(),
            found.pid,
            found.name,
            found.app_type
        );
        assert!(!found.is_critical_system);
        assert!(found.exe_path.is_some());

        // 2) 按目录展开查找
        let dir_lockers =
            find_lockers(std::slice::from_ref(&dir_guard.0)).expect("目录模式 find_lockers 失败");
        assert!(
            dir_lockers.iter().any(|l| l.pid == child_pid),
            "目录展开也应查出持有文件锁的子进程：{dir_lockers:?}"
        );

        // 3) 优雅通知测试子进程关闭句柄并退出
        if let Some(child) = child_guard.0.as_mut()
            && let Some(mut stdin) = child.stdin.take()
        {
            let _ = writeln!(stdin);
        }
        if let Some(mut child) = child_guard.0.take() {
            let status = child.wait().expect("等待测试子进程退出失败");
            assert!(status.success(), "测试子进程异常退出：{status:?}");
        }

        // 子进程退出后应不再检测到占用
        let after = find_lockers(&[file_path]).expect("二次探测失败");
        assert!(
            !after.iter().any(|l| l.pid == child_pid),
            "子进程退出后不应继续被报告为占用方"
        );
    }

    #[test]
    fn shutdown_lockers_force_kills_disposable_temp_test_child() {
        let dir_guard = TempDirGuard::new("fu_rm_shutdown");
        let file_path = dir_guard.0.join("locked_shutdown.dat");
        fs::write(&file_path, b"shutdown-test").expect("创建测试文件失败");

        let mut child_guard = ChildGuard(Some(spawn_file_locking_powershell(&file_path)));
        let child_pid = child_guard.0.as_ref().expect("子进程不存在").id();

        let lockers = find_lockers(std::slice::from_ref(&file_path)).expect("find_lockers 失败");
        let target: Vec<Locker> = lockers.into_iter().filter(|l| l.pid == child_pid).collect();
        assert_eq!(target.len(), 1);

        let report = shutdown_lockers(std::slice::from_ref(&file_path), &target, true)
            .expect("shutdown_lockers 应当成功结束测试子进程");
        assert!(
            report.closed_gracefully.contains(&child_pid)
                || report.terminated_forcefully.contains(&child_pid),
            "测试子进程应当被关闭：{report:?}"
        );
        assert!(report.failed.is_empty(), "不应存在失败项：{report:?}");

        if let Some(mut child) = child_guard.0.take() {
            let _ = child.wait();
        }
        // 验证解除占用后可以立刻删除该测试文件
        fs::remove_file(&file_path).expect("解锁后应可立即删除测试文件");
    }

    #[test]
    fn critical_system_process_protection_and_spoof_prevention() {
        let sys_csrss = format!(r"{}\csrss.exe", system32_dir_lower());
        assert!(is_critical_system_process(
            520,
            "csrss.exe",
            Some(&sys_csrss)
        ));
        assert!(is_critical_system_process(
            520,
            "Client Server Runtime Process",
            Some(&sys_csrss)
        ));
        assert!(is_critical_system_process(4, "System", None));
        assert!(is_critical_system_process(128, "Registry", None));
        assert!(is_critical_system_process(
            800,
            "lsass.exe",
            Some(r"\SystemRoot\System32\lsass.exe")
        ));

        // 伪造在 C:\Temp\csrss.exe 的同名进程绝不能被误判为系统关键进程
        assert!(!is_critical_system_process(
            12345,
            "csrss.exe",
            Some(r"C:\Temp\csrss.exe")
        ));
        assert!(!is_critical_system_process(
            12345,
            "csrss.exe",
            Some(r"C:\Windows\System32\Evil\csrss.exe")
        ));

        // 验证 shutdown_lockers 拒绝任何对 System32\csrss.exe 的关闭/强杀请求
        let critical_locker = Locker {
            pid: 999_999,
            creation_time: 0,
            name: "csrss.exe".to_owned(),
            exe_path: Some(sys_csrss),
            app_type: LockerAppType::Unknown,
            service_short_name: None,
            is_critical_system: true,
        };
        let err_soft = shutdown_lockers(&[], std::slice::from_ref(&critical_locker), false)
            .expect_err("应拒绝关闭系统关键进程");
        assert!(matches!(
            err_soft,
            UnlockError::CriticalSystemProcessProtected { .. }
        ));

        let err_force = shutdown_lockers(&[], &[critical_locker], true)
            .expect_err("即使 force_kill=true 也必须拒绝强杀系统关键进程");
        assert!(matches!(
            err_force,
            UnlockError::CriticalSystemProcessProtected { .. }
        ));
    }
}
