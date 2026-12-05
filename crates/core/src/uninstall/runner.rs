//! 基于 Windows Job Object 的卸载器进程树等待引擎。
//!
//! # 设计要点（对应 PLAN.md 第四章 4.1）
//! - 通过 `CreateIoCompletionPort` + `CreateJobObjectW` + `SetInformationJobObject(JobObjectAssociateCompletionPortInformation)`
//!   监控从根进程派生的全部子孙进程（如 NSIS / Inno Setup 自复制到 `%Temp%` 后立即退出的场景）；
//! - 严格**不设置** `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`，避免主程序退出或用户取消等待时误杀正在收尾的卸载器；
//! - 若遇到 `ERROR_ELEVATION_REQUIRED`（740）或 HKLM 提权卸载，通过 [`ElevatedClient`] 委托给 Elevated Worker 执行同一等待逻辑；
//! - 进程树归零后，辅以目标 `Uninstall` 注册表键消失探测与 `1.5s` 安装目录写入静默期探测。

use std::ffi::c_void;
use std::fs;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ELEVATION_REQUIRED, ERROR_FILE_NOT_FOUND, HANDLE,
    INVALID_HANDLE_VALUE, STILL_ACTIVE, WAIT_TIMEOUT, WIN32_ERROR,
};
use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows::Win32::System::IO::{CreateIoCompletionPort, GetQueuedCompletionStatus, OVERLAPPED};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOBOBJECT_ASSOCIATE_COMPLETION_PORT,
    JobObjectAssociateCompletionPortInformation, SetInformationJobObject,
};
use windows::Win32::System::SystemServices::{
    JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS, JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO,
    JOB_OBJECT_MSG_EXIT_PROCESS, JOB_OBJECT_MSG_NEW_PROCESS,
};
use windows::Win32::System::Threading::{
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, GetCurrentProcess,
    GetExitCodeProcess, INFINITE, OpenMutexW, OpenProcessToken, PROCESS_INFORMATION, ResumeThread,
    STARTUPINFOW, SYNCHRONIZATION_SYNCHRONIZE, TerminateProcess, WaitForSingleObject,
};
use windows::core::{Error as WinError, HSTRING, PCWSTR, PWSTR};
use windows_registry::{CURRENT_USER, LOCAL_MACHINE};

use crate::ipc::{ElevatedClient, IpcError, OwnedHandle, Request, Response};
use crate::model::{InstalledApp, Scope};
use crate::uninstall::uninstall_command;

const JOB_COMPLETION_KEY: usize = 1;
const CANCEL_POLL_INTERVAL_MS: u32 = 50;
const QUIET_PERIOD_DURATION: Duration = Duration::from_millis(1500);
const QUIET_PERIOD_MAX_ROUNDS: usize = 3;
const QUIET_SNAPSHOT_MAX_DEPTH: usize = 3;
const QUIET_SNAPSHOT_MAX_ENTRIES: usize = 1024;
const MSI_EXECUTE_MUTEX: &str = r"Global\_MSIExecute";

/// 提权 Worker 通过 `Response::Error` 回传 `MsiBusy` 时约定的 Windows 安装器占用错误码（`ERROR_INSTALL_ALREADY_RUNNING`）。
pub const IPC_ERR_CODE_MSI_BUSY: u32 = 1618;

/// 卸载进程树执行与等待过程中的错误类型。
#[derive(Debug, Error)]
pub enum UninstallError {
    /// 系统全局 `Global\_MSIExecute` 互斥量被占用，无法并发执行 MSI 卸载。
    #[error("其他 Windows Installer 安装或更新正在进行中")]
    MsiBusy,

    /// 未提供可执行的卸载命令或命令为空。
    #[error("未提供有效的卸载命令")]
    MissingCommand,

    /// 目标卸载程序需要管理员权限，且未启用或未提供提权 Worker。
    #[error("目标卸载程序需要管理员权限（ERROR_ELEVATION_REQUIRED）")]
    ElevationRequired,

    /// 调用参数不合法。
    #[error("非法的进程启动参数：{0}")]
    InvalidArgument(String),

    /// 底层 Win32 API 调用失败。
    #[error("Windows 系统调用失败（{context}，错误码 {code:#010x}）：{message}")]
    Win32 {
        context: &'static str,
        code: u32,
        message: String,
    },

    /// 通过 IPC 委托 Elevated Worker 执行失败。
    #[error("提权执行卸载器失败：{0}")]
    Ipc(#[from] IpcError),
}

impl UninstallError {
    fn from_win32_error(context: &'static str, err: WinError) -> Self {
        Self::Win32 {
            context,
            code: err.code().0 as u32,
            message: err.message(),
        }
    }

    fn from_last_win32(context: &'static str) -> Self {
        Self::from_win32_error(context, WinError::from_thread())
    }
}

/// 待执行的卸载命令规格与上下文。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CommandSpec {
    /// 可执行文件名或完整路径。
    pub file: String,
    /// 传递给目标程序的命令行参数。
    pub params: String,
    /// 可选的工作目录。
    pub working_dir: Option<String>,
    /// 目标软件在注册表中的 `Uninstall` 子键路径（相对路径或含 `HKLM\`/`HKCU\` 前缀）。
    pub uninstall_registry_path: Option<String>,
    /// 目标软件的注册表作用域与架构视图（用于精确探测 `Uninstall` 键是否已消失）。
    pub uninstall_scope: Option<Scope>,
    /// 目标软件的安装目录（用于进程树退出后探测 1.5s 写入静默期）。
    pub install_location: Option<String>,
    /// 若静默卸载参数会抑制卸载器自复制（例如 NSIS `/S _?=<dir>`），
    /// 该字段标明卸载器本体在磁盘上留存的文件路径，后续残留扫描必须将其纳入清理候选。
    #[serde(default)]
    pub residual_uninstaller: Option<PathBuf>,
}

impl CommandSpec {
    /// 从已安装软件条目构造 [`CommandSpec`]。
    pub fn from_installed_app(app: &InstalledApp) -> Result<Self, UninstallError> {
        let (file, params) = uninstall_command(app).map_err(|_| UninstallError::MissingCommand)?;
        let working_dir = (!app.install_location.trim().is_empty())
            .then(|| app.install_location.trim().to_owned());
        let uninstall_registry_path = if !app.registry_path.trim().is_empty() {
            Some(app.registry_path.trim().to_owned())
        } else if !app.key_name.trim().is_empty() {
            Some(format!(
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{}",
                app.key_name.trim()
            ))
        } else {
            None
        };
        let install_location = (!app.install_location.trim().is_empty())
            .then(|| app.install_location.trim().to_owned());

        Ok(Self {
            file,
            params,
            working_dir,
            uninstall_registry_path,
            uninstall_scope: app.scope,
            install_location,
            residual_uninstaller: None,
        })
    }

    /// 构造将直接传给 `CreateProcessW` 的最终完整命令行字符串。
    ///
    /// 仅对包含空白字符且未带双引号的 `file` 加上外层双引号；`params` 保持原样拼接在末尾，
    /// 确保类似 NSIS `_?=C:\Program Files\Demo` 的无引号尾参不会被破坏。
    pub fn format_command_line(&self) -> String {
        build_command_line(&self.file, &self.params)
    }
}

/// 进程树启动与等待控制选项。
#[derive(Debug, Clone)]
pub struct RunOptions {
    /// 最大等待时长（`None` 表示持续等待直至进程树归零或被取消）。
    pub timeout: Option<Duration>,
    /// 取消等待令牌；触发为 `true` 时仅停止等待，绝不强杀卸载进程树。
    pub cancel: Option<Arc<AtomicBool>>,
    /// 遇到 `ERROR_ELEVATION_REQUIRED` 或 `HKLM` 作用域时，是否允许通过 [`ElevatedClient`] 提权执行。
    pub allow_elevation_via_worker: bool,
    /// 执行前是否探测 `Global\_MSIExecute` 互斥量（MSI 命令即使此项为 `false` 也会自动探测）。
    pub wait_msi_mutex: bool,
    /// 进程树归零后是否核验 `Uninstall` 注册表键消失与 `1.5s` 安装目录写入静默期。
    pub verify_quiet_period: bool,
}

impl Default for RunOptions {
    fn default() -> Self {
        Self {
            timeout: None,
            cancel: None,
            allow_elevation_via_worker: true,
            wait_msi_mutex: true,
            verify_quiet_period: true,
        }
    }
}

/// 卸载进程树退出后的综合完成状态判定。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UninstallCompletionStatus {
    /// 进程树已彻底退出，且兜底核验表明卸载已完成（或未发现遗留特征）。
    Completed,
    /// 等待被用户取消，或进程树退出后目标 `Uninstall` 注册表键仍存在（疑似用户在界面中途取消）。
    CancelledOrStillPresent,
    /// 等待超时或尚无法确认后台异步安装器是否彻底结束。
    Unknown,
}

/// 进程树退出后的兜底状态核验结果（PLAN.md 4.1 第 4 点）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompletionFallback {
    /// 目标 `Uninstall` 注册表键是否已消失（未提供注册表信息时为 `None`）。
    pub uninstall_key_gone: Option<bool>,
    /// 安装目录是否已通过 `1.5s` 写入静默期探测（未提供安装目录或未执行探测时为 `None`）。
    pub install_dir_quiet: Option<bool>,
    /// 综合完成状态判定。
    pub status: UninstallCompletionStatus,
}

/// 卸载进程树运行与等待的汇总结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunOutcome {
    /// 根进程退出码（若因取消/超时提前返回，可能为 `STILL_ACTIVE` 即 `259`）。
    pub root_exit_code: u32,
    /// 运行期间进程树内同时存活的峰值进程数。
    pub peak_processes: u32,
    /// 运行期间进程树内累计创建的进程总数（含根进程及子孙进程）。
    pub total_processes_spawned: u32,
    /// 进程树实际运行与等待耗时（不含后续静默期探测，或含整体等待耗时）。
    pub elapsed: Duration,
    /// 是否因达到 [`RunOptions::timeout`] 而结束等待。
    pub timed_out: bool,
    /// 是否因 [`RunOptions::cancel`] 被触发而停止等待。
    pub cancelled: bool,
    /// 本次执行是否委托给了提权 Worker（`--elevated-worker`）。
    pub used_elevation: bool,
    /// 目标 `Uninstall` 注册表键是否已消失。
    pub uninstall_key_gone: Option<bool>,
    /// 安装目录在 `1.5s` 观测期内是否无新增或修改写入。
    pub install_dir_quiet: Option<bool>,
    /// 综合卸载完成状态。
    pub completion_status: UninstallCompletionStatus,
}

/// 探测全局 Windows Installer 互斥量 `Global\_MSIExecute` 是否已被其他安装/更新占用。
pub fn is_msi_installer_busy() -> bool {
    is_named_mutex_present(MSI_EXECUTE_MUTEX)
}

pub(crate) fn is_named_mutex_present(name: &str) -> bool {
    let name_h = HSTRING::from(name);
    // SAFETY: `name_h` 为有效空结尾 UTF-16 字符串；若成功打开句柄则由 `OwnedHandle` 立即关闭。
    let res = unsafe { OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, false, &name_h) };
    match res {
        Ok(raw_handle) => {
            let _guard = OwnedHandle::from_raw(raw_handle);
            true
        }
        // 在无管理员权限下，系统服务创建的 `Global\_MSIExecute` 可能拒绝普通进程打开，
        // 返回 `ERROR_ACCESS_DENIED` 同样说明该互斥量当前存在于内核对象命名空间中。
        Err(err) if err.code() == ERROR_ACCESS_DENIED.to_hresult() => true,
        Err(err) if err.code() == ERROR_FILE_NOT_FOUND.to_hresult() => false,
        Err(_) => false,
    }
}

/// 判断命令是否为 Windows Installer（`msiexec`）调用。
pub fn is_msi_command(spec: &CommandSpec) -> bool {
    let trimmed = spec.file.trim().trim_matches('"');
    let file_name = trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    file_name == "msiexec.exe" || file_name == "msiexec"
}

/// 执行卸载命令并基于 Windows Job Object 等待其整个进程树退出。
///
/// 执行策略：
/// 1. 若为 MSI 命令或 [`RunOptions::wait_msi_mutex`] 为 `true`，先探测 `Global\_MSIExecute`，被占用时返回 [`UninstallError::MsiBusy`]；
/// 2. 若目标为系统级条目（`HKLM`）且当前进程未提权、同时调用方允许提权并传入了 [`ElevatedClient`]，优先交由 Worker 执行；
/// 3. 否则先本地执行；若 `CreateProcessW` 返回 `ERROR_ELEVATION_REQUIRED`（740），在允许提权且提供 [`ElevatedClient`] 时自动透明转交 Worker；
/// 4. 进程树归零后，按需执行 `Uninstall` 注册表键消失检查与 `1.5s` 安装目录静默期探测，填充 [`RunOutcome::completion_status`]。
pub fn run_and_wait_tree(
    spec: &CommandSpec,
    opts: &RunOptions,
    client: Option<&ElevatedClient>,
) -> Result<RunOutcome, UninstallError> {
    if spec.file.trim().is_empty() {
        return Err(UninstallError::MissingCommand);
    }

    if (opts.wait_msi_mutex || is_msi_command(spec)) && is_msi_installer_busy() {
        return Err(UninstallError::MsiBusy);
    }

    let prefer_worker_for_hklm = opts.allow_elevation_via_worker
        && client.is_some()
        && matches!(
            spec.uninstall_scope,
            Some(Scope::MachineX64 | Scope::MachineX86)
        )
        && !is_current_process_elevated();

    let mut outcome = if prefer_worker_for_hklm {
        let elevated_client = client.ok_or(UninstallError::ElevationRequired)?;
        run_via_worker(spec, opts, elevated_client)?
    } else {
        match run_local_process_tree(spec, opts) {
            Ok(outcome) => outcome,
            Err(UninstallError::ElevationRequired) if opts.allow_elevation_via_worker => {
                let Some(elevated_client) = client else {
                    return Err(UninstallError::ElevationRequired);
                };
                run_via_worker(spec, opts, elevated_client)?
            }
            Err(err) => return Err(err),
        }
    };

    let fallback = verify_completion_fallback(
        spec,
        opts,
        outcome.timed_out,
        outcome.cancelled,
        outcome.root_exit_code,
    );
    outcome.uninstall_key_gone = fallback.uninstall_key_gone;
    outcome.install_dir_quiet = fallback.install_dir_quiet;
    outcome.completion_status = fallback.status;

    Ok(outcome)
}

/// 在当前进程权限下直接创建 Job Object 并等待由 `spec` 派生的完整进程树退出。
///
/// 供本地直接运行与 `--elevated-worker` 服务端复用；返回的 [`RunOutcome`] 不包含注册表/目录静默期兜底探测。
pub fn run_local_process_tree(
    spec: &CommandSpec,
    opts: &RunOptions,
) -> Result<RunOutcome, UninstallError> {
    if spec.file.trim().is_empty() {
        return Err(UninstallError::MissingCommand);
    }

    if let Some(cancel) = &opts.cancel
        && cancel.load(Ordering::Relaxed)
    {
        return Ok(RunOutcome {
            root_exit_code: STILL_ACTIVE.0 as u32,
            peak_processes: 0,
            total_processes_spawned: 0,
            elapsed: Duration::ZERO,
            timed_out: false,
            cancelled: true,
            used_elevation: false,
            uninstall_key_gone: None,
            install_dir_quiet: None,
            completion_status: UninstallCompletionStatus::CancelledOrStillPresent,
        });
    }

    let started = Instant::now();

    // 1) 创建 I/O 完成端口（IOCP）用于接收 Job Object 生命周期事件。
    // SAFETY: 传入 `INVALID_HANDLE_VALUE` 与 `None` 创建独立的匿名完成端口，返回句柄交由 `OwnedHandle` 托管。
    let raw_iocp = unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, None, 0, 1) }
        .map_err(|e| UninstallError::from_win32_error("CreateIoCompletionPort", e))?;
    let iocp = OwnedHandle::from_raw(raw_iocp).ok_or_else(|| UninstallError::Win32 {
        context: "CreateIoCompletionPort",
        code: 0,
        message: "返回无效完成端口句柄".to_owned(),
    })?;

    // 2) 创建匿名 Job Object 并绑定 IOCP。
    // 注意：严禁设置 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`！
    // 原因：若主程序意外退出或用户点击「取消等待」而关闭 Job 句柄，绝对不能连带杀死仍在执行收尾清理的卸载程序进程树，
    // 否则会导致卸载半途中断或系统软件状态损坏。
    // SAFETY: 参数合法，返回句柄由 `OwnedHandle` RAII 管理释放。
    let raw_job = unsafe { CreateJobObjectW(None, PCWSTR::null()) }
        .map_err(|e| UninstallError::from_win32_error("CreateJobObjectW", e))?;
    let job = OwnedHandle::from_raw(raw_job).ok_or_else(|| UninstallError::Win32 {
        context: "CreateJobObjectW",
        code: 0,
        message: "返回无效 Job Object 句柄".to_owned(),
    })?;

    let assoc = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
        CompletionKey: JOB_COMPLETION_KEY as *mut c_void,
        CompletionPort: iocp.raw(),
    };
    // SAFETY: `job` 与 `iocp` 均有效，`assoc` 在调用期间有效且尺寸精确匹配 `JOBOBJECT_ASSOCIATE_COMPLETION_PORT`。
    unsafe {
        SetInformationJobObject(
            job.raw(),
            JobObjectAssociateCompletionPortInformation,
            (&raw const assoc).cast(),
            size_of::<JOBOBJECT_ASSOCIATE_COMPLETION_PORT>() as u32,
        )
        .map_err(|e| {
            UninstallError::from_win32_error(
                "SetInformationJobObject(JobObjectAssociateCompletionPortInformation)",
                e,
            )
        })?;
    }

    // 3) 以 `CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT` 创建挂起的根进程。
    //    显式解析并传入 `lpApplicationName`（锚定绝对路径及常见 System32/PowerShell 系统宿主），
    //    防止无引号空格路径引发的 `C:\Program.exe` 劫持与当前目录/PATH 二进制劫持。
    let resolved_app_name = resolve_application_name_for_create_process(&spec.file);
    let effective_file = resolved_app_name.as_deref().unwrap_or(&spec.file);
    let cmd_line = build_command_line(effective_file, &spec.params);
    if cmd_line.contains('\0') {
        return Err(UninstallError::InvalidArgument(
            "命令行不能包含空字符 \\0".to_owned(),
        ));
    }
    let app_name_h = resolved_app_name
        .as_deref()
        .filter(|p| {
            // CreateProcessW 不允许将 `.bat`/`.cmd` 脚本直接作为 lpApplicationName（会返回 ERROR_BAD_EXE_FORMAT），
            // 仅对二进制可执行文件显式传入 lpApplicationName；脚本仍由带引号的 lpCommandLine 启动。
            !Path::new(p)
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("bat") || e.eq_ignore_ascii_case("cmd"))
        })
        .map(HSTRING::from);
    let mut cmd_buf: Vec<u16> = cmd_line.encode_utf16().chain(std::iter::once(0)).collect();
    let working_dir_h = spec
        .working_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(HSTRING::from);

    let startup_info = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut proc_info = PROCESS_INFORMATION::default();

    // SAFETY: `app_name_h` 与 `working_dir_h` 若存在则在调用期间保持存活；`cmd_buf` 为可写以 `\0` 结尾的 UTF-16 缓冲区；
    // 返回的 `hProcess` 与 `hThread` 随后立即交由 `OwnedHandle` 托管关闭。
    if let Err(err) = unsafe {
        CreateProcessW(
            app_name_h
                .as_ref()
                .map_or(PCWSTR::null(), |h| PCWSTR(h.as_ptr())),
            Some(PWSTR(cmd_buf.as_mut_ptr())),
            None,
            None,
            false,
            CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            None,
            working_dir_h
                .as_ref()
                .map_or(PCWSTR::null(), |h| PCWSTR(h.as_ptr())),
            &raw const startup_info,
            &raw mut proc_info,
        )
    } {
        if err.code() == ERROR_ELEVATION_REQUIRED.to_hresult() {
            return Err(UninstallError::ElevationRequired);
        }
        return Err(UninstallError::from_win32_error("CreateProcessW", err));
    }

    let proc_handle =
        OwnedHandle::from_raw(proc_info.hProcess).ok_or_else(|| UninstallError::Win32 {
            context: "CreateProcessW(hProcess)",
            code: 0,
            message: "返回无效进程句柄".to_owned(),
        })?;
    let thread_handle =
        OwnedHandle::from_raw(proc_info.hThread).ok_or_else(|| UninstallError::Win32 {
            context: "CreateProcessW(hThread)",
            code: 0,
            message: "返回无效主线程句柄".to_owned(),
        })?;

    // 4) 将挂起中的根进程加入 Job Object，确保在执行任何指令前完成归属绑定。
    // SAFETY: `job` 与 `proc_handle` 均为有效的内核句柄。
    if let Err(err) = unsafe { AssignProcessToJobObject(job.raw(), proc_handle.raw()) } {
        // SAFETY: 进程尚处于挂起状态且绑定 Job 失败，终止该未运行进程防止残留挂起僵尸。
        unsafe {
            let _ = TerminateProcess(proc_handle.raw(), 1);
        }
        return Err(UninstallError::from_win32_error(
            "AssignProcessToJobObject",
            err,
        ));
    }

    // 5) 恢复主线程，开始正式执行；恢复后即可释放线程句柄。
    // SAFETY: `thread_handle` 为有效挂起主线程句柄。
    let prev_suspend = unsafe { ResumeThread(thread_handle.raw()) };
    if prev_suspend == u32::MAX {
        let last_err = UninstallError::from_last_win32("ResumeThread");
        // SAFETY: 恢复线程失败，终止尚挂起的子进程防止泄漏。
        unsafe {
            let _ = TerminateProcess(proc_handle.raw(), 1);
        }
        return Err(last_err);
    }
    drop(thread_handle);

    // 6) 等待 IOCP 上报告 `JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO`，同时统计进程树创建数量与峰值。
    let mut active_processes: u32 = 0;
    let mut peak_processes: u32 = 0;
    let mut total_processes_spawned: u32 = 0;
    let mut timed_out = false;
    let mut cancelled = false;
    let wait_timeout_hresult = WIN32_ERROR(WAIT_TIMEOUT.0).to_hresult();

    loop {
        if let Some(cancel) = &opts.cancel
            && cancel.load(Ordering::Relaxed)
        {
            cancelled = true;
            break;
        }

        let wait_ms = match opts.timeout {
            Some(limit) => {
                let elapsed = started.elapsed();
                if elapsed >= limit {
                    timed_out = true;
                    break;
                }
                let remaining_ms = limit
                    .saturating_sub(elapsed)
                    .as_millis()
                    .clamp(1, u32::MAX as u128 - 1) as u32;
                if opts.cancel.is_some() {
                    remaining_ms.min(CANCEL_POLL_INTERVAL_MS)
                } else {
                    remaining_ms
                }
            }
            None => {
                if opts.cancel.is_some() {
                    CANCEL_POLL_INTERVAL_MS
                } else {
                    INFINITE
                }
            }
        };

        let mut msg_id: u32 = 0;
        let mut completion_key: usize = 0;
        let mut overlapped_ptr: *mut OVERLAPPED = std::ptr::null_mut();

        // SAFETY: `iocp` 为有效的完成端口句柄，输出参数均为有效可写栈变量；
        // 注意对于 Job Object 通知，`overlapped_ptr` 装载的是进程 PID 等标量信息而非指针，严禁解引用。
        let status = unsafe {
            GetQueuedCompletionStatus(
                iocp.raw(),
                &raw mut msg_id,
                &raw mut completion_key,
                &raw mut overlapped_ptr,
                wait_ms,
            )
        };

        match status {
            Ok(()) => {
                if completion_key != JOB_COMPLETION_KEY {
                    continue;
                }
                match msg_id {
                    JOB_OBJECT_MSG_NEW_PROCESS => {
                        total_processes_spawned = total_processes_spawned.saturating_add(1);
                        active_processes = active_processes.saturating_add(1);
                        peak_processes = peak_processes.max(active_processes);
                    }
                    JOB_OBJECT_MSG_EXIT_PROCESS | JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS => {
                        active_processes = active_processes.saturating_sub(1);
                    }
                    JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO => {
                        break;
                    }
                    _ => {}
                }
            }
            Err(err) if err.code() == wait_timeout_hresult => {
                continue;
            }
            Err(err) => {
                return Err(UninstallError::from_win32_error(
                    "GetQueuedCompletionStatus",
                    err,
                ));
            }
        }
    }

    if !timed_out && !cancelled {
        total_processes_spawned = total_processes_spawned.max(1);
        peak_processes = peak_processes.max(1);
        // 进程树归零后略等 50ms 确保内核对象完成根进程退出码刷新。
        // SAFETY: `proc_handle` 为有效进程内核句柄。
        unsafe {
            let _ = WaitForSingleObject(proc_handle.raw(), 50);
        }
    }

    let mut root_exit_code = STILL_ACTIVE.0 as u32;
    // SAFETY: `proc_handle` 为有效进程句柄，`root_exit_code` 指向有效可写 `u32`。
    if let Err(err) = unsafe { GetExitCodeProcess(proc_handle.raw(), &raw mut root_exit_code) }
        && !timed_out
        && !cancelled
    {
        return Err(UninstallError::from_win32_error("GetExitCodeProcess", err));
    }

    let elapsed = started.elapsed();
    let completion_status = if cancelled {
        UninstallCompletionStatus::CancelledOrStillPresent
    } else if timed_out {
        UninstallCompletionStatus::Unknown
    } else if root_exit_code == 0 {
        UninstallCompletionStatus::Completed
    } else {
        UninstallCompletionStatus::Unknown
    };

    Ok(RunOutcome {
        root_exit_code,
        peak_processes,
        total_processes_spawned,
        elapsed,
        timed_out,
        cancelled,
        used_elevation: false,
        uninstall_key_gone: None,
        install_dir_quiet: None,
        completion_status,
    })
}

fn resolve_application_name_for_create_process(raw_file: &str) -> Option<String> {
    let trimmed = raw_file.trim().trim_matches('"').trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    let p = Path::new(trimmed);
    if p.is_absolute() {
        return Some(trimmed.to_owned());
    }
    // 对无路径前缀的常见 Windows 系统二进制，显式锚定到 System32 / WindowsPowerShell 绝对路径。
    if !trimmed.contains('\\') && !trimmed.contains('/') {
        let lower = trimmed.to_ascii_lowercase();
        let sys_root = std::env::var_os("SystemRoot").or_else(|| std::env::var_os("windir"))?;
        let sys32 = PathBuf::from(sys_root).join("System32");
        let candidate = match lower.as_str() {
            "msiexec" | "msiexec.exe" => sys32.join("msiexec.exe"),
            "cmd" | "cmd.exe" => sys32.join("cmd.exe"),
            "powershell" | "powershell.exe" => sys32
                .join("WindowsPowerShell")
                .join("v1.0")
                .join("powershell.exe"),
            "rundll32" | "rundll32.exe" => sys32.join("rundll32.exe"),
            "regsvr32" | "regsvr32.exe" => sys32.join("regsvr32.exe"),
            "reg" | "reg.exe" => sys32.join("reg.exe"),
            "sc" | "sc.exe" => sys32.join("sc.exe"),
            "schtasks" | "schtasks.exe" => sys32.join("schtasks.exe"),
            "netsh" | "netsh.exe" => sys32.join("netsh.exe"),
            _ => return None,
        };
        if candidate.is_file() {
            return Some(candidate.to_string_lossy().into_owned());
        }
    }
    None
}

fn run_via_worker(
    spec: &CommandSpec,
    opts: &RunOptions,
    client: &ElevatedClient,
) -> Result<RunOutcome, UninstallError> {
    let timeout_ms = opts
        .timeout
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let req = Request::RunProcessAndWait {
        file: spec.file.clone(),
        params: spec.params.clone(),
        working_dir: spec.working_dir.clone(),
        timeout_ms,
        wait_msi_mutex: opts.wait_msi_mutex || is_msi_command(spec),
    };

    let resp = match client.call(req) {
        Ok(resp) => resp,
        Err(IpcError::RemoteError {
            code: IPC_ERR_CODE_MSI_BUSY,
            ..
        }) => return Err(UninstallError::MsiBusy),
        Err(err) => return Err(UninstallError::Ipc(err)),
    };

    match resp {
        Response::ProcessWaitResult {
            exit_code,
            peak_processes,
            total_processes_spawned,
            elapsed_ms,
            timed_out,
            cancelled,
            note: _,
        } => {
            let completion_status = if cancelled {
                UninstallCompletionStatus::CancelledOrStillPresent
            } else if timed_out {
                UninstallCompletionStatus::Unknown
            } else if exit_code == 0 {
                UninstallCompletionStatus::Completed
            } else {
                UninstallCompletionStatus::Unknown
            };
            Ok(RunOutcome {
                root_exit_code: exit_code,
                peak_processes,
                total_processes_spawned,
                elapsed: Duration::from_millis(elapsed_ms),
                timed_out,
                cancelled,
                used_elevation: true,
                uninstall_key_gone: None,
                install_dir_quiet: None,
                completion_status,
            })
        }
        other => Err(UninstallError::Ipc(IpcError::InvalidArgument(format!(
            "收到非预期 IPC 响应：{other:?}"
        )))),
    }
}

/// 进程树退出后的兜底核验：检查目标 `Uninstall` 键是否已消失，以及 `install_location` 是否经历 `1.5s` 写入静默期。
pub fn verify_completion_fallback(
    spec: &CommandSpec,
    opts: &RunOptions,
    timed_out: bool,
    cancelled: bool,
    root_exit_code: u32,
) -> CompletionFallback {
    let uninstall_key_gone = probe_uninstall_key_gone(spec);

    let install_dir_quiet = if !opts.verify_quiet_period || timed_out || cancelled {
        None
    } else {
        spec.install_location
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|dir| wait_for_dir_quiet(Path::new(dir), opts.cancel.as_deref()))
    };

    let status = compute_completion_status(
        timed_out,
        cancelled,
        root_exit_code,
        uninstall_key_gone,
        install_dir_quiet,
    );

    CompletionFallback {
        uninstall_key_gone,
        install_dir_quiet,
        status,
    }
}

fn compute_completion_status(
    timed_out: bool,
    cancelled: bool,
    root_exit_code: u32,
    uninstall_key_gone: Option<bool>,
    install_dir_quiet: Option<bool>,
) -> UninstallCompletionStatus {
    if cancelled {
        return UninstallCompletionStatus::CancelledOrStillPresent;
    }
    if timed_out {
        return UninstallCompletionStatus::Unknown;
    }
    match uninstall_key_gone {
        Some(false) => UninstallCompletionStatus::CancelledOrStillPresent,
        Some(true) => {
            if install_dir_quiet == Some(false) {
                UninstallCompletionStatus::Unknown
            } else {
                UninstallCompletionStatus::Completed
            }
        }
        None => {
            if root_exit_code == 0 && install_dir_quiet != Some(false) {
                UninstallCompletionStatus::Completed
            } else {
                UninstallCompletionStatus::Unknown
            }
        }
    }
}

fn probe_uninstall_key_gone(spec: &CommandSpec) -> Option<bool> {
    let raw_path = spec
        .uninstall_registry_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())?;

    let (scope, subkey) = resolve_registry_target(spec.uninstall_scope, raw_path)?;
    let exists = match scope {
        Scope::MachineX64 => LOCAL_MACHINE
            .options()
            .read()
            .wow64_64()
            .open(subkey)
            .is_ok(),
        Scope::MachineX86 => LOCAL_MACHINE
            .options()
            .read()
            .wow64_32()
            .open(subkey)
            .is_ok(),
        Scope::User => CURRENT_USER.options().read().open(subkey).is_ok(),
    };
    Some(!exists)
}

fn resolve_registry_target(
    explicit_scope: Option<Scope>,
    raw_path: &str,
) -> Option<(Scope, String)> {
    let trimmed = raw_path.trim().trim_matches('\\');
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();

    if let Some(rest) = lower
        .strip_prefix("hklm\\")
        .or_else(|| lower.strip_prefix("hkey_local_machine\\"))
    {
        let offset = trimmed.len() - rest.len();
        let orig_rest = &trimmed[offset..];
        if let Some(wow_rest) = rest.strip_prefix("software\\wow6432node\\") {
            let wow_offset = orig_rest.len() - wow_rest.len();
            let subkey = format!("SOFTWARE\\{}", &orig_rest[wow_offset..]);
            return Some((explicit_scope.unwrap_or(Scope::MachineX86), subkey));
        }
        return Some((
            explicit_scope.unwrap_or(Scope::MachineX64),
            orig_rest.to_owned(),
        ));
    }

    if let Some(rest) = lower
        .strip_prefix("hkcu\\")
        .or_else(|| lower.strip_prefix("hkey_current_user\\"))
    {
        let offset = trimmed.len() - rest.len();
        return Some((Scope::User, trimmed[offset..].to_owned()));
    }

    explicit_scope.map(|scope| {
        if scope == Scope::MachineX86
            && let Some(wow_rest) = lower.strip_prefix("software\\wow6432node\\")
        {
            let offset = trimmed.len() - wow_rest.len();
            return (scope, format!("SOFTWARE\\{}", &trimmed[offset..]));
        }
        (scope, trimmed.to_owned())
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DirActivitySnapshot {
    exists: bool,
    entry_count: usize,
    total_bytes: u64,
    latest_modified: Option<SystemTime>,
}

fn capture_dir_snapshot(root: &Path) -> DirActivitySnapshot {
    if !root.exists() {
        return DirActivitySnapshot {
            exists: false,
            entry_count: 0,
            total_bytes: 0,
            latest_modified: None,
        };
    }

    let mut stack = vec![(root.to_path_buf(), 0usize)];
    let mut entry_count = 0usize;
    let mut total_bytes = 0u64;
    let mut latest_modified: Option<SystemTime> = None;

    while let Some((dir, depth)) = stack.pop() {
        if depth > QUIET_SNAPSHOT_MAX_DEPTH || entry_count >= QUIET_SNAPSHOT_MAX_ENTRIES {
            break;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if entry_count >= QUIET_SNAPSHOT_MAX_ENTRIES {
                break;
            }
            let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                continue;
            };
            entry_count += 1;
            if let Ok(mtime) = meta.modified() {
                latest_modified = Some(latest_modified.map_or(mtime, |prev| prev.max(mtime)));
            }
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_file() {
                total_bytes = total_bytes.saturating_add(meta.len());
            } else if meta.is_dir() && depth < QUIET_SNAPSHOT_MAX_DEPTH {
                stack.push((entry.path(), depth + 1));
            }
        }
    }

    DirActivitySnapshot {
        exists: true,
        entry_count,
        total_bytes,
        latest_modified,
    }
}

fn wait_for_dir_quiet(dir: &Path, cancel: Option<&AtomicBool>) -> bool {
    let mut prev = capture_dir_snapshot(dir);
    if !prev.exists {
        return true;
    }

    for _ in 0..QUIET_PERIOD_MAX_ROUNDS {
        if sleep_interruptible(QUIET_PERIOD_DURATION, cancel) {
            return false;
        }
        let next = capture_dir_snapshot(dir);
        if !next.exists {
            return true;
        }
        if next == prev {
            return true;
        }
        prev = next;
    }

    false
}

pub(crate) fn sleep_interruptible(total: Duration, cancel: Option<&AtomicBool>) -> bool {
    let start = Instant::now();
    while start.elapsed() < total {
        if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return true;
        }
        let remaining = total.saturating_sub(start.elapsed());
        std::thread::sleep(remaining.min(Duration::from_millis(100)));
    }
    cancel.is_some_and(|flag| flag.load(Ordering::Relaxed))
}

fn build_command_line(file: &str, params: &str) -> String {
    let file_trimmed = file.trim();
    let quoted_file = if file_trimmed.starts_with('"') && file_trimmed.ends_with('"') {
        file_trimmed.to_owned()
    } else if file_trimmed.chars().any(char::is_whitespace) {
        format!("\"{file_trimmed}\"")
    } else {
        file_trimmed.to_owned()
    };
    let params_trimmed = params.trim();
    if params_trimmed.is_empty() {
        quoted_file
    } else {
        format!("{quoted_file} {params_trimmed}")
    }
}

pub(crate) fn is_current_process_elevated() -> bool {
    let mut raw_token = HANDLE::default();
    // SAFETY: `GetCurrentProcess()` 返回当前进程伪句柄，无需释放；`raw_token` 交由 `OwnedHandle` 管理。
    let open_ok =
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) }.is_ok();
    if !open_ok {
        return false;
    }
    let Some(token) = OwnedHandle::from_raw(raw_token) else {
        return false;
    };

    let mut elevation = TOKEN_ELEVATION::default();
    let mut ret_len = 0u32;
    // SAFETY: `token` 为有效令牌句柄，`elevation` 尺寸与缓冲区匹配。
    let query_ok = unsafe {
        GetTokenInformation(
            token.raw(),
            TokenElevation,
            Some((&raw mut elevation).cast()),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
    }
    .is_ok();

    query_ok && elevation.TokenIsElevated != 0
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use windows::Win32::System::Threading::CreateMutexW;
    use windows_registry::CURRENT_USER;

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

    struct TestRegKeyGuard {
        subkey: String,
    }

    impl TestRegKeyGuard {
        fn create(case_name: &str) -> Self {
            let root_path = r"Software\FastUninstallerTest";
            let root = CURRENT_USER
                .create(root_path)
                .expect("创建 HKCU 测试根键失败");
            let child = root.create(case_name).expect("创建 HKCU 测试子键失败");
            child
                .set_string("DisplayName", "Test App")
                .expect("写入测试值失败");
            Self {
                subkey: format!(r"{root_path}\{case_name}"),
            }
        }
    }

    impl Drop for TestRegKeyGuard {
        fn drop(&mut self) {
            if let Some((_, leaf)) = self.subkey.rsplit_once('\\')
                && let Ok(root) = CURRENT_USER
                    .options()
                    .read()
                    .write()
                    .open(r"Software\FastUninstallerTest")
            {
                let _ = root.remove_tree(leaf);
            }
        }
    }

    #[test]
    fn job_object_waits_for_detached_child_process_tree() {
        let spec = CommandSpec {
            file: "cmd.exe".to_owned(),
            params: "/c start /b ping -n 3 127.0.0.1 >nul".to_owned(),
            ..Default::default()
        };
        let opts = RunOptions {
            timeout: Some(Duration::from_secs(15)),
            verify_quiet_period: false,
            wait_msi_mutex: false,
            ..Default::default()
        };

        let outcome = run_and_wait_tree(&spec, &opts, None).expect("运行进程树失败");
        eprintln!(
            "[P1-2 实测] JobObject 进程树等待：elapsed={:?}, total_spawned={}, peak={}, root_exit_code={}",
            outcome.elapsed,
            outcome.total_processes_spawned,
            outcome.peak_processes,
            outcome.root_exit_code
        );
        assert!(!outcome.timed_out, "不应超时：{outcome:?}");
        assert!(!outcome.cancelled, "不应被取消：{outcome:?}");
        assert!(!outcome.used_elevation);
        assert_eq!(outcome.root_exit_code, 0);
        assert!(
            outcome.total_processes_spawned >= 2,
            "应当捕获到父进程与派生子进程（actual={}）",
            outcome.total_processes_spawned
        );
        assert!(
            outcome.elapsed >= Duration::from_millis(1200),
            "应当等到子进程结束才返回，实际仅耗时 {:?}",
            outcome.elapsed
        );
        assert_eq!(
            outcome.completion_status,
            UninstallCompletionStatus::Completed
        );
    }

    #[test]
    fn cancel_stops_waiting_promptly_without_error() {
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_trigger = Arc::clone(&cancel);

        // 子进程仅存活约 2 秒后自行退出，避免在测试结束后遗留长驻进程。
        let spec = CommandSpec {
            file: "cmd.exe".to_owned(),
            params: "/c ping -n 3 127.0.0.1 >nul".to_owned(),
            ..Default::default()
        };
        let opts = RunOptions {
            timeout: Some(Duration::from_secs(10)),
            cancel: Some(cancel),
            verify_quiet_period: false,
            wait_msi_mutex: false,
            ..Default::default()
        };

        let trigger_thread = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            cancel_trigger.store(true, Ordering::Relaxed);
        });

        let outcome = run_and_wait_tree(&spec, &opts, None).expect("取消等待不应返回 Err");
        trigger_thread.join().expect("触发取消线程异常");
        eprintln!(
            "[P1-2 实测] 取消等待：elapsed={:?}, cancelled={}, status={:?}",
            outcome.elapsed, outcome.cancelled, outcome.completion_status
        );

        assert!(outcome.cancelled, "应当标记为已取消：{outcome:?}");
        assert!(!outcome.timed_out);
        assert_eq!(
            outcome.completion_status,
            UninstallCompletionStatus::CancelledOrStillPresent
        );
        assert!(
            outcome.elapsed < Duration::from_millis(1200),
            "取消后应当迅速返回，实际耗时 {:?}",
            outcome.elapsed
        );
    }

    #[test]
    fn timeout_returns_unknown_completion_status() {
        let spec = CommandSpec {
            file: "cmd.exe".to_owned(),
            params: "/c ping -n 4 127.0.0.1 >nul".to_owned(),
            ..Default::default()
        };
        let opts = RunOptions {
            timeout: Some(Duration::from_millis(250)),
            verify_quiet_period: false,
            wait_msi_mutex: false,
            ..Default::default()
        };

        let outcome = run_and_wait_tree(&spec, &opts, None).expect("超时等待不应报错崩溃");
        assert!(outcome.timed_out, "应当标记 timed_out：{outcome:?}");
        assert!(!outcome.cancelled);
        assert_eq!(
            outcome.completion_status,
            UninstallCompletionStatus::Unknown
        );
        assert!(outcome.elapsed < Duration::from_millis(1200));
    }

    #[test]
    fn msi_command_and_mutex_detection_work() {
        let msi_spec = CommandSpec {
            file: r"C:\Windows\System32\msiexec.exe".to_owned(),
            params: "/x {11111111-2222-3333-4444-555555555555}".to_owned(),
            ..Default::default()
        };
        assert!(is_msi_command(&msi_spec));

        let non_msi_spec = CommandSpec {
            file: r"C:\Program Files\Demo\uninst.exe".to_owned(),
            params: "/S".to_owned(),
            ..Default::default()
        };
        assert!(!is_msi_command(&non_msi_spec));

        let mutex_name = format!(
            r"Local\FastUninstallerTest_MsiMutex_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        );
        assert!(!is_named_mutex_present(&mutex_name));

        let mutex_h = HSTRING::from(mutex_name.as_str());
        // SAFETY: 在 `Local\` 命名空间创建临时测试互斥量，并交由 `OwnedHandle` 自动释放。
        let raw_mutex = unsafe { CreateMutexW(None, false, &mutex_h) }.expect("创建测试互斥量失败");
        let mutex_guard = OwnedHandle::from_raw(raw_mutex).expect("互斥量句柄无效");
        assert!(is_named_mutex_present(&mutex_name));
        drop(mutex_guard);
        assert!(!is_named_mutex_present(&mutex_name));
    }

    #[test]
    fn completion_fallback_checks_hkcu_key_and_quiet_dir() {
        let dir_guard = TempDirGuard::new("fu_quiet_test");
        fs::write(dir_guard.0.join("app.txt"), b"hello").expect("写入测试文件失败");
        let reg_guard = TestRegKeyGuard::create(&format!(
            "runner_case_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));

        let mut spec = CommandSpec {
            file: "cmd.exe".to_owned(),
            params: "/c exit 0".to_owned(),
            uninstall_registry_path: Some(format!("HKCU\\{}", reg_guard.subkey)),
            uninstall_scope: Some(Scope::User),
            install_location: Some(dir_guard.0.to_string_lossy().into_owned()),
            ..Default::default()
        };

        // 注册表键尚在 -> CancelledOrStillPresent
        let opts_no_sleep = RunOptions {
            verify_quiet_period: false,
            wait_msi_mutex: false,
            ..Default::default()
        };
        let still_present = verify_completion_fallback(&spec, &opts_no_sleep, false, false, 0);
        assert_eq!(still_present.uninstall_key_gone, Some(false));
        assert_eq!(
            still_present.status,
            UninstallCompletionStatus::CancelledOrStillPresent
        );

        // 移除测试注册表键并验证 1.5s 静默期 -> Completed
        if let Some((_, leaf)) = reg_guard.subkey.rsplit_once('\\') {
            let root = CURRENT_USER
                .options()
                .read()
                .write()
                .open(r"Software\FastUninstallerTest")
                .expect("打开测试根键失败");
            root.remove_tree(leaf).expect("删除测试子键失败");
        }
        let opts_with_quiet = RunOptions {
            verify_quiet_period: true,
            wait_msi_mutex: false,
            ..Default::default()
        };
        let completed = verify_completion_fallback(&spec, &opts_with_quiet, false, false, 0);
        assert_eq!(completed.uninstall_key_gone, Some(true));
        assert_eq!(completed.install_dir_quiet, Some(true));
        assert_eq!(completed.status, UninstallCompletionStatus::Completed);

        // 验证 WOW64 路径归一化也能正确解析
        spec.uninstall_scope = Some(Scope::MachineX86);
        let parsed = resolve_registry_target(
            spec.uninstall_scope,
            r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Demo",
        )
        .expect("应成功解析 WOW64 路径");
        assert_eq!(parsed.0, Scope::MachineX86);
        assert_eq!(
            parsed.1,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Demo"
        );
    }

    #[test]
    fn run_and_wait_tree_delegates_hklm_to_elevated_client() {
        use crate::ipc::client::server_verify_handshake;
        use crate::ipc::pipe::{NamedPipeServer, PipeStream, random_hex_128};
        use crate::ipc::protocol::{
            PROTOCOL_VERSION, RequestEnvelope, ResponseEnvelope, UserContext, read_frame,
            write_frame,
        };

        let ctx = UserContext::capture_current().expect("采集用户上下文失败");
        let rand = random_hex_128().expect("生成随机后缀失败");
        let pipe_name = format!(
            r"\\.\pipe\FastUninstallerTest_runner_{}_{}",
            std::process::id(),
            rand
        );
        let token = random_hex_128().expect("生成令牌失败");

        let mut server = NamedPipeServer::create(&pipe_name, &ctx.user_sid).expect("创建管道失败");
        let server_token = token.clone();
        let server_thread = std::thread::spawn(move || {
            let mut pipe = server
                .accept(Some(std::process::id()), Duration::from_secs(5))
                .expect("服务端接收连接失败");
            server_verify_handshake(&mut pipe, &server_token, Duration::from_secs(5))
                .expect("握手失败");

            let req: RequestEnvelope = read_frame(&mut pipe).expect("读取请求失败");
            let outcome = match req.payload {
                Request::RunProcessAndWait {
                    file,
                    params,
                    working_dir,
                    timeout_ms,
                    wait_msi_mutex: _,
                } => {
                    let spec = CommandSpec {
                        file,
                        params,
                        working_dir,
                        ..Default::default()
                    };
                    let opts = RunOptions {
                        timeout: timeout_ms.map(Duration::from_millis),
                        cancel: None,
                        allow_elevation_via_worker: false,
                        wait_msi_mutex: false,
                        verify_quiet_period: false,
                    };
                    run_local_process_tree(&spec, &opts).expect("服务端本地运行进程树失败")
                }
                other => panic!("非预期请求：{other:?}"),
            };

            write_frame(
                &mut pipe,
                &ResponseEnvelope {
                    version: PROTOCOL_VERSION,
                    id: req.id,
                    payload: Response::ProcessWaitResult {
                        exit_code: outcome.root_exit_code,
                        peak_processes: outcome.peak_processes,
                        total_processes_spawned: outcome.total_processes_spawned,
                        elapsed_ms: u64::try_from(outcome.elapsed.as_millis()).unwrap_or(u64::MAX),
                        timed_out: outcome.timed_out,
                        cancelled: outcome.cancelled,
                        note: "ok".to_owned(),
                    },
                },
            )
            .expect("回写执行结果失败");

            let shutdown_req: RequestEnvelope = read_frame(&mut pipe).expect("读取关闭请求失败");
            assert_eq!(shutdown_req.payload, Request::Shutdown);
            write_frame(
                &mut pipe,
                &ResponseEnvelope {
                    version: PROTOCOL_VERSION,
                    id: shutdown_req.id,
                    payload: Response::Ack,
                },
            )
            .expect("回写关闭确认失败");
        });

        let mut client_pipe =
            PipeStream::connect(&pipe_name, Duration::from_secs(5)).expect("连接测试管道失败");
        write_frame(
            &mut client_pipe,
            &RequestEnvelope {
                version: PROTOCOL_VERSION,
                id: 1,
                user_ctx: ctx,
                payload: Request::Handshake { token },
            },
        )
        .expect("发送握手失败");
        let ack: ResponseEnvelope = read_frame(&mut client_pipe).expect("读取握手确认失败");
        assert_eq!(ack.payload, Response::Ack);

        let client = ElevatedClient::new();
        client.install_test_session(client_pipe);

        let spec = CommandSpec {
            file: "cmd.exe".to_owned(),
            params: "/c exit 0".to_owned(),
            uninstall_scope: Some(Scope::MachineX64),
            ..Default::default()
        };
        let opts = RunOptions {
            timeout: Some(Duration::from_secs(5)),
            allow_elevation_via_worker: true,
            wait_msi_mutex: false,
            verify_quiet_period: false,
            ..Default::default()
        };

        // 直接验证 `run_via_worker` 将命令转发至提权 Worker 管道并解包进程树等待结果，
        // 避免测试结果因运行环境本身是否已提权而产生不确定性。
        let outcome = run_via_worker(&spec, &opts, &client).expect("委托执行应当成功");
        assert!(outcome.used_elevation);
        assert_eq!(outcome.root_exit_code, 0);
        assert!(outcome.total_processes_spawned >= 1);
        assert_eq!(
            outcome.completion_status,
            UninstallCompletionStatus::Completed
        );

        client.shutdown().expect("关闭测试客户端失败");
        server_thread.join().expect("服务端线程异常");
    }
}
