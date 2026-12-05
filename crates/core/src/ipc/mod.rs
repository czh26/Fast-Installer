//! UI 主进程与提权 Worker 子进程之间的安全 IPC 模块。
//!
//! - [`protocol`]：协议版本、`UserContext`、`Request` / `Response` 信封及帧编解码
//! - [`pipe`]：CSPRNG 随机命名管道、SDDL DACL 安全描述符、`PIPE_REJECT_REMOTE_CLIENTS` 与客户端 PID 校验
//! - [`client`]：主进程侧线程安全 [`ElevatedClient`]（按需 `runas` 拉起、单次 UAC、断线透明重建）

pub mod client;
pub mod pipe;
pub mod protocol;

pub use crate::leftovers::mft::{
    worker_exec_mft_build_or_refresh, worker_exec_mft_discover_portable_dirs,
    worker_exec_mft_query_leftovers, worker_exec_mft_release,
};
pub use crate::unlock::{
    worker_exec_unlock_close_handle, worker_exec_unlock_deep_probe, worker_exec_unlock_end_process,
    worker_exec_unlock_move_or_rename, worker_exec_unlock_rename_on_reboot,
    worker_exec_unlock_restart_explorer,
};
pub use client::ElevatedClient;
pub use protocol::{
    IpcFileOpMode, IpcMftSearchMatch, IpcMftSessionSummary, IpcRegKeyEntry, IpcRegValue,
    IpcUsnFileEvent, IpcUsnFileId, IpcVolumeMftStatus, IpcVolumeUsnCursor, IpcVolumeUsnDelta,
    IpcVolumeUsnState, MAX_FRAME_SIZE, PROTOCOL_VERSION, RegistryHive, RegistryView, Request,
    RequestEnvelope, Response, ResponseEnvelope, UserContext,
};

use std::mem::size_of;
use std::path::Path;

use thiserror::Error;
use windows::Win32::Foundation::{
    CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_NOT_ALL_ASSIGNED, HANDLE,
    HLOCAL, LocalFree, WAIT_OBJECT_0,
};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::{
    AdjustTokenPrivileges, GetTokenInformation, ImpersonateSelf, LUID_AND_ATTRIBUTES,
    LookupPrivilegeValueW, RevertToSelf, SE_BACKUP_NAME, SE_DEBUG_NAME, SE_PRIVILEGE_ENABLED,
    SE_RESTORE_NAME, SecurityImpersonation, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    TOKEN_USER, TokenUser,
};
use windows::Win32::Storage::FileSystem::DELETE;
use windows::Win32::System::Services::{
    OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfigW, SC_MANAGER_CONNECT,
    SERVICE_BOOT_START, SERVICE_ERROR_SEVERE, SERVICE_QUERY_CONFIG, SERVICE_SYSTEM_START,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, INFINITE, OpenProcess, OpenProcessToken, OpenThreadToken,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, WaitForSingleObject,
};
use windows::core::{Error as WinError, HSTRING, PCWSTR, PWSTR};
use windows_registry::{Key, LOCAL_MACHINE, USERS};

/// IPC 与提权 Worker 相关错误。
#[derive(Debug, Error)]
pub enum IpcError {
    #[error("IPC I/O 错误：{0}")]
    Io(#[from] std::io::Error),

    #[error("Windows 系统调用失败（{context}，错误码 {code:#010x}）：{message}")]
    Win32 {
        context: &'static str,
        code: u32,
        message: String,
    },

    #[error("IPC 消息序列化失败：{0}")]
    Serialize(String),

    #[error("IPC 消息反序列化失败：{0}")]
    Deserialize(String),

    #[error("IPC 数据帧超出最大长度限制：{size} 字节（上限 {max} 字节）")]
    FrameTooLarge { size: usize, max: usize },

    #[error("IPC 协议版本不匹配：期望 v{expected}，收到 v{actual}")]
    ProtocolVersionMismatch { expected: u32, actual: u32 },

    #[error("IPC 响应请求 ID 不匹配：期望 {expected}，收到 {actual}")]
    RequestIdMismatch { expected: u64, actual: u64 },

    #[error("已取消提权")]
    ElevationCancelled,

    #[error("提权工作进程身份校验失败：{0}")]
    AuthenticationFailed(String),

    #[error("命名管道客户端进程 PID 不匹配：期望 {expected}，实际 {actual}")]
    ClientPidMismatch { expected: u32, actual: u32 },

    #[error("提权工作进程在建立连接前提前退出（退出码：{exit_code:?}）")]
    WorkerExitedEarly { exit_code: Option<u32> },

    #[error("等待提权工作进程连接超时")]
    ConnectTimeout,

    #[error("IPC 命名管道连接已断开")]
    Disconnected,

    #[error("提权工作进程空闲超时")]
    IdleTimeout,

    #[error("提权工作进程返回错误（错误码 {code}）：{message}")]
    RemoteError { code: u32, message: String },

    #[error("非法 IPC 请求参数：{0}")]
    InvalidArgument(String),

    #[error("安全策略拒绝操作受保护目标：{0}")]
    ProtectedTarget(String),

    #[error("采集当前用户上下文失败：{0}")]
    UserContextCapture(String),
}

impl IpcError {
    pub(crate) fn from_win32_error(context: &'static str, err: WinError) -> Self {
        Self::Win32 {
            context,
            code: err.code().0 as u32,
            message: err.message(),
        }
    }

    pub(crate) fn from_last_win32(context: &'static str) -> Self {
        Self::from_win32_error(context, WinError::from_thread())
    }
}

/// Win32 内核句柄的 RAII 包装，析构时自动关闭。
#[derive(Debug)]
pub(crate) struct OwnedHandle(HANDLE);

// SAFETY: Win32 内核句柄在进程内线程间传递安全，I/O 句柄仅在 `&mut` 或互斥锁保护下读写。
unsafe impl Send for OwnedHandle {}
// SAFETY: 对外部仅暴露只读句柄值用于等待/查询，释放仅发生于唯一所有者 Drop 时。
unsafe impl Sync for OwnedHandle {}

impl OwnedHandle {
    pub(crate) fn from_raw(handle: HANDLE) -> Option<Self> {
        if handle.is_invalid() || handle.0.is_null() {
            None
        } else {
            Some(Self(handle))
        }
    }

    pub(crate) fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            // SAFETY: `self.0` 为有效且尚未关闭的 Win32 内核句柄。
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// 常量时间字节切片比较，避免令牌比对泄露长度之外的时序信息。
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// 在当前进程令牌中尝试开启提权 Worker 所需的系统特权。
///
/// 会依次尝试开启 `SeBackupPrivilege`、`SeRestorePrivilege`、`SeDebugPrivilege`，
/// 并将每项结果返回给调用方（外层应按「失败仅记录日志不中断」原则处理）。
pub fn enable_worker_privileges() -> Vec<(&'static str, Result<(), IpcError>)> {
    const PRIVILEGES: [(&str, PCWSTR); 3] = [
        ("SeBackupPrivilege", SE_BACKUP_NAME),
        ("SeRestorePrivilege", SE_RESTORE_NAME),
        ("SeDebugPrivilege", SE_DEBUG_NAME),
    ];

    PRIVILEGES
        .into_iter()
        .map(|(label, priv_name)| (label, enable_single_privilege(label, priv_name)))
        .collect()
}

pub(crate) fn enable_single_privilege(
    label: &'static str,
    priv_name: PCWSTR,
) -> Result<(), IpcError> {
    let mut raw_token = HANDLE::default();
    // SAFETY: `GetCurrentProcess()` 返回伪句柄，`raw_token` 立即交由 `OwnedHandle` 接管关闭。
    unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut raw_token,
        )
        .map_err(|e| IpcError::from_win32_error("OpenProcessToken", e))?;
    }
    let token = OwnedHandle::from_raw(raw_token).ok_or_else(|| IpcError::Win32 {
        context: "OpenProcessToken",
        code: 0,
        message: "返回无效令牌句柄".to_owned(),
    })?;

    let mut luid = windows::Win32::Foundation::LUID::default();
    // SAFETY: `priv_name` 为静态 `'static` 宽字符常量，`luid` 指向有效栈内存。
    unsafe {
        LookupPrivilegeValueW(PCWSTR::null(), priv_name, &mut luid)
            .map_err(|e| IpcError::from_win32_error("LookupPrivilegeValueW", e))?;
    }

    let tp = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    // SAFETY: `token` 为有效令牌句柄且具备 `TOKEN_ADJUST_PRIVILEGES`，`tp` 为单元素合法结构体。
    unsafe {
        AdjustTokenPrivileges(token.raw(), false, Some(&tp), 0, None, None)
            .map_err(|e| IpcError::from_win32_error("AdjustTokenPrivileges", e))?;
    }

    let last = WinError::from_thread();
    if last.code() == ERROR_NOT_ALL_ASSIGNED.to_hresult() {
        return Err(IpcError::Win32 {
            context: label,
            code: ERROR_NOT_ALL_ASSIGNED.0,
            message: format!("当前令牌未持有或未能分配特权 {label}"),
        });
    }
    Ok(())
}

/// 线程级按需瞬时特权 RAII 守卫。
///
/// 通过 `ImpersonateSelf(SecurityImpersonation)` 创建当前线程模拟令牌并仅在该线程令牌上启用所需特权，
/// 离开作用域时立即 `RevertToSelf()` 还原。这样进程主令牌始终保持特权禁用状态，
/// `RunProcessAndWait` 通过 `CreateProcessW` 拉起的第三方卸载器绝不会继承 `SeDebug`/`SeRestore`/`SeBackup` 特权。
pub struct ScopedThreadPrivilege {
    impersonating: bool,
}

impl ScopedThreadPrivilege {
    /// 仅在当前线程上临时启用指定单个特权（离开作用域自动撤销）。
    pub fn enable(label: &'static str, priv_name: PCWSTR) -> Result<Self, IpcError> {
        // SAFETY: `ImpersonateSelf` 基于当前进程主令牌复制线程级模拟令牌，无外部指针风险。
        unsafe {
            ImpersonateSelf(SecurityImpersonation)
                .map_err(|e| IpcError::from_win32_error("ImpersonateSelf", e))?;
        }
        let guard = Self {
            impersonating: true,
        };

        let mut raw_token = HANDLE::default();
        // SAFETY: `GetCurrentThread()` 为伪句柄，使用 `open_as_self = true` 打开当前线程模拟令牌。
        let open_res = unsafe {
            OpenThreadToken(
                GetCurrentThread(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                true,
                &mut raw_token,
            )
        };
        if let Err(err) = open_res {
            drop(guard);
            return Err(IpcError::from_win32_error("OpenThreadToken", err));
        }
        let Some(token) = OwnedHandle::from_raw(raw_token) else {
            drop(guard);
            return Err(IpcError::Win32 {
                context: "OpenThreadToken",
                code: 0,
                message: "返回无效线程令牌句柄".to_owned(),
            });
        };

        let mut luid = windows::Win32::Foundation::LUID::default();
        // SAFETY: `priv_name` 为 `'static` 宽字符常量，`luid` 指向有效栈内存。
        if let Err(err) = unsafe { LookupPrivilegeValueW(PCWSTR::null(), priv_name, &mut luid) } {
            drop(guard);
            return Err(IpcError::from_win32_error("LookupPrivilegeValueW", err));
        }

        let tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        // SAFETY: `token` 为当前线程有效模拟令牌句柄，`tp` 为单元素合法结构。
        if let Err(err) =
            unsafe { AdjustTokenPrivileges(token.raw(), false, Some(&tp), 0, None, None) }
        {
            drop(guard);
            return Err(IpcError::from_win32_error("AdjustTokenPrivileges", err));
        }
        let last = WinError::from_thread();
        if last.code() == ERROR_NOT_ALL_ASSIGNED.to_hresult() {
            drop(guard);
            return Err(IpcError::Win32 {
                context: label,
                code: ERROR_NOT_ALL_ASSIGNED.0,
                message: format!("当前线程令牌未持有或未能分配特权 {label}"),
            });
        }
        Ok(guard)
    }
}

impl Drop for ScopedThreadPrivilege {
    fn drop(&mut self) {
        if self.impersonating {
            // SAFETY: 撤销当前线程的 `ImpersonateSelf` 模拟令牌，恢复进程默认无激活特权状态。
            unsafe {
                let _ = RevertToSelf();
            }
            self.impersonating = false;
        }
    }
}

/// 查询指定进程（如桌面父进程）主令牌对应的用户 SID 字符串，用于提权 Worker 锁定合法桌面用户身份，
/// 防止请求信封伪造 `S-1-5-18`（SYSTEM）或其他用户 SID 跨账户篡改 `HKEY_USERS`。
pub fn query_process_user_sid(pid: u32) -> Result<String, IpcError> {
    if pid == 0 {
        return Err(IpcError::InvalidArgument(
            "目标进程 PID 不能为 0".to_owned(),
        ));
    }
    // SAFETY: 仅申请 `PROCESS_QUERY_LIMITED_INFORMATION`，句柄交由 `OwnedHandle` 托管。
    let raw_proc = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
        .map_err(|e| IpcError::from_win32_error("OpenProcess(QueryUserSid)", e))?;
    let proc_handle = OwnedHandle::from_raw(raw_proc).ok_or_else(|| IpcError::Win32 {
        context: "OpenProcess(QueryUserSid)",
        code: 0,
        message: "返回无效进程句柄".to_owned(),
    })?;

    let mut raw_token = HANDLE::default();
    // SAFETY: `proc_handle` 有效，`raw_token` 交由 `OwnedHandle` 托管。
    unsafe {
        OpenProcessToken(proc_handle.raw(), TOKEN_QUERY, &mut raw_token)
            .map_err(|e| IpcError::from_win32_error("OpenProcessToken(Parent)", e))?;
    }
    let token = OwnedHandle::from_raw(raw_token).ok_or_else(|| IpcError::Win32 {
        context: "OpenProcessToken(Parent)",
        code: 0,
        message: "返回无效父进程令牌句柄".to_owned(),
    })?;

    let mut needed = 0u32;
    // SAFETY: 首次查询所需缓冲区大小。
    let first = unsafe { GetTokenInformation(token.raw(), TokenUser, None, 0, &mut needed) };
    if let Err(err) = first
        && err.code() != ERROR_INSUFFICIENT_BUFFER.to_hresult()
    {
        return Err(IpcError::from_win32_error("GetTokenInformation(size)", err));
    }
    if (needed as usize) < size_of::<TOKEN_USER>() {
        return Err(IpcError::UserContextCapture(format!(
            "父进程 TokenUser 缓冲区长度异常：{needed}"
        )));
    }
    let mut buf = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
    // SAFETY: `buf` 容量与对齐满足 `TOKEN_USER`。
    unsafe {
        GetTokenInformation(
            token.raw(),
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            needed,
            &mut needed,
        )
        .map_err(|e| IpcError::from_win32_error("GetTokenInformation(TokenUser)", e))?;
    }
    // SAFETY: `buf` 头部为有效的 `TOKEN_USER`。
    let token_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    let mut raw_sid = PWSTR::null();
    // SAFETY: `token_user.User.Sid` 有效，返回内存立即由局部 RAII 释放。
    unsafe {
        ConvertSidToStringSidW(token_user.User.Sid, &mut raw_sid)
            .map_err(|e| IpcError::from_win32_error("ConvertSidToStringSidW(Parent)", e))?;
    }
    struct LocalSidGuard(PWSTR);
    impl Drop for LocalSidGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` 由 `ConvertSidToStringSidW` 分配。
                unsafe {
                    let _ = LocalFree(Some(HLOCAL(self.0.0.cast())));
                }
            }
        }
    }
    let sid_guard = LocalSidGuard(raw_sid);
    // SAFETY: `sid_guard.0` 为以 `\0` 结尾的有效 UTF-16 字符串。
    let sid = unsafe { sid_guard.0.to_string() }
        .map_err(|e| IpcError::UserContextCapture(format!("父进程 SID 解码失败：{e}")))?;
    pipe::validate_sid_str(&sid)?;
    Ok(sid)
}

/// 启动父进程退出监视线程：使用 `OpenProcess(SYNCHRONIZE, ...)` 等待父进程结束。
///
/// 若父进程在调用时已无法打开或已处于退出状态，会立即返回错误以便 Worker 直接终止。
/// 父进程退出后监视线程会调用 `on_parent_exit`（通常直接结束 Worker 进程）。
pub fn spawn_parent_watchdog<F>(
    parent_pid: u32,
    on_parent_exit: F,
) -> Result<std::thread::JoinHandle<()>, IpcError>
where
    F: FnOnce() + Send + 'static,
{
    if parent_pid == 0 {
        return Err(IpcError::InvalidArgument("父进程 PID 不能为 0".to_owned()));
    }
    // SAFETY: 仅请求 `PROCESS_SYNCHRONIZE` 权限用于等待父进程退出事件，句柄交由 `OwnedHandle` 管理。
    let raw_proc = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, parent_pid) }
        .map_err(|e| IpcError::from_win32_error("OpenProcess(SYNCHRONIZE)", e))?;
    let proc_handle = OwnedHandle::from_raw(raw_proc).ok_or_else(|| IpcError::Win32 {
        context: "OpenProcess(SYNCHRONIZE)",
        code: 0,
        message: "返回无效进程句柄".to_owned(),
    })?;

    // 先做一次非阻塞探活，避免父进程在极短窗口内已退出而等待方未察觉。
    // SAFETY: `proc_handle` 为有效的同步进程句柄。
    if unsafe { WaitForSingleObject(proc_handle.raw(), 0) } == WAIT_OBJECT_0 {
        return Err(IpcError::WorkerExitedEarly { exit_code: Some(0) });
    }

    std::thread::Builder::new()
        .name(format!("worker-parent-watchdog-{parent_pid}"))
        .spawn(move || {
            // SAFETY: `proc_handle` 由当前监视线程独占持有直至等待返回。
            let _ = unsafe { WaitForSingleObject(proc_handle.raw(), INFINITE) };
            drop(proc_handle);
            on_parent_exit();
        })
        .map_err(IpcError::Io)
}

/// 校验并执行 `DeleteRegistryKey` 请求（支持 `dry_run` 演练与真实删除）。
///
/// 安全约束：
/// - 拒绝空路径、含 `/` 或 `\0`、包含 `.`/`..` 或意外携带根键前缀的路径；
/// - 拒绝任何根键或一级子键（要求至少两级路径段）；
/// - 拒绝受保护系统容器键及系统关键子树；
/// - `Hkcu` 统一通过 `HKEY_USERS\<user_ctx.user_sid>` 定位当前桌面用户配置，绝不读取 Worker 自身 `HKCU`。
pub fn execute_delete_registry_key(
    user_ctx: &UserContext,
    hive: RegistryHive,
    view: RegistryView,
    path: &str,
    dry_run: bool,
) -> Result<Response, IpcError> {
    let norm_path = validate_and_normalize_reg_path(hive, path)?;
    let hive_label = match hive {
        RegistryHive::Hklm => "HKLM",
        RegistryHive::Hkcu => "HKCU",
    };
    let view_label = match view {
        RegistryView::Native64 => "64位原生视图",
        RegistryView::Wow6432 => "32位WOW64视图",
        RegistryView::Default => "默认视图",
    };
    let full_display = format!("{hive_label}\\{norm_path}");

    if hive == RegistryHive::Hkcu {
        pipe::validate_sid_str(&user_ctx.user_sid)?;
    }

    if dry_run {
        let exists = check_registry_key_exists(user_ctx, hive, view, &norm_path)?;
        let status_desc = if exists {
            "目标当前存在"
        } else {
            "目标当前不存在"
        };
        return Ok(Response::DeleteRegistryKeyResult {
            deleted: false,
            dry_run: true,
            message: format!(
                "[演练模式] 将删除注册表键：{full_display}（{view_label}，{status_desc}）"
            ),
        });
    }

    let (parent_path, leaf_name) = norm_path.rsplit_once('\\').ok_or_else(|| {
        IpcError::ProtectedTarget(format!("禁止删除根/一级注册表键：{full_display}"))
    })?;

    let parent_open = open_registry_key(user_ctx, hive, view, parent_path, true);
    let parent = match parent_open {
        Ok(key) => key,
        Err(err) if err.code() == ERROR_FILE_NOT_FOUND.to_hresult() => {
            return Ok(Response::DeleteRegistryKeyResult {
                deleted: false,
                dry_run: false,
                message: format!("注册表父键不存在，无需删除：{full_display}"),
            });
        }
        Err(err) => {
            return Err(IpcError::Win32 {
                context: "RegOpenKeyExW(parent)",
                code: err.code().0 as u32,
                message: err.message(),
            });
        }
    };

    match parent.remove_tree(leaf_name) {
        Ok(()) => Ok(Response::DeleteRegistryKeyResult {
            deleted: true,
            dry_run: false,
            message: format!("已删除注册表键：{full_display}（{view_label}）"),
        }),
        Err(err) if err.code() == ERROR_FILE_NOT_FOUND.to_hresult() => {
            Ok(Response::DeleteRegistryKeyResult {
                deleted: false,
                dry_run: false,
                message: format!("目标注册表键不存在，无需删除：{full_display}"),
            })
        }
        Err(err) => Err(IpcError::Win32 {
            context: "RegDeleteTreeW",
            code: err.code().0 as u32,
            message: err.message(),
        }),
    }
}

pub(crate) fn check_registry_key_exists(
    user_ctx: &UserContext,
    hive: RegistryHive,
    view: RegistryView,
    norm_path: &str,
) -> Result<bool, IpcError> {
    match open_registry_key(user_ctx, hive, view, norm_path, false) {
        Ok(_) => Ok(true),
        Err(err) if err.code() == ERROR_FILE_NOT_FOUND.to_hresult() => Ok(false),
        Err(err) => Err(IpcError::Win32 {
            context: "RegOpenKeyExW(probe)",
            code: err.code().0 as u32,
            message: err.message(),
        }),
    }
}

pub(crate) fn open_registry_key(
    user_ctx: &UserContext,
    hive: RegistryHive,
    view: RegistryView,
    sub_path: &str,
    for_delete: bool,
) -> windows_registry::Result<Key> {
    let (root, resolved_path) = match hive {
        RegistryHive::Hklm => (LOCAL_MACHINE, sub_path.to_owned()),
        RegistryHive::Hkcu => (USERS, format!("{}\\{sub_path}", user_ctx.user_sid)),
    };

    let mut opts = root.options();
    opts.read();
    if for_delete {
        opts.write().access(DELETE.0);
    }
    match view {
        RegistryView::Native64 => {
            opts.wow64_64();
        }
        RegistryView::Wow6432 => {
            opts.wow64_32();
        }
        RegistryView::Default => {}
    }
    opts.open(resolved_path)
}

fn parse_clean_reg_segments(raw: &str) -> Result<Vec<&str>, IpcError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(IpcError::InvalidArgument("注册表路径不能为空".to_owned()));
    }
    if trimmed.contains('/') || trimmed.contains('\0') {
        return Err(IpcError::InvalidArgument(format!(
            "注册表路径包含非法字符：{raw}"
        )));
    }

    let stripped = trimmed.trim_matches('\\');
    if stripped.is_empty() {
        return Err(IpcError::ProtectedTarget("禁止操作注册表根键".to_owned()));
    }

    let segments: Vec<&str> = stripped.split('\\').collect();
    if segments
        .iter()
        .any(|s| s.is_empty() || *s == "." || *s == "..")
    {
        return Err(IpcError::InvalidArgument(format!(
            "注册表路径格式非法：{raw}"
        )));
    }

    let first_lower = segments[0].to_ascii_lowercase();
    if matches!(
        first_lower.as_str(),
        "hklm"
            | "hkey_local_machine"
            | "hkcu"
            | "hkey_current_user"
            | "hkcr"
            | "hkey_classes_root"
            | "hku"
            | "hkey_users"
            | "hkcc"
            | "hkey_current_config"
    ) {
        return Err(IpcError::InvalidArgument(format!(
            "注册表路径不应重复包含根键前缀：{raw}"
        )));
    }

    if segments.len() < 2 {
        return Err(IpcError::ProtectedTarget(format!(
            "禁止操作一级受保护注册表键：{stripped}"
        )));
    }

    Ok(segments)
}

pub(crate) fn validate_and_normalize_reg_path(
    hive: RegistryHive,
    raw: &str,
) -> Result<String, IpcError> {
    let segments = parse_clean_reg_segments(raw)?;
    let norm = segments.join("\\");
    let lower = norm.to_ascii_lowercase();

    if is_protected_registry_path(hive, &lower) {
        return Err(IpcError::ProtectedTarget(format!(
            "禁止删除受保护系统注册表键：{norm}"
        )));
    }

    Ok(norm)
}

pub(crate) fn validate_and_normalize_reg_value_parent(
    hive: RegistryHive,
    raw: &str,
) -> Result<String, IpcError> {
    let segments = parse_clean_reg_segments(raw)?;
    let norm = segments.join("\\");
    let lower = norm.to_ascii_lowercase();

    // 允许操作 Run / RunOnce / SharedDLLs / MUICache / AppCompatFlags / OpenWithProgids / 非核心 `.ext` 默认值等容器键内的单个值，
    // 但严禁修改 `.exe`/`.bat`/`.cmd`/`.reg`/`.msi`/`.lnk` 等核心扩展名默认值，且仍拒绝系统关键分支。
    let lower_unwrapped = lower.replace("\\wow6432node\\", "\\");
    let is_open_with_progids = lower.ends_with("\\openwithprogids")
        && (lower_unwrapped.starts_with("software\\classes\\.")
            || lower_unwrapped.starts_with(
                "software\\microsoft\\windows\\currentversion\\explorer\\fileexts\\.",
            ));
    let is_classes_dot_ext_self = lower_unwrapped
        .strip_prefix("software\\classes\\")
        .is_some_and(|rest| {
            rest.starts_with('.')
                && !rest.contains('\\')
                && !crate::safety::whitelist::is_protected_system_extension(rest)
        });
    let is_upgrade_code_leaf = lower_unwrapped
        .strip_prefix("software\\classes\\installer\\upgradecodes\\")
        .is_some_and(|rest| rest.len() == 32 && rest.bytes().all(|b| b.is_ascii_hexdigit()));

    let allowed_value_container = is_open_with_progids
        || is_classes_dot_ext_self
        || is_upgrade_code_leaf
        || matches!(
            lower_unwrapped.as_str(),
            "software\\microsoft\\windows\\currentversion\\run"
                | "software\\microsoft\\windows\\currentversion\\runonce"
                | "software\\microsoft\\windows\\currentversion\\explorer\\startupapproved\\run"
                | "software\\microsoft\\windows\\currentversion\\explorer\\startupapproved\\run32"
                | "software\\microsoft\\windows\\currentversion\\explorer\\startupapproved\\startupfolder"
                | "software\\microsoft\\windows\\currentversion\\shell extensions\\blocked"
                | "software\\registeredapplications"
                | "software\\microsoft\\windows\\currentversion\\shareddlls"
                | "software\\microsoft\\windows\\currentversion\\installer\\folders"
                | "software\\microsoft\\windows nt\\currentversion\\appcompatflags\\compatibility assistant\\store"
                | "software\\microsoft\\windows nt\\currentversion\\appcompatflags\\layers"
                | "software\\classes\\local settings\\software\\microsoft\\windows\\shell\\muicache"
                | "software\\microsoft\\windows\\shellnoroam\\muicache"
        );

    if !allowed_value_container && is_protected_registry_path(hive, &lower) {
        return Err(IpcError::ProtectedTarget(format!(
            "禁止修改受保护系统注册表键下的值：{norm}"
        )));
    }

    Ok(norm)
}

fn is_protected_registry_path(hive: RegistryHive, lower: &str) -> bool {
    const EXACT_PROTECTED: &[&str] = &[
        "software\\classes",
        "software\\classes\\*",
        "software\\classes\\*\\shell",
        "software\\classes\\*\\shellex",
        "software\\classes\\*\\shellex\\contextmenuhandlers",
        "software\\classes\\directory",
        "software\\classes\\directory\\shell",
        "software\\classes\\directory\\shellex",
        "software\\classes\\directory\\shellex\\contextmenuhandlers",
        "software\\classes\\directory\\background",
        "software\\classes\\directory\\background\\shell",
        "software\\classes\\directory\\background\\shellex",
        "software\\classes\\directory\\background\\shellex\\contextmenuhandlers",
        "software\\classes\\drive",
        "software\\classes\\drive\\shell",
        "software\\classes\\folder",
        "software\\classes\\folder\\shell",
        "software\\classes\\allfilesystemobjects",
        "software\\classes\\allfilesystemobjects\\shell",
        "software\\classes\\allfilesystemobjects\\shellex",
        "software\\classes\\allfilesystemobjects\\shellex\\contextmenuhandlers",
        "software\\classes\\exefile",
        "software\\classes\\clsid",
        "software\\classes\\typelib",
        "software\\classes\\interface",
        "software\\classes\\installer",
        "software\\classes\\installer\\products",
        "software\\classes\\installer\\features",
        "software\\classes\\installer\\upgradecodes",
        "software\\microsoft",
        "software\\microsoft\\installer",
        "software\\microsoft\\windows",
        "software\\microsoft\\windows nt",
        "software\\microsoft\\windows\\currentversion",
        "software\\microsoft\\windows\\currentversion\\uninstall",
        "software\\microsoft\\windows\\currentversion\\run",
        "software\\microsoft\\windows\\currentversion\\runonce",
        "software\\microsoft\\windows\\currentversion\\explorer\\startupapproved",
        "software\\microsoft\\windows\\currentversion\\explorer\\startupapproved\\run",
        "software\\microsoft\\windows\\currentversion\\explorer\\startupapproved\\run32",
        "software\\microsoft\\windows\\currentversion\\explorer\\startupapproved\\startupfolder",
        "software\\microsoft\\windows\\currentversion\\shell extensions\\blocked",
        "software\\microsoft\\windows\\currentversion\\app paths",
        "software\\microsoft\\windows\\currentversion\\shareddlls",
        "software\\microsoft\\windows\\currentversion\\installer",
        "software\\microsoft\\windows\\currentversion\\installer\\folders",
        "software\\microsoft\\windows\\currentversion\\installer\\userdata",
        "software\\microsoft\\windows\\currentversion\\explorer\\fileexts",
        "software\\classes\\local settings\\software\\microsoft\\windows\\shell\\muicache",
        "software\\microsoft\\windows\\shellnoroam\\muicache",
        "software\\policies",
        "software\\wow6432node",
        "software\\clients",
        "software\\registeredapplications",
    ];
    let lower_unwrapped = lower.replace("\\wow6432node\\", "\\");
    if EXACT_PROTECTED.contains(&lower) || EXACT_PROTECTED.contains(&lower_unwrapped.as_str()) {
        return true;
    }

    // 严禁整键删除任何 `Classes\.ext` / `Explorer\FileExts\.ext` 键或其 `OpenWithProgids`/`OpenWithList` 容器
    if let Some(classes_rel) = lower_unwrapped.strip_prefix("software\\classes\\")
        && classes_rel.starts_with('.')
    {
        let parts = classes_rel.split('\\').count();
        if parts == 1
            || (parts == 2
                && (classes_rel.ends_with("\\openwithprogids")
                    || classes_rel.ends_with("\\openwithlist")))
        {
            return true;
        }
    }
    if let Some(fe_rel) = lower_unwrapped
        .strip_prefix("software\\microsoft\\windows\\currentversion\\explorer\\fileexts\\")
        && fe_rel.starts_with('.')
    {
        let parts = fe_rel.split('\\').count();
        if parts == 1
            || (parts == 2
                && (fe_rel.ends_with("\\openwithprogids") || fe_rel.ends_with("\\openwithlist")))
        {
            return true;
        }
    }
    // 禁止删除 `Installer\UserData\<SID>` 或 `Installer\UserData\<SID>\Products` 容器本身
    if let Some(ud_rel) = lower_unwrapped
        .strip_prefix("software\\microsoft\\windows\\currentversion\\installer\\userdata\\")
    {
        let parts: Vec<&str> = ud_rel.split('\\').collect();
        if parts.len() == 1 || (parts.len() == 2 && parts[1] == "products") {
            return true;
        }
    }

    // 禁止整键删除任何受保护的系统内置 ProgID（如 batfile/cmdfile/regfile/txtfile/inffile/mscfile/exefile/lnkfile 等）
    if let Some(classes_rel) = lower_unwrapped.strip_prefix("software\\classes\\")
        && !classes_rel.starts_with('.')
        && !classes_rel.contains('\\')
        && crate::safety::whitelist::is_protected_builtin_progid(classes_rel)
    {
        return true;
    }

    const COMMON_PROTECTED_PREFIXES: &[&str] = &[
        "software\\microsoft\\windows nt",
        "software\\microsoft\\windows defender",
        "software\\microsoft\\.netframework",
        "software\\microsoft\\net framework setup",
        "software\\microsoft\\windows\\currentversion\\sidebyside",
        "software\\microsoft\\windows\\currentversion\\component based servicing",
        "software\\microsoft\\cryptography",
        "software\\microsoft\\systemcertificates",
        "software\\policies",
        "software\\classes\\exefile",
        "software\\classes\\lnkfile",
        "software\\classes\\batfile",
        "software\\classes\\cmdfile",
        "software\\classes\\regfile",
        "software\\classes\\inffile",
        "software\\classes\\mscfile",
        "software\\classes\\folder\\shell\\open",
        "software\\classes\\folder\\shell\\explore",
        "software\\classes\\folder\\shell\\opennewtab",
        "software\\classes\\folder\\shell\\opennewwindow",
        "software\\classes\\folder\\shell\\opennewprocess",
        "software\\classes\\folder\\shell\\pintohome",
        "software\\classes\\directory\\background\\shellex\\contextmenuhandlers\\new",
        "software\\classes\\allfilesystemobjects\\shellex\\contextmenuhandlers\\sendto",
        "software\\classes\\*\\shellex\\contextmenuhandlers\\open with",
    ];
    if COMMON_PROTECTED_PREFIXES.iter().any(|p| {
        lower == *p
            || lower.starts_with(&format!("{p}\\"))
            || lower_unwrapped == *p
            || lower_unwrapped.starts_with(&format!("{p}\\"))
    }) {
        return true;
    }

    if hive == RegistryHive::Hklm {
        const HKLM_PROTECTED_PREFIXES: &[&str] = &[
            "system",
            "sam",
            "security",
            "hardware",
            "bcd00000000",
            "components",
        ];
        if HKLM_PROTECTED_PREFIXES
            .iter()
            .any(|p| lower == *p || lower.starts_with(&format!("{p}\\")))
        {
            return true;
        }
    }

    false
}

/// 专用于「服务管理」场景校验单个服务名并生成对应的 `SYSTEM\CurrentControlSet\Services\<name>` 键路径。
/// 普通 `DeleteRegistryKey` 仍然禁止触碰 `HKLM\SYSTEM\*`。
pub(crate) fn validate_and_normalize_service_name(
    raw_service_name: &str,
) -> Result<(String, String), IpcError> {
    let trimmed = raw_service_name.trim();
    if trimmed.is_empty()
        || trimmed.contains('\\')
        || trimmed.contains('/')
        || trimmed.contains('\0')
        || trimmed == "."
        || trimmed == ".."
    {
        return Err(IpcError::InvalidArgument(format!(
            "非法的 Windows 服务名：{raw_service_name}"
        )));
    }
    if crate::safety::whitelist::is_critical_windows_service(trimmed) {
        return Err(IpcError::ProtectedTarget(format!(
            "禁止操作受保护的系统关键服务或驱动：{trimmed}"
        )));
    }
    let key_path = format!(r"SYSTEM\CurrentControlSet\Services\{trimmed}");
    Ok((trimmed.to_owned(), key_path))
}

/// 提权 Worker 服务端针对服务删除 / 启动类型调整的实时 SCM 纵深校验：
/// 1. 拒绝所有内置关键系统服务与引导/加密/存储/输入驱动名；
/// 2. 实时通过 `QueryServiceConfigW` 核查目标服务的真实配置：
///    - 拒绝 `SERVICE_BOOT_START (0)`、`SERVICE_SYSTEM_START (1)` 与 `dwErrorControl >= SERVICE_ERROR_SEVERE (2)`；
///    - 当 `allow_drivers == false` 时拒绝全部内核/文件系统驱动；
///    - 解析 `lpBinaryPathName`（及 `svchost` 的 `Parameters\ServiceDll`），凡落入 `%SystemRoot%` 子树或命中
///      `CoreWhitelist` 的系统服务/驱动一律拒绝操作。
pub(crate) fn validate_service_mutation_allowed(
    raw_service_name: &str,
    allow_drivers: bool,
) -> Result<(String, String), IpcError> {
    let (clean, key_path) = validate_and_normalize_service_name(raw_service_name)?;

    // SAFETY: 仅请求只读 SCM 句柄与 `SERVICE_QUERY_CONFIG`，不修改任何系统状态。
    let Ok(raw_scm) =
        (unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) })
    else {
        return Ok((clean, key_path));
    };
    let Some(scm) = crate::leftovers::services::ScHandleGuard::from_handle(raw_scm) else {
        return Ok((clean, key_path));
    };
    let svc_h = HSTRING::from(clean.as_str());
    // SAFETY: `scm` 有效，`svc_h` 为有效宽字符串。
    let Ok(raw_svc) = (unsafe { OpenServiceW(scm.raw(), &svc_h, SERVICE_QUERY_CONFIG) }) else {
        return Ok((clean, key_path));
    };
    let Some(svc) = crate::leftovers::services::ScHandleGuard::from_handle(raw_svc) else {
        return Ok((clean, key_path));
    };

    let mut needed = 0u32;
    // SAFETY: 首次探测所需缓冲区字节数。
    let _ = unsafe { QueryServiceConfigW(svc.raw(), None, 0, &mut needed) };
    if needed < size_of::<QUERY_SERVICE_CONFIGW>() as u32 {
        return Ok((clean, key_path));
    }
    let mut buf = vec![0u64; (needed as usize).div_ceil(size_of::<u64>())];
    let cfg_ptr = buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
    // SAFETY: `buf` 对齐且容量充足。
    if unsafe { QueryServiceConfigW(svc.raw(), Some(cfg_ptr), needed, &mut needed) }.is_err() {
        return Ok((clean, key_path));
    }
    // SAFETY: `QueryServiceConfigW` 成功写入了完整配置结构。
    let cfg = unsafe { &*cfg_ptr };
    let svc_type = cfg.dwServiceType.0;
    let start_type = cfg.dwStartType;
    let err_ctrl = cfg.dwErrorControl;
    let is_driver = crate::leftovers::services::is_driver_service_type(svc_type);

    if start_type == SERVICE_BOOT_START || start_type == SERVICE_SYSTEM_START {
        return Err(IpcError::ProtectedTarget(format!(
            "禁止操作 Boot/System 级启动服务或驱动：{clean}（StartType={}）",
            start_type.0
        )));
    }
    if err_ctrl.0 >= SERVICE_ERROR_SEVERE.0 {
        return Err(IpcError::ProtectedTarget(format!(
            "禁止操作严重/关键错误控制级别的系统服务或驱动：{clean}（ErrorControl={}）",
            err_ctrl.0
        )));
    }
    if is_driver && !allow_drivers {
        return Err(IpcError::ProtectedTarget(format!(
            "禁止通过启动项管理修改内核/文件系统驱动启动类型：{clean}"
        )));
    }

    let raw_bin = crate::leftovers::services::pwstr_to_string(cfg.lpBinaryPathName);
    let sys_root = crate::leftovers::services::default_system_root();
    if let Some(parsed) = crate::leftovers::services::parse_service_image_path(&raw_bin, &sys_root)
    {
        let target_bin = if parsed.is_svchost {
            crate::leftovers::services::resolve_svchost_service_dll(&clean, &sys_root)
                .unwrap_or(parsed.executable_path)
        } else {
            parsed.executable_path
        };
        let blacklist = crate::safety::KnownFoldersBlacklist::capture_current();
        let whitelist = crate::safety::CoreWhitelist::new_builtin();
        if let Err(err) =
            crate::safety::verify_path_against_guards(&target_bin, &blacklist, &whitelist)
        {
            return Err(IpcError::ProtectedTarget(format!(
                "服务 \"{clean}\" 的二进制映像受系统保护（{}），禁止修改或删除",
                err
            )));
        }
    }

    Ok((clean, key_path))
}

/// 校验提权 Worker 写入备份产物（`.hiv`/`.reg`/`.json`）或隔离移动目标路径是否严格位于受控隔离区目录内，
/// 防止通过恶意路径覆写或删改 `System32`、`Program Files` 或用户文档。
pub(crate) fn validate_quarantine_managed_path(
    user_ctx: &UserContext,
    raw_path: &str,
) -> Result<crate::safety::NormalizedPath, IpcError> {
    let blacklist = crate::safety::KnownFoldersBlacklist::from_user_context(user_ctx);
    let whitelist = crate::safety::CoreWhitelist::new_builtin();
    let norm =
        crate::safety::verify_path_against_guards(Path::new(raw_path), &blacklist, &whitelist)
            .map_err(|e| IpcError::ProtectedTarget(format!("隔离区路径未通过安全校验：{e}")))?;

    let mut allowed_roots: Vec<crate::safety::NormalizedPath> = Vec::new();
    if let Ok(r) = crate::safety::normalize_path(&crate::quarantine::default_quarantine_root()) {
        allowed_roots.push(r);
    }
    if let Ok(r) = crate::safety::normalize_path(&crate::cache::data_dir()) {
        allowed_roots.push(r);
    }
    if !user_ctx.local_appdata.trim().is_empty()
        && let Ok(r) = crate::safety::normalize_path(
            &Path::new(user_ctx.local_appdata.trim()).join("FastUninstaller"),
        )
    {
        allowed_roots.push(r);
    }
    if allowed_roots
        .iter()
        .any(|root| norm.starts_with_components(root))
    {
        return Ok(norm);
    }

    // 允许同卷隐藏隔离目录 `<Volume>:\.FastUninstallerQuarantine\<tx_id>\<entry>...`
    let comps = norm.components();
    if comps.len() >= 4
        && crate::safety::ordinal_eq(&comps[1], crate::quarantine::tx::SOURCE_VOLUME_HIDDEN_DIR)
    {
        return Ok(norm);
    }

    // 仅在调试/测试构建下允许位于 `%TEMP%\...\Quarantine\` 或 `%TEMP%\...\reg_backup\` 内的隔离沙箱路径；
    // Release 生产构建绝不放宽至任意临时目录或同名目录。
    #[cfg(debug_assertions)]
    if let Ok(temp_norm) = crate::safety::normalize_path(&std::env::temp_dir())
        && norm.starts_with_components(&temp_norm)
        && comps.iter().skip(temp_norm.components().len()).any(|c| {
            crate::safety::ordinal_eq(c, "Quarantine")
                || crate::safety::ordinal_eq(c, "reg_backup")
                || crate::safety::ordinal_eq(c, crate::quarantine::tx::SOURCE_VOLUME_HIDDEN_DIR)
        })
    {
        return Ok(norm);
    }

    Err(IpcError::ProtectedTarget(format!(
        "禁止提权 Worker 将隔离/备份文件读写到受控隔离区目录之外：{}",
        norm.as_str()
    )))
}

/// 专用于 `ModifyEnvPath` 校验允许操作的环境变量注册表位置。
pub(crate) fn validate_env_path_reg_target(
    hive: RegistryHive,
    raw_key_path: &str,
    raw_value_name: &str,
) -> Result<String, IpcError> {
    if !raw_value_name.trim().eq_ignore_ascii_case("Path") {
        return Err(IpcError::ProtectedTarget(format!(
            "仅允许操作 Path 环境变量值，拒绝：{raw_value_name}"
        )));
    }
    let trimmed = raw_key_path.trim().trim_matches('\\');
    if trimmed.is_empty() || trimmed.contains('/') || trimmed.contains('\0') {
        return Err(IpcError::InvalidArgument(format!(
            "环境变量注册表路径非法：{raw_key_path}"
        )));
    }
    let lower = trimmed.to_ascii_lowercase();
    let allowed = match hive {
        RegistryHive::Hkcu => {
            lower == "environment" || lower.starts_with("software\\fastuninstallertest\\")
        }
        RegistryHive::Hklm => {
            lower == "system\\currentcontrolset\\control\\session manager\\environment"
        }
    };
    if !allowed {
        return Err(IpcError::ProtectedTarget(format!(
            "禁止修改非受控环境变量键：{hive:?}\\{trimmed}"
        )));
    }
    Ok(trimmed.to_owned())
}

#[cfg(test)]
mod tests {
    use windows_registry::CURRENT_USER;

    use super::*;

    const TEST_ROOT_SUBKEY: &str = r"Software\FastUninstallerTest";

    struct TestRegGuard {
        case_name: String,
    }

    impl TestRegGuard {
        fn create(case_name: &str) -> Self {
            let root = CURRENT_USER
                .create(TEST_ROOT_SUBKEY)
                .expect("创建 HKCU 测试根键失败");
            let case_key = root.create(case_name).expect("创建测试子键失败");
            case_key
                .set_string("TestVal", "hello")
                .expect("写入测试字符串值失败");
            case_key
                .set_u32("TestNum", 42)
                .expect("写入测试 DWORD 失败");
            let nested = case_key.create("Nested").expect("创建嵌套测试子键失败");
            nested.set_string("Inner", "world").expect("写入嵌套值失败");
            Self {
                case_name: case_name.to_owned(),
            }
        }

        fn rel_path(&self) -> String {
            format!(r"{TEST_ROOT_SUBKEY}\{}", self.case_name)
        }
    }

    impl Drop for TestRegGuard {
        fn drop(&mut self) {
            if let Ok(root) = CURRENT_USER.options().read().write().open(TEST_ROOT_SUBKEY) {
                let _ = root.remove_tree(&self.case_name);
            }
        }
    }

    #[test]
    fn delete_registry_key_dry_run_and_real_delete_in_hkcu_test_key() {
        let user_ctx = UserContext::capture_current().expect("采集用户上下文失败");
        let suffix = pipe::random_hex_128().expect("生成随机测试 ID 失败");
        let case_name = format!("case_{}_{}", std::process::id(), suffix);
        let guard = TestRegGuard::create(&case_name);
        let path = guard.rel_path();

        let dry_res = execute_delete_registry_key(
            &user_ctx,
            RegistryHive::Hkcu,
            RegistryView::Default,
            &path,
            true,
        )
        .expect("dry_run 应当成功");
        assert!(matches!(
            dry_res,
            Response::DeleteRegistryKeyResult {
                deleted: false,
                dry_run: true,
                ..
            }
        ));
        assert!(
            CURRENT_USER.open(&path).is_ok(),
            "dry_run = true 绝不应真正删除测试键"
        );

        let real_res = execute_delete_registry_key(
            &user_ctx,
            RegistryHive::Hkcu,
            RegistryView::Default,
            &path,
            false,
        )
        .expect("真实删除 HKCU 测试键应当成功");
        assert!(matches!(
            real_res,
            Response::DeleteRegistryKeyResult {
                deleted: true,
                dry_run: false,
                ..
            }
        ));
        assert!(
            CURRENT_USER.open(&path).is_err(),
            "dry_run = false 后测试键应当已被删除"
        );
    }

    #[test]
    fn delete_registry_key_rejects_protected_and_invalid_paths() {
        let user_ctx = UserContext::capture_current().expect("采集用户上下文失败");
        let invalid_cases = [
            "",
            "\\",
            "Software",
            "SOFTWARE",
            "SYSTEM",
            r"SYSTEM\CurrentControlSet\Services\Foo",
            r"SOFTWARE\Microsoft",
            r"SOFTWARE\Microsoft\Windows",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            r"Software\Classes\*",
            r"Software\FastUninstallerTest\..\Other",
            r"HKCU\Software\FastUninstallerTest\abc",
        ];

        for path in invalid_cases {
            let err = execute_delete_registry_key(
                &user_ctx,
                RegistryHive::Hklm,
                RegistryView::Native64,
                path,
                true,
            )
            .expect_err(&format!("应当拒绝非法或受保护路径：{path}"));
            assert!(
                matches!(
                    err,
                    IpcError::ProtectedTarget(_) | IpcError::InvalidArgument(_)
                ),
                "路径 {path} 返回了非预期错误：{err}"
            );
        }
    }

    #[test]
    fn unlock_ipc_handlers_enforce_safety_and_dry_run_semantics() {
        let user_ctx = UserContext::capture_current().expect("采集用户上下文失败");

        // 1) UnlockCloseHandle / UnlockEndProcess 绝不可触碰 System PID 4 或 csrss.exe
        let err_sys_handle = worker_exec_unlock_close_handle(4, 0, 0x10, None, false)
            .expect_err("必须拒绝关闭 PID 4 的句柄");
        assert!(matches!(err_sys_handle, IpcError::ProtectedTarget(_)));

        let err_sys_end = worker_exec_unlock_end_process(
            4,
            0,
            crate::unlock::LockerAppType::Unknown,
            None,
            true,
            false,
        )
        .expect_err("必须拒绝强杀 PID 4");
        assert!(matches!(err_sys_end, IpcError::ProtectedTarget(_)));

        // 2) UnlockRenameOnReboot / UnlockMoveOrRename 拒绝受保护目录并支持 dry_run
        let err_protected_move = worker_exec_unlock_move_or_rename(
            &user_ctx,
            &user_ctx.desktop,
            r"C:\Temp\moved_desktop",
            false,
            true,
        )
        .expect_err("必须拒绝移动桌面根目录");
        assert!(matches!(err_protected_move, IpcError::ProtectedTarget(_)));

        let temp_file = std::env::temp_dir().join("fu_ipc_unlock_dry_src.tmp");
        let temp_dst = std::env::temp_dir().join("fu_ipc_unlock_dry_dst.tmp");
        let ren_dry = worker_exec_unlock_rename_on_reboot(
            &user_ctx,
            &temp_file.to_string_lossy(),
            &temp_dst.to_string_lossy(),
            false,
            true,
        )
        .expect("重启重命名 dry_run 应成功");
        assert!(matches!(
            ren_dry,
            Response::UnlockActionResult {
                succeeded: false,
                dry_run: true,
                ..
            }
        ));

        let move_dry = worker_exec_unlock_move_or_rename(
            &user_ctx,
            &temp_file.to_string_lossy(),
            &temp_dst.to_string_lossy(),
            false,
            true,
        )
        .expect("提权移动 dry_run 应成功");
        assert!(matches!(
            move_dry,
            Response::UnlockMoveResult {
                succeeded: false,
                dry_run: true,
                ..
            }
        ));

        // 3) UnlockRestartExplorer dry_run 不真正重启桌面外壳
        let exp_dry =
            worker_exec_unlock_restart_explorer(true).expect("重启资源管理器 dry_run 应成功");
        assert!(matches!(
            exp_dry,
            Response::UnlockActionResult {
                succeeded: false,
                dry_run: true,
                ..
            }
        ));

        // 4) UnlockDeepProbe 支持对临时目录执行探测并跳过自身 PID
        let probe_res = worker_exec_unlock_deep_probe(
            &[std::env::temp_dir().to_string_lossy().into_owned()],
            &[std::process::id()],
        )
        .expect("UnlockDeepProbe 应成功返回");
        assert!(matches!(probe_res, Response::UnlockDeepProbeResult { .. }));
    }
}
