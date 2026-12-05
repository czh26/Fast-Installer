//! 安全命名管道传输层。
//!
//! - 使用 `BCryptGenRandom` 生成 128 位随机管道后缀与一次性握手令牌；
//! - 使用 SDDL DACL 显式限制管道仅允许当前登录用户 SID 与 `BUILTIN\Administrators`（`BA`）访问；
//! - 创建管道时启用 `PIPE_REJECT_REMOTE_CLIENTS` 拒绝远程命名管道连接；
//! - 连接建立后通过 `GetNamedPipeClientProcessId` 核验对端进程 PID。

use std::fmt::Write as _;
use std::io::{ErrorKind, Read, Write};
use std::mem::size_of;
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;
use windows::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND, ERROR_HANDLE_EOF, ERROR_IO_PENDING, ERROR_NO_DATA,
    ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED, GENERIC_READ, GENERIC_WRITE,
    HLOCAL, LocalFree, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_SHARE_NONE,
    OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile, SECURITY_ANONYMOUS, SECURITY_SQOS_PRESENT,
    WriteFile,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    GetNamedPipeServerProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    PIPE_WAIT, PeekNamedPipe, WaitNamedPipeW,
};
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::Threading::{
    CreateEventW, GetCurrentProcessId, GetExitCodeProcess, INFINITE, ResetEvent,
    WaitForMultipleObjects, WaitForSingleObject,
};
use windows::core::{Error as WinError, HSTRING};

use super::protocol::UserContext;
use super::{IpcError, OwnedHandle};

const PIPE_BUFFER_BYTES: u32 = 64 * 1024;
const PAYLOAD_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// 使用 Windows 系统首选 CSPRNG（`BCryptGenRandom`）生成 128 位随机十六进制字符串（32 字符）。
pub fn random_hex_128() -> Result<String, IpcError> {
    let mut bytes = [0u8; 16];
    // SAFETY: `bytes` 为可写 16 字节栈缓冲区，使用系统首选随机数生成器无需算法句柄。
    let status = unsafe { BCryptGenRandom(None, &mut bytes, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    if status.0 < 0 {
        return Err(IpcError::Win32 {
            context: "BCryptGenRandom",
            code: status.0 as u32,
            message: format!("系统随机数生成失败（NTSTATUS={:#010x}）", status.0),
        });
    }
    let mut hex = String::with_capacity(32);
    for b in bytes {
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

/// 获取当前进程所属的 Windows 会话 ID。
pub fn current_session_id() -> Result<u32, IpcError> {
    // SAFETY: `GetCurrentProcessId` 始终安全返回当前进程 PID。
    let pid = unsafe { GetCurrentProcessId() };
    let mut session_id = 0u32;
    // SAFETY: `session_id` 指向有效可写 `u32`。
    unsafe {
        ProcessIdToSessionId(pid, &mut session_id)
            .map_err(|e| IpcError::from_win32_error("ProcessIdToSessionId", e))?;
    }
    Ok(session_id)
}

/// 生成符合安全规范的命名管道路径：`\\.\pipe\FastUninstaller_<SessionId>_<128位随机hex>`。
pub fn generate_pipe_name() -> Result<String, IpcError> {
    let session_id = current_session_id()?;
    let suffix = random_hex_128()?;
    Ok(format!(r"\\.\pipe\FastUninstaller_{session_id}_{suffix}"))
}

/// 校验用户 SID 字符串格式（`S-1-...`），防止向 SDDL 注入非法 ACE。
pub(crate) fn validate_sid_str(user_sid: &str) -> Result<(), IpcError> {
    let Some(rest) = user_sid.strip_prefix("S-1-") else {
        return Err(IpcError::InvalidArgument(format!(
            "非法用户 SID 格式：{user_sid}"
        )));
    };
    if rest.is_empty()
        || rest.starts_with('-')
        || rest.ends_with('-')
        || rest.contains("--")
        || !rest.bytes().all(|b| b.is_ascii_digit() || b == b'-')
    {
        return Err(IpcError::InvalidArgument(format!(
            "非法用户 SID 格式：{user_sid}"
        )));
    }
    Ok(())
}

/// 构造仅允许当前用户 SID 与 `BUILTIN\Administrators`（`BA`）完全访问的管道 SDDL。
pub fn build_pipe_sddl(user_sid: &str) -> Result<String, IpcError> {
    validate_sid_str(user_sid)?;
    Ok(format!("D:P(A;;GA;;;{user_sid})(A;;GA;;;BA)"))
}

/// 由 `ConvertStringSecurityDescriptorToSecurityDescriptorW` 分配的 Win32 安全描述符 RAII 包装。
#[derive(Debug)]
pub struct SecurityDescriptor {
    ptr: PSECURITY_DESCRIPTOR,
}

// SAFETY: `PSECURITY_DESCRIPTOR` 指向只读自包含安全描述符缓冲，仅在 Drop 时调用 `LocalFree`。
unsafe impl Send for SecurityDescriptor {}
// SAFETY: 创建后不可变，支持只读指针访问。
unsafe impl Sync for SecurityDescriptor {}

impl SecurityDescriptor {
    /// 构建用于命名管道的 DACL 安全描述符（仅允许 `user_sid` 与 `BUILTIN\Administrators` 完全访问）。
    pub fn for_pipe_user(user_sid: &str) -> Result<Self, IpcError> {
        let sddl = build_pipe_sddl(user_sid)?;
        let sddl_h = HSTRING::from(sddl.as_str());
        let mut raw_sd = PSECURITY_DESCRIPTOR::default();

        // SAFETY: `sddl_h` 为有效以 `\0` 结尾宽字符串，`raw_sd` 交由 `Self::drop` 通过 `LocalFree` 释放。
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &sddl_h,
                SDDL_REVISION_1,
                &mut raw_sd,
                None,
            )
            .map_err(|e| {
                IpcError::from_win32_error(
                    "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                    e,
                )
            })?;
        }
        if raw_sd.0.is_null() {
            return Err(IpcError::Win32 {
                context: "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                code: 0,
                message: "返回空安全描述符指针".to_owned(),
            });
        }
        Ok(Self { ptr: raw_sd })
    }

    /// 返回底层安全描述符指针（供测试与 `SECURITY_ATTRIBUTES` 使用）。
    pub fn as_ptr(&self) -> *mut core::ffi::c_void {
        self.ptr.0
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        if !self.ptr.0.is_null() {
            // SAFETY: `self.ptr.0` 由 `ConvertStringSecurityDescriptorToSecurityDescriptorW` 分配且未释放。
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.ptr.0)));
            }
            self.ptr.0 = core::ptr::null_mut();
        }
    }
}

/// 命名管道服务端监听端（创建后等待单个客户端连入并校验对端 PID）。
pub struct NamedPipeServer {
    handle: Option<OwnedHandle>,
    pipe_name: String,
}

impl NamedPipeServer {
    /// 使用指定管道名与用户 SID 创建双向字节流命名管道（启用 `PIPE_REJECT_REMOTE_CLIENTS`）。
    ///
    /// 该入口既用于生产环境，也支持单元测试传入自定义管道名在同进程双线程模拟通信。
    pub fn create(pipe_name: &str, user_sid: &str) -> Result<Self, IpcError> {
        if !pipe_name.starts_with(r"\\.\pipe\") {
            return Err(IpcError::InvalidArgument(format!(
                "管道名称必须以 \\\\.\\pipe\\ 开头：{pipe_name}"
            )));
        }

        let sd = SecurityDescriptor::for_pipe_user(user_sid)?;
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.as_ptr(),
            bInheritHandle: false.into(),
        };

        let name_h = HSTRING::from(pipe_name);
        // SAFETY: `name_h` 与 `sa` 在调用期间有效；`sd` 的底层内存在此期间保持存活，内核会拷贝安全描述符。
        let raw = unsafe {
            CreateNamedPipeW(
                &name_h,
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                PIPE_BUFFER_BYTES,
                PIPE_BUFFER_BYTES,
                0,
                Some(&sa),
            )
        };
        let handle = OwnedHandle::from_raw(raw)
            .ok_or_else(|| IpcError::from_last_win32("CreateNamedPipeW"))?;

        Ok(Self {
            handle: Some(handle),
            pipe_name: pipe_name.to_owned(),
        })
    }

    /// 便捷方法：为当前用户生成随机管道名并创建服务端管道。
    pub fn create_random_for_current_user() -> Result<(Self, UserContext), IpcError> {
        let ctx = UserContext::capture_current()?;
        let pipe_name = generate_pipe_name()?;
        let server = Self::create(&pipe_name, &ctx.user_sid)?;
        Ok((server, ctx))
    }

    /// 返回当前管道名称。
    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    /// 等待客户端连入；若提供 `expected_pid`，会通过 `GetNamedPipeClientProcessId` 强制校验对端 PID。
    ///
    /// 若同时传入 `process_handle`，当目标子进程在连入前提前退出时将立即返回 [`IpcError::WorkerExitedEarly`]。
    pub fn accept(
        &mut self,
        expected_pid: Option<u32>,
        timeout: Duration,
    ) -> Result<PipeStream, IpcError> {
        self.accept_internal(expected_pid, None, timeout)
    }

    pub(crate) fn accept_with_process(
        &mut self,
        expected_pid: u32,
        process_handle: &OwnedHandle,
        timeout: Duration,
    ) -> Result<PipeStream, IpcError> {
        self.accept_internal(Some(expected_pid), Some(process_handle), timeout)
    }

    fn accept_internal(
        &mut self,
        expected_pid: Option<u32>,
        process_handle: Option<&OwnedHandle>,
        timeout: Duration,
    ) -> Result<PipeStream, IpcError> {
        let handle_ref = self
            .handle
            .as_ref()
            .ok_or_else(|| IpcError::InvalidArgument("管道服务端已被消费".to_owned()))?;

        let connect_event = create_manual_event()?;
        let mut overlapped = OVERLAPPED {
            hEvent: connect_event.raw(),
            ..Default::default()
        };

        // SAFETY: `handle_ref` 为有效的异步命名管道服务端句柄，`overlapped` 在本函数等待结束前保持固定地址。
        let connect_res = unsafe { ConnectNamedPipe(handle_ref.raw(), Some(&mut overlapped)) };
        match connect_res {
            Ok(()) => {}
            Err(err) if err.code() == ERROR_PIPE_CONNECTED.to_hresult() => {}
            Err(err) if err.code() == ERROR_IO_PENDING.to_hresult() => {
                let wait_ms = duration_to_wait_ms(timeout);
                if let Some(proc_handle) = process_handle {
                    let handles = [connect_event.raw(), proc_handle.raw()];
                    // SAFETY: `handles` 内两个内核句柄在等待期间持续有效。
                    let wait_res = unsafe { WaitForMultipleObjects(&handles, false, wait_ms) };
                    if wait_res == WAIT_OBJECT_0 {
                        let mut dummy = 0u32;
                        // SAFETY: 连接事件已触发，取回异步连接结果。
                        unsafe {
                            GetOverlappedResult(handle_ref.raw(), &overlapped, &mut dummy, false)
                                .map_err(|e| {
                                IpcError::from_win32_error("GetOverlappedResult(Connect)", e)
                            })?;
                        }
                    } else if wait_res.0 == WAIT_OBJECT_0.0 + 1 {
                        cancel_overlapped_and_drain(handle_ref.raw(), &overlapped);
                        let exit_code = query_exit_code(proc_handle);
                        return Err(IpcError::WorkerExitedEarly { exit_code });
                    } else if wait_res == WAIT_TIMEOUT {
                        cancel_overlapped_and_drain(handle_ref.raw(), &overlapped);
                        return Err(IpcError::ConnectTimeout);
                    } else {
                        cancel_overlapped_and_drain(handle_ref.raw(), &overlapped);
                        return Err(IpcError::from_last_win32("WaitForMultipleObjects(Connect)"));
                    }
                } else {
                    // SAFETY: `connect_event` 为有效的事件对象句柄。
                    let wait_res = unsafe { WaitForSingleObject(connect_event.raw(), wait_ms) };
                    if wait_res == WAIT_OBJECT_0 {
                        let mut dummy = 0u32;
                        // SAFETY: 连接事件已触发，取回异步连接结果。
                        unsafe {
                            GetOverlappedResult(handle_ref.raw(), &overlapped, &mut dummy, false)
                                .map_err(|e| {
                                IpcError::from_win32_error("GetOverlappedResult(Connect)", e)
                            })?;
                        }
                    } else if wait_res == WAIT_TIMEOUT {
                        cancel_overlapped_and_drain(handle_ref.raw(), &overlapped);
                        return Err(IpcError::ConnectTimeout);
                    } else {
                        cancel_overlapped_and_drain(handle_ref.raw(), &overlapped);
                        return Err(IpcError::from_last_win32("WaitForSingleObject(Connect)"));
                    }
                }
            }
            Err(err) => {
                return Err(IpcError::from_win32_error("ConnectNamedPipe", err));
            }
        }

        if let Some(expected) = expected_pid
            && let Err(err) = verify_client_pid(handle_ref.raw(), expected)
        {
            // SAFETY: 校验失败后主动断开已连接的非法客户端，随后释放句柄。
            unsafe {
                let _ = DisconnectNamedPipe(handle_ref.raw());
            }
            return Err(err);
        }

        let handle = self
            .handle
            .take()
            .ok_or_else(|| IpcError::InvalidArgument("管道服务端句柄丢失".to_owned()))?;
        PipeStream::new(handle)
    }
}

/// 校验已连接命名管道对端的客户端进程 PID。
pub fn verify_client_pid(
    pipe_handle: windows::Win32::Foundation::HANDLE,
    expected_pid: u32,
) -> Result<(), IpcError> {
    let mut actual_pid = 0u32;
    // SAFETY: `pipe_handle` 为已连接的命名管道服务端句柄，`actual_pid` 指向有效可写 `u32`。
    unsafe {
        GetNamedPipeClientProcessId(pipe_handle, &mut actual_pid)
            .map_err(|e| IpcError::from_win32_error("GetNamedPipeClientProcessId", e))?;
    }
    if actual_pid != expected_pid {
        return Err(IpcError::ClientPidMismatch {
            expected: expected_pid,
            actual: actual_pid,
        });
    }
    Ok(())
}

/// 已建立连接的双向命名管道流（支持 `Read` / `Write` 以及带超时的帧读取）。
pub struct PipeStream {
    handle: OwnedHandle,
    io_event: OwnedHandle,
    read_timeout: Option<Duration>,
}

impl PipeStream {
    fn new(handle: OwnedHandle) -> Result<Self, IpcError> {
        let io_event = create_manual_event()?;
        Ok(Self {
            handle,
            io_event,
            read_timeout: None,
        })
    }

    /// 作为客户端连接到已创建的命名管道（带重试与超时等待）。
    pub fn connect(pipe_name: &str, timeout: Duration) -> Result<Self, IpcError> {
        let name_h = HSTRING::from(pipe_name);
        let deadline = Instant::now() + timeout;

        loop {
            // SAFETY: 打开命名管道客户端连接，使用重叠 I/O 以支持后续读取空闲超时控制；
            // 显式指定 `SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS` 彻底阻止伪造管道服务端调用
            // `ImpersonateNamedPipeClient` 模拟提权 Worker 令牌。
            let res = unsafe {
                CreateFileW(
                    &name_h,
                    GENERIC_READ.0 | GENERIC_WRITE.0,
                    FILE_SHARE_NONE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
                    None,
                )
            };
            match res {
                Ok(raw) => {
                    let handle = OwnedHandle::from_raw(raw)
                        .ok_or_else(|| IpcError::from_last_win32("CreateFileW(Pipe)"))?;
                    return Self::new(handle);
                }
                Err(err)
                    if err.code() == ERROR_PIPE_BUSY.to_hresult()
                        || err.code() == ERROR_FILE_NOT_FOUND.to_hresult() =>
                {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(IpcError::ConnectTimeout);
                    }
                    let rem_ms = (deadline - now).as_millis().min(200) as u32;
                    if err.code() == ERROR_PIPE_BUSY.to_hresult() {
                        // SAFETY: `name_h` 为有效宽字符串。
                        unsafe {
                            let _ = WaitNamedPipeW(&name_h, rem_ms.max(10));
                        }
                    } else {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                }
                Err(err) => return Err(IpcError::from_win32_error("CreateFileW(Pipe)", err)),
            }
        }
    }

    /// 校验已连接命名管道对端（服务端）的进程 PID 及可选创建时间，防止提权 Worker 连入被抢注的伪造管道。
    pub fn verify_server_process(
        &self,
        expected_pid: u32,
        expected_creation_time: Option<u64>,
    ) -> Result<(), IpcError> {
        let mut actual_pid = 0u32;
        // SAFETY: `self.handle` 为已连接的命名管道客户端句柄，`actual_pid` 指向有效可写 `u32`。
        unsafe {
            GetNamedPipeServerProcessId(self.handle.raw(), &mut actual_pid)
                .map_err(|e| IpcError::from_win32_error("GetNamedPipeServerProcessId", e))?;
        }
        if actual_pid != expected_pid {
            return Err(IpcError::AuthenticationFailed(format!(
                "命名管道服务端 PID 不匹配：期望 {expected_pid}，实际 {actual_pid}（疑似管道抢注）"
            )));
        }
        if let Some(expected_ct) = expected_creation_time
            && expected_ct != 0
        {
            let actual_ct =
                crate::unlock::rm::query_process_creation_time(actual_pid).ok_or_else(|| {
                    IpcError::AuthenticationFailed(format!(
                        "无法核验父进程（PID={actual_pid}）创建时间"
                    ))
                })?;
            if actual_ct != expected_ct {
                return Err(IpcError::AuthenticationFailed(format!(
                    "父进程创建时间不匹配（疑似 PID 复用）：期望 {expected_ct}，实际 {actual_ct}"
                )));
            }
        }
        Ok(())
    }

    /// 检查管道连接是否仍处于可用状态（非阻塞探测）。
    pub fn is_connected(&self) -> bool {
        // SAFETY: `PeekNamedPipe` 在仅查询可读字节数（无缓冲区）时不阻塞。
        match unsafe { PeekNamedPipe(self.handle.raw(), None, 0, None, None, None) } {
            Ok(()) => true,
            Err(err) => {
                let code = err.code();
                code != ERROR_BROKEN_PIPE.to_hresult()
                    && code != ERROR_PIPE_NOT_CONNECTED.to_hresult()
            }
        }
    }

    /// 设置后续同步 `Read` 调用的超时时间。
    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) {
        self.read_timeout = timeout;
    }

    /// 在指定空闲超时内读取完整的一帧 IPC 消息。
    ///
    /// 读取 4 字节长度头等待最长 `idle_timeout`；一旦帧头到达，后续负载部分限定在 30 秒内完成。
    pub fn read_frame_with_timeout<T: DeserializeOwned>(
        &mut self,
        idle_timeout: Duration,
    ) -> Result<T, IpcError> {
        struct RestoreTimeout<'a> {
            stream: &'a mut PipeStream,
            prev: Option<Duration>,
        }
        impl Drop for RestoreTimeout<'_> {
            fn drop(&mut self) {
                self.stream.read_timeout = self.prev;
            }
        }

        let prev = self.read_timeout;
        let guard = RestoreTimeout { stream: self, prev };

        guard.stream.read_timeout = Some(idle_timeout);
        let mut len_buf = [0u8; 4];
        guard
            .stream
            .read_exact(&mut len_buf)
            .map_err(map_pipe_read_err)?;

        let len = u32::from_le_bytes(len_buf) as usize;
        if len > super::protocol::MAX_FRAME_SIZE {
            return Err(IpcError::FrameTooLarge {
                size: len,
                max: super::protocol::MAX_FRAME_SIZE,
            });
        }
        if len == 0 {
            return Err(IpcError::Deserialize("收到长度为 0 的空消息帧".to_owned()));
        }

        guard.stream.read_timeout = Some(PAYLOAD_READ_TIMEOUT);
        let mut payload = vec![0u8; len];
        guard
            .stream
            .read_exact(&mut payload)
            .map_err(map_pipe_read_err)?;
        postcard::from_bytes(&payload).map_err(|e| IpcError::Deserialize(e.to_string()))
    }
}

impl Read for PipeStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        // SAFETY: `self.io_event` 为有效的手动重置事件句柄。
        unsafe {
            ResetEvent(self.io_event.raw())
                .map_err(|e| std::io::Error::from_raw_os_error(e.code().0))?;
        }

        let mut overlapped = OVERLAPPED {
            hEvent: self.io_event.raw(),
            ..Default::default()
        };
        let chunk_len = buf.len().min(u32::MAX as usize);
        let mut bytes_read = 0u32;

        // SAFETY: `buf[..chunk_len]` 与 `overlapped` 在本函数返回前始终保持有效且固定。
        let res = unsafe {
            ReadFile(
                self.handle.raw(),
                Some(&mut buf[..chunk_len]),
                Some(&mut bytes_read),
                Some(&mut overlapped),
            )
        };

        match res {
            Ok(()) => Ok(bytes_read as usize),
            Err(err) if is_pipe_eof_error(&err) => Ok(0),
            Err(err) if err.code() == ERROR_IO_PENDING.to_hresult() => {
                let wait_ms = self
                    .read_timeout
                    .map(duration_to_wait_ms)
                    .unwrap_or(INFINITE);
                // SAFETY: `self.io_event` 为有效事件句柄。
                let wait_res = unsafe { WaitForSingleObject(self.io_event.raw(), wait_ms) };
                if wait_res == WAIT_OBJECT_0 {
                    let mut transferred = 0u32;
                    // SAFETY: 事件已触发，`overlapped` 仍有效。
                    match unsafe {
                        GetOverlappedResult(self.handle.raw(), &overlapped, &mut transferred, false)
                    } {
                        Ok(()) => Ok(transferred as usize),
                        Err(e) if is_pipe_eof_error(&e) => Ok(0),
                        Err(e) => Err(std::io::Error::from_raw_os_error(e.code().0)),
                    }
                } else if wait_res == WAIT_TIMEOUT {
                    cancel_overlapped_and_drain(self.handle.raw(), &overlapped);
                    Err(std::io::Error::new(ErrorKind::TimedOut, "命名管道读取超时"))
                } else {
                    let last = WinError::from_thread();
                    cancel_overlapped_and_drain(self.handle.raw(), &overlapped);
                    Err(std::io::Error::from_raw_os_error(last.code().0))
                }
            }
            Err(err) => Err(std::io::Error::from_raw_os_error(err.code().0)),
        }
    }
}

impl Write for PipeStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        // SAFETY: `self.io_event` 为有效的手动重置事件句柄。
        unsafe {
            ResetEvent(self.io_event.raw())
                .map_err(|e| std::io::Error::from_raw_os_error(e.code().0))?;
        }

        let mut overlapped = OVERLAPPED {
            hEvent: self.io_event.raw(),
            ..Default::default()
        };
        let chunk_len = buf.len().min(u32::MAX as usize);
        let mut bytes_written = 0u32;

        // SAFETY: `buf[..chunk_len]` 与 `overlapped` 在本函数返回前始终有效。
        let res = unsafe {
            WriteFile(
                self.handle.raw(),
                Some(&buf[..chunk_len]),
                Some(&mut bytes_written),
                Some(&mut overlapped),
            )
        };

        match res {
            Ok(()) => Ok(bytes_written as usize),
            Err(err) if is_pipe_broken_write_error(&err) => {
                Err(std::io::Error::new(ErrorKind::BrokenPipe, err.message()))
            }
            Err(err) if err.code() == ERROR_IO_PENDING.to_hresult() => {
                // SAFETY: `self.io_event` 为有效事件句柄。
                let wait_res = unsafe { WaitForSingleObject(self.io_event.raw(), INFINITE) };
                if wait_res != WAIT_OBJECT_0 {
                    let last = WinError::from_thread();
                    cancel_overlapped_and_drain(self.handle.raw(), &overlapped);
                    return Err(std::io::Error::from_raw_os_error(last.code().0));
                }
                let mut transferred = 0u32;
                // SAFETY: 写事件已触发，`overlapped` 仍有效。
                match unsafe {
                    GetOverlappedResult(self.handle.raw(), &overlapped, &mut transferred, false)
                } {
                    Ok(()) => Ok(transferred as usize),
                    Err(e) if is_pipe_broken_write_error(&e) => {
                        Err(std::io::Error::new(ErrorKind::BrokenPipe, e.message()))
                    }
                    Err(e) => Err(std::io::Error::from_raw_os_error(e.code().0)),
                }
            }
            Err(err) => Err(std::io::Error::from_raw_os_error(err.code().0)),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        // 注意：绝不在命名管道上调用 FlushFileBuffers，否则会阻塞等待对端读空缓冲区。
        Ok(())
    }
}

fn map_pipe_read_err(err: std::io::Error) -> IpcError {
    match err.kind() {
        ErrorKind::TimedOut => IpcError::IdleTimeout,
        ErrorKind::UnexpectedEof | ErrorKind::BrokenPipe => IpcError::Disconnected,
        _ => IpcError::Io(err),
    }
}

fn is_pipe_eof_error(err: &WinError) -> bool {
    let code = err.code();
    code == ERROR_BROKEN_PIPE.to_hresult()
        || code == ERROR_HANDLE_EOF.to_hresult()
        || code == ERROR_PIPE_NOT_CONNECTED.to_hresult()
}

fn is_pipe_broken_write_error(err: &WinError) -> bool {
    let code = err.code();
    code == ERROR_BROKEN_PIPE.to_hresult()
        || code == ERROR_NO_DATA.to_hresult()
        || code == ERROR_PIPE_NOT_CONNECTED.to_hresult()
}

fn create_manual_event() -> Result<OwnedHandle, IpcError> {
    // SAFETY: 创建无名手动重置事件对象，句柄立即交由 `OwnedHandle` 管理。
    let raw = unsafe { CreateEventW(None, true, false, None) }
        .map_err(|e| IpcError::from_win32_error("CreateEventW", e))?;
    OwnedHandle::from_raw(raw).ok_or_else(|| IpcError::Win32 {
        context: "CreateEventW",
        code: 0,
        message: "返回无效事件句柄".to_owned(),
    })
}

fn duration_to_wait_ms(d: Duration) -> u32 {
    d.as_millis().min((INFINITE - 1) as u128) as u32
}

fn cancel_overlapped_and_drain(
    handle: windows::Win32::Foundation::HANDLE,
    overlapped: &OVERLAPPED,
) {
    // SAFETY: 取消指定 `overlapped` 请求后必须等待完成，防止函数返回后内核仍向栈上 `OVERLAPPED` 写入。
    unsafe {
        let _ = CancelIoEx(handle, Some(overlapped));
        let mut transferred = 0u32;
        let _ = GetOverlappedResult(handle, overlapped, &mut transferred, true);
    }
}

fn query_exit_code(proc_handle: &OwnedHandle) -> Option<u32> {
    let mut code = 0u32;
    // SAFETY: `proc_handle` 为 `ShellExecuteExW` 返回的进程句柄。
    if unsafe { GetExitCodeProcess(proc_handle.raw(), &mut code) }.is_ok() {
        Some(code)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::super::client::server_verify_handshake;
    use super::super::protocol::{
        PROTOCOL_VERSION, Request, RequestEnvelope, Response, ResponseEnvelope, write_frame,
    };
    use super::*;

    fn test_pipe_name(tag: &str) -> String {
        let rand = random_hex_128().expect("生成随机后缀失败");
        format!(
            r"\\.\pipe\FastUninstallerTest_{tag}_{}_{}",
            std::process::id(),
            rand
        )
    }

    #[test]
    fn sddl_builds_and_rejects_injection() {
        let ctx = UserContext::capture_current().expect("获取用户上下文失败");
        let sddl = build_pipe_sddl(&ctx.user_sid).expect("构建 SDDL 失败");
        assert_eq!(sddl, format!("D:P(A;;GA;;;{})(A;;GA;;;BA)", ctx.user_sid));

        let sd = SecurityDescriptor::for_pipe_user(&ctx.user_sid).expect("构造安全描述符失败");
        assert!(!sd.as_ptr().is_null());

        assert!(build_pipe_sddl("").is_err());
        assert!(build_pipe_sddl("BA").is_err());
        assert!(build_pipe_sddl("S-1-5-0)(A;;GA;;;WD").is_err());
        assert!(build_pipe_sddl("S-1-5-21-").is_err());
    }

    #[test]
    fn generate_pipe_name_uses_csprng_and_session_id() {
        let p1 = generate_pipe_name().expect("生成管道名 1 失败");
        let p2 = generate_pipe_name().expect("生成管道名 2 失败");
        assert!(p1.starts_with(r"\\.\pipe\FastUninstaller_"));
        assert!(p2.starts_with(r"\\.\pipe\FastUninstaller_"));
        assert_ne!(p1, p2);
        let suffix = p1.rsplit('_').next().expect("应包含随机后缀");
        assert_eq!(suffix.len(), 32);
        assert!(suffix.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn two_thread_named_pipe_handshake_and_ping_pong() {
        let ctx = UserContext::capture_current().expect("采集用户上下文失败");
        let pipe_name = test_pipe_name("ping");
        let token = random_hex_128().expect("生成令牌失败");
        let my_pid = std::process::id();

        let mut server = NamedPipeServer::create(&pipe_name, &ctx.user_sid).expect("创建管道失败");
        let expected_token = token.clone();

        let server_thread = std::thread::spawn(move || {
            let mut pipe = server
                .accept(Some(my_pid), Duration::from_secs(5))
                .expect("服务端接收连接失败");
            server_verify_handshake(&mut pipe, &expected_token, Duration::from_secs(5))
                .expect("握手校验应当通过");

            let ping_req: RequestEnvelope =
                super::super::protocol::read_frame(&mut pipe).expect("读取 Ping 请求失败");
            assert_eq!(ping_req.payload, Request::Ping);
            write_frame(
                &mut pipe,
                &ResponseEnvelope {
                    version: PROTOCOL_VERSION,
                    id: ping_req.id,
                    payload: Response::Pong,
                },
            )
            .expect("发送 Pong 失败");

            let shutdown_req: RequestEnvelope =
                super::super::protocol::read_frame(&mut pipe).expect("读取 Shutdown 请求失败");
            assert_eq!(shutdown_req.payload, Request::Shutdown);
            write_frame(
                &mut pipe,
                &ResponseEnvelope {
                    version: PROTOCOL_VERSION,
                    id: shutdown_req.id,
                    payload: Response::Ack,
                },
            )
            .expect("发送 Ack 失败");
        });

        let mut client =
            PipeStream::connect(&pipe_name, Duration::from_secs(5)).expect("客户端连接管道失败");
        write_frame(
            &mut client,
            &RequestEnvelope {
                version: PROTOCOL_VERSION,
                id: 1,
                user_ctx: ctx.clone(),
                payload: Request::Handshake { token },
            },
        )
        .expect("发送 Handshake 失败");

        let ack: ResponseEnvelope =
            super::super::protocol::read_frame(&mut client).expect("读取握手 Ack 失败");
        assert_eq!(ack.payload, Response::Ack);

        write_frame(
            &mut client,
            &RequestEnvelope {
                version: PROTOCOL_VERSION,
                id: 2,
                user_ctx: ctx.clone(),
                payload: Request::Ping,
            },
        )
        .expect("发送 Ping 失败");
        let pong: ResponseEnvelope =
            super::super::protocol::read_frame(&mut client).expect("读取 Pong 失败");
        assert_eq!(pong.id, 2);
        assert_eq!(pong.payload, Response::Pong);

        write_frame(
            &mut client,
            &RequestEnvelope {
                version: PROTOCOL_VERSION,
                id: 3,
                user_ctx: ctx,
                payload: Request::Shutdown,
            },
        )
        .expect("发送 Shutdown 失败");
        let shutdown_ack: ResponseEnvelope =
            super::super::protocol::read_frame(&mut client).expect("读取 Shutdown Ack 失败");
        assert_eq!(shutdown_ack.id, 3);
        assert_eq!(shutdown_ack.payload, Response::Ack);

        server_thread.join().expect("服务端线程异常");
    }

    #[test]
    fn two_thread_named_pipe_rejects_wrong_token() {
        let ctx = UserContext::capture_current().expect("采集用户上下文失败");
        let pipe_name = test_pipe_name("bad_token");
        let expected_token = random_hex_128().expect("生成令牌失败");
        let my_pid = std::process::id();

        let mut server = NamedPipeServer::create(&pipe_name, &ctx.user_sid).expect("创建管道失败");
        let server_thread = std::thread::spawn(move || {
            let mut pipe = server
                .accept(Some(my_pid), Duration::from_secs(5))
                .expect("服务端接收连接失败");
            let err = server_verify_handshake(&mut pipe, &expected_token, Duration::from_secs(5))
                .expect_err("错误令牌应当被拒绝");
            assert!(matches!(err, IpcError::AuthenticationFailed(_)));
        });

        let mut client =
            PipeStream::connect(&pipe_name, Duration::from_secs(5)).expect("客户端连接管道失败");
        write_frame(
            &mut client,
            &RequestEnvelope {
                version: PROTOCOL_VERSION,
                id: 1,
                user_ctx: ctx,
                payload: Request::Handshake {
                    token: "wrong-token-deadbeef".to_owned(),
                },
            },
        )
        .expect("发送错误令牌帧失败");

        let resp: Result<ResponseEnvelope, _> = super::super::protocol::read_frame(&mut client);
        match resp {
            Ok(env) => assert!(matches!(env.payload, Response::Error { code: 4003, .. })),
            Err(IpcError::Disconnected) => {}
            Err(other) => panic!("非预期客户端结果：{other}"),
        }

        server_thread.join().expect("服务端线程异常");
    }

    #[test]
    fn two_thread_named_pipe_rejects_pid_mismatch() {
        let ctx = UserContext::capture_current().expect("采集用户上下文失败");
        let pipe_name = test_pipe_name("bad_pid");
        let wrong_pid = std::process::id().wrapping_add(99_999);

        let mut server = NamedPipeServer::create(&pipe_name, &ctx.user_sid).expect("创建管道失败");
        let server_thread = std::thread::spawn(move || {
            let err = server
                .accept(Some(wrong_pid), Duration::from_secs(5))
                .err()
                .expect("不匹配的 PID 应当被拒绝");
            assert!(matches!(
                err,
                IpcError::ClientPidMismatch {
                    expected,
                    actual
                } if expected == wrong_pid && actual == std::process::id()
            ));
        });

        let _client =
            PipeStream::connect(&pipe_name, Duration::from_secs(5)).expect("客户端连接管道失败");
        server_thread.join().expect("服务端线程异常");
    }

    #[test]
    fn pipe_read_timeout_returns_idle_timeout() {
        let ctx = UserContext::capture_current().expect("采集用户上下文失败");
        let pipe_name = test_pipe_name("timeout");
        let mut server = NamedPipeServer::create(&pipe_name, &ctx.user_sid).expect("创建管道失败");

        let server_thread = std::thread::spawn(move || {
            let mut pipe = server
                .accept(Some(std::process::id()), Duration::from_secs(5))
                .expect("接收连接失败");
            let err = pipe
                .read_frame_with_timeout::<RequestEnvelope>(Duration::from_millis(80))
                .expect_err("静默客户端应触发读取超时");
            assert!(matches!(err, IpcError::IdleTimeout));
        });

        let _client =
            PipeStream::connect(&pipe_name, Duration::from_secs(5)).expect("客户端连接管道失败");
        std::thread::sleep(Duration::from_millis(160));
        server_thread.join().expect("服务端线程异常");
    }
}
