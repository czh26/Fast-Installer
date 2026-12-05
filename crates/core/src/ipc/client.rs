//! 主进程侧提权 Worker 客户端封装（[`ElevatedClient`]）。
//!
//! 职责：
//! - 通过 `ShellExecuteExW(lpVerb = "runas", SEE_MASK_NOCLOSEPROCESS)` 按需拉起自身 `--elevated-worker`；
//! - 处理用户取消 UAC（`ERROR_CANCELLED` / 1223）并返回 [`IpcError::ElevationCancelled`]；
//! - 校检连接方 PID 与一次性 CSPRNG 握手令牌后方视为就绪；
//! - 线程安全共享，支持连接断开或空闲退出后的透明按需重建。

use std::mem::size_of;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use windows::Win32::Foundation::{ERROR_CANCELLED, WAIT_TIMEOUT};
use windows::Win32::System::Threading::{GetProcessId, TerminateProcess, WaitForSingleObject};
use windows::Win32::UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;
use windows::core::{HSTRING, PCWSTR};

use super::pipe::{NamedPipeServer, PipeStream, generate_pipe_name, random_hex_128};
use super::protocol::{
    PROTOCOL_VERSION, Request, RequestEnvelope, Response, ResponseEnvelope, UserContext,
    read_frame, write_frame,
};
use super::{IpcError, OwnedHandle, constant_time_eq};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const SHUTDOWN_WAIT_MS: u32 = 2000;

struct WorkerSession {
    pipe: PipeStream,
    process: Option<OwnedHandle>,
}

impl WorkerSession {
    fn is_alive(&self) -> bool {
        let proc_alive = match &self.process {
            Some(proc_handle) => {
                // SAFETY: `proc_handle` 为有效的进程内核句柄，超时期限为 0 仅做非阻塞存活检查。
                unsafe { WaitForSingleObject(proc_handle.raw(), 0) == WAIT_TIMEOUT }
            }
            None => true,
        };
        proc_alive && self.pipe.is_connected()
    }
}

/// 线程安全、可共享的提权 Worker IPC 客户端。
///
/// 建议在 UI 主进程全局/状态中长期持有（如 `Arc<ElevatedClient>`）：
/// - 首次需要高权限时按需弹出一次 UAC；
/// - 同一会话内复用常驻 Worker；
/// - 若 Worker 因 10 分钟空闲超时退出或意外断开，下次调用时自动透明重建。
pub struct ElevatedClient {
    inner: Mutex<Option<WorkerSession>>,
    next_id: AtomicU64,
    user_ctx: Mutex<Option<UserContext>>,
}

impl Default for ElevatedClient {
    fn default() -> Self {
        Self::new()
    }
}

impl ElevatedClient {
    /// 创建客户端实例（惰性初始化，构造阶段不拉起 Worker 也不弹窗）。
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(None),
            next_id: AtomicU64::new(1),
            user_ctx: Mutex::new(None),
        }
    }

    /// 判断当前是否已持有一个活跃连接的提权 Worker 管道会话。
    pub fn has_active_session(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    /// 确保提权 Worker 已就绪；若尚未启动或已断开，则按需提权启动并完成 PID 与令牌握手。
    pub fn ensure_started(&self) -> Result<(), IpcError> {
        let user_ctx = self.get_or_capture_user_ctx()?;
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::ensure_session_locked(&mut guard, &user_ctx)
    }

    /// 向提权 Worker 发送请求并等待最终响应（忽略流式 `Progress` 帧）。
    ///
    /// 应在后台线程调用，避免阻塞 UI 事件循环。
    pub fn call(&self, payload: Request) -> Result<Response, IpcError> {
        self.call_with_progress(payload, |_, _, _| {})
    }

    /// 向提权 Worker 发送请求，并在等待最终响应期间通过 `on_progress(done, total, message)`
    /// 实时回调流式进度。
    pub fn call_with_progress<F>(
        &self,
        payload: Request,
        mut on_progress: F,
    ) -> Result<Response, IpcError>
    where
        F: FnMut(u64, u64, &str),
    {
        if matches!(payload, Request::Shutdown) {
            self.shutdown()?;
            return Ok(Response::Ack);
        }

        let user_ctx = self.get_or_capture_user_ctx()?;
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        for attempt in 0..2 {
            Self::ensure_session_locked(&mut guard, &user_ctx)?;

            let req_id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let req = RequestEnvelope {
                version: PROTOCOL_VERSION,
                id: req_id,
                user_ctx: user_ctx.clone(),
                payload: payload.clone(),
            };

            let send_res = {
                let session = guard.as_mut().ok_or(IpcError::Disconnected)?;
                write_frame(&mut session.pipe, &req)
            };
            if let Err(IpcError::Disconnected) = send_res {
                *guard = None;
                if attempt == 0 {
                    continue;
                }
                return Err(IpcError::Disconnected);
            }
            send_res?;

            let mut received_any_frame = false;
            loop {
                let read_res: Result<ResponseEnvelope, IpcError> = {
                    let session = guard.as_mut().ok_or(IpcError::Disconnected)?;
                    read_frame(&mut session.pipe)
                };

                let resp = match read_res {
                    Ok(env) => {
                        received_any_frame = true;
                        env
                    }
                    Err(IpcError::Disconnected) if !received_any_frame && attempt == 0 => {
                        // Worker 恰好在发送请求前因空闲超时退出，透明清理并重建后重发一次。
                        *guard = None;
                        break;
                    }
                    Err(err) => {
                        if matches!(
                            err,
                            IpcError::Disconnected
                                | IpcError::IdleTimeout
                                | IpcError::ProtocolVersionMismatch { .. }
                                | IpcError::RequestIdMismatch { .. }
                        ) {
                            *guard = None;
                        }
                        return Err(err);
                    }
                };

                if resp.version != PROTOCOL_VERSION {
                    *guard = None;
                    return Err(IpcError::ProtocolVersionMismatch {
                        expected: PROTOCOL_VERSION,
                        actual: resp.version,
                    });
                }
                if resp.id != req_id {
                    *guard = None;
                    return Err(IpcError::RequestIdMismatch {
                        expected: req_id,
                        actual: resp.id,
                    });
                }

                match resp.payload {
                    Response::Progress {
                        done,
                        total,
                        message,
                    } => {
                        on_progress(done, total, &message);
                    }
                    Response::Error { code, message } => {
                        return Err(IpcError::RemoteError { code, message });
                    }
                    terminal => return Ok(terminal),
                }
            }
        }

        Err(IpcError::Disconnected)
    }

    /// 若 Worker 正在运行，向其发送 [`Request::Shutdown`] 并等待连接关闭。
    pub fn shutdown(&self) -> Result<(), IpcError> {
        let user_ctx = self
            .user_ctx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .unwrap_or_default();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(mut session) = guard.take() else {
            return Ok(());
        };

        if session.is_alive() {
            let req_id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let req = RequestEnvelope {
                version: PROTOCOL_VERSION,
                id: req_id,
                user_ctx,
                payload: Request::Shutdown,
            };
            if write_frame(&mut session.pipe, &req).is_ok() {
                let _: Result<ResponseEnvelope, _> =
                    session.pipe.read_frame_with_timeout(Duration::from_secs(5));
            }
            if let Some(proc_handle) = &session.process {
                // SAFETY: 等待 Worker 优雅退出的有限等待，不会产生悬垂指针。
                unsafe {
                    let _ = WaitForSingleObject(proc_handle.raw(), SHUTDOWN_WAIT_MS);
                }
            }
        }
        Ok(())
    }

    fn get_or_capture_user_ctx(&self) -> Result<UserContext, IpcError> {
        let mut guard = self.user_ctx.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ctx) = guard.as_ref() {
            return Ok(ctx.clone());
        }
        let captured = UserContext::capture_current()?;
        *guard = Some(captured.clone());
        Ok(captured)
    }

    fn ensure_session_locked(
        guard: &mut Option<WorkerSession>,
        user_ctx: &UserContext,
    ) -> Result<(), IpcError> {
        if let Some(existing) = guard.as_ref() {
            if existing.is_alive() {
                return Ok(());
            }
            *guard = None;
        }

        let session = launch_elevated_worker(user_ctx)?;
        *guard = Some(session);
        Ok(())
    }
}

impl Drop for ElevatedClient {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

/// 供测试与内部会话建立复用的服务端握手校验流程：
/// 读取客户端首条消息，校验协议版本与 `Request::Handshake { token }`，成功后回传 `Response::Ack`。
pub fn server_verify_handshake(
    pipe: &mut PipeStream,
    expected_token: &str,
    timeout: Duration,
) -> Result<(), IpcError> {
    if expected_token.is_empty() {
        return Err(IpcError::InvalidArgument("期望握手令牌不能为空".to_owned()));
    }

    let env: RequestEnvelope = match pipe.read_frame_with_timeout(timeout) {
        Ok(env) => env,
        Err(IpcError::IdleTimeout) => {
            return Err(IpcError::AuthenticationFailed(
                "等待 Worker 握手消息超时".to_owned(),
            ));
        }
        Err(err) => return Err(err),
    };

    if env.version != PROTOCOL_VERSION {
        send_best_effort_error(
            pipe,
            env.id,
            4000,
            format!(
                "协议版本不匹配：服务端 v{PROTOCOL_VERSION}，客户端 v{}",
                env.version
            ),
        );
        return Err(IpcError::ProtocolVersionMismatch {
            expected: PROTOCOL_VERSION,
            actual: env.version,
        });
    }

    match env.payload {
        Request::Handshake { token } => {
            if !constant_time_eq(token.as_bytes(), expected_token.as_bytes()) {
                send_best_effort_error(pipe, env.id, 4003, "一次性握手令牌校验失败".to_owned());
                return Err(IpcError::AuthenticationFailed(
                    "一次性握手令牌校验失败".to_owned(),
                ));
            }
        }
        _ => {
            send_best_effort_error(
                pipe,
                env.id,
                4001,
                "连接首条消息必须为 Handshake".to_owned(),
            );
            return Err(IpcError::AuthenticationFailed(
                "连接首条消息不是 Handshake".to_owned(),
            ));
        }
    }

    let ack = ResponseEnvelope {
        version: PROTOCOL_VERSION,
        id: env.id,
        payload: Response::Ack,
    };
    write_frame(pipe, &ack)?;
    Ok(())
}

fn send_best_effort_error(pipe: &mut PipeStream, req_id: u64, code: u32, message: String) {
    let err_env = ResponseEnvelope {
        version: PROTOCOL_VERSION,
        id: req_id,
        payload: Response::Error { code, message },
    };
    let _ = write_frame(pipe, &err_env);
}

fn launch_elevated_worker(user_ctx: &UserContext) -> Result<WorkerSession, IpcError> {
    let pipe_name = generate_pipe_name()?;
    let token = random_hex_128()?;
    let mut server = NamedPipeServer::create(&pipe_name, &user_ctx.user_sid)?;

    let exe_path = std::env::current_exe()?;
    let parent_pid = std::process::id();
    let parent_ctime = crate::unlock::rm::query_process_creation_time(parent_pid).unwrap_or(0);
    let params = format!(
        "--elevated-worker --pipe={pipe_name} --parent-pid={parent_pid} --parent-ctime={parent_ctime} --token={token}"
    );

    // 固定将提权 Worker 初始工作目录锚定到 `%SystemRoot%\System32`，防止便携版在 Downloads 等目录下
    // 触发当前目录 DLL/EXE 劫持。
    let sys32_dir = format!(
        r"{}\System32",
        std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned())
    );
    let verb_h = HSTRING::from("runas");
    let file_h = HSTRING::from(exe_path.as_os_str());
    let params_h = HSTRING::from(params.as_str());
    let dir_h = HSTRING::from(sys32_dir.as_str());

    let mut sei = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: PCWSTR(verb_h.as_ptr()),
        lpFile: PCWSTR(file_h.as_ptr()),
        lpParameters: PCWSTR(params_h.as_ptr()),
        lpDirectory: PCWSTR(dir_h.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };

    // SAFETY: `sei` 结构体尺寸与所有宽字符串指针在 `ShellExecuteExW` 调用期间保持有效；
    // 返回的 `sei.hProcess` 随后立即交由 `OwnedHandle` 管理关闭。
    if let Err(err) = unsafe { ShellExecuteExW(&mut sei) } {
        if err.code() == ERROR_CANCELLED.to_hresult() {
            return Err(IpcError::ElevationCancelled);
        }
        return Err(IpcError::from_win32_error("ShellExecuteExW(runas)", err));
    }

    let proc_handle = OwnedHandle::from_raw(sei.hProcess).ok_or_else(|| IpcError::Win32 {
        context: "ShellExecuteExW(hProcess)",
        code: 0,
        message: "ShellExecuteExW 未返回有效的子进程句柄".to_owned(),
    })?;

    // 若握手或 PID 校验失败，提前释放服务端管道前主动终止已拉起的 Worker 子进程，防止管道释放后被抢注接管。
    struct TerminateOnAbort<'a> {
        handle: &'a OwnedHandle,
        armed: bool,
    }
    impl Drop for TerminateOnAbort<'_> {
        fn drop(&mut self) {
            if self.armed {
                // SAFETY: 仅在握手异常终止路径尝试结束刚拉起的未握手子进程（忽略权限不足）。
                unsafe {
                    let _ = TerminateProcess(self.handle.raw(), 1);
                }
            }
        }
    }
    let mut abort_guard = TerminateOnAbort {
        handle: &proc_handle,
        armed: true,
    };

    // SAFETY: `proc_handle` 为有效的进程内核句柄。
    let expected_pid = unsafe { GetProcessId(proc_handle.raw()) };
    if expected_pid == 0 {
        return Err(IpcError::from_last_win32("GetProcessId"));
    }

    let mut pipe = server.accept_with_process(expected_pid, &proc_handle, CONNECT_TIMEOUT)?;
    server_verify_handshake(&mut pipe, &token, HANDSHAKE_TIMEOUT)?;
    abort_guard.armed = false;
    drop(abort_guard);

    Ok(WorkerSession {
        pipe,
        process: Some(proc_handle),
    })
}

#[cfg(test)]
impl ElevatedClient {
    /// 仅供单元测试在同进程内注入已建立握手的管道流以验证 `call` / `call_with_progress` / `shutdown`。
    pub(crate) fn install_test_session(&self, pipe: PipeStream) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(WorkerSession {
            pipe,
            process: None,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::super::protocol::{RegistryHive, RegistryView};
    use super::*;

    #[test]
    fn elevated_client_streams_progress_and_shuts_down() {
        let ctx = UserContext::capture_current().expect("采集用户上下文失败");
        let rand = random_hex_128().expect("生成随机后缀失败");
        let pipe_name = format!(
            r"\\.\pipe\FastUninstallerTest_client_{}_{}",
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
                .expect("握手应当成功");

            let req: RequestEnvelope = read_frame(&mut pipe).expect("读取业务请求失败");
            assert!(matches!(
                req.payload,
                Request::DeleteRegistryKey { dry_run: true, .. }
            ));

            write_frame(
                &mut pipe,
                &ResponseEnvelope {
                    version: PROTOCOL_VERSION,
                    id: req.id,
                    payload: Response::Progress {
                        done: 1,
                        total: 2,
                        message: "正在校验注册表路径".to_owned(),
                    },
                },
            )
            .expect("发送进度 1 失败");

            write_frame(
                &mut pipe,
                &ResponseEnvelope {
                    version: PROTOCOL_VERSION,
                    id: req.id,
                    payload: Response::Progress {
                        done: 2,
                        total: 2,
                        message: "演练完成".to_owned(),
                    },
                },
            )
            .expect("发送进度 2 失败");

            write_frame(
                &mut pipe,
                &ResponseEnvelope {
                    version: PROTOCOL_VERSION,
                    id: req.id,
                    payload: Response::DeleteRegistryKeyResult {
                        deleted: false,
                        dry_run: true,
                        message: "[演练模式] 将删除注册表键".to_owned(),
                    },
                },
            )
            .expect("发送最终结果失败");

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
            .expect("发送关闭确认失败");
        });

        let mut pipe =
            PipeStream::connect(&pipe_name, Duration::from_secs(5)).expect("客户端连接管道失败");
        write_frame(
            &mut pipe,
            &RequestEnvelope {
                version: PROTOCOL_VERSION,
                id: 1,
                user_ctx: ctx,
                payload: Request::Handshake { token },
            },
        )
        .expect("发送握手失败");
        let ack: ResponseEnvelope = read_frame(&mut pipe).expect("读取握手 Ack 失败");
        assert_eq!(ack.payload, Response::Ack);

        let client = ElevatedClient::new();
        client.install_test_session(pipe);

        let mut progress_log = Vec::new();
        let res = client
            .call_with_progress(
                Request::DeleteRegistryKey {
                    hive: RegistryHive::Hkcu,
                    view: RegistryView::Default,
                    path: r"Software\FastUninstallerTest\demo".to_owned(),
                    dry_run: true,
                },
                |done, total, msg| progress_log.push((done, total, msg.to_owned())),
            )
            .expect("调用应当成功");

        assert_eq!(
            progress_log,
            vec![
                (1, 2, "正在校验注册表路径".to_owned()),
                (2, 2, "演练完成".to_owned()),
            ]
        );
        assert!(matches!(
            res,
            Response::DeleteRegistryKeyResult {
                deleted: false,
                dry_run: true,
                ..
            }
        ));

        client.shutdown().expect("优雅关闭应当成功");
        server_thread.join().expect("服务端线程异常");
    }
}
