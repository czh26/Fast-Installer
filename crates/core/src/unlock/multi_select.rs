//! Explorer 多选启动 250ms 命名管道合并模块。
//!
//! 当用户在 Explorer 中同时选中 N 个文件/目录右键点击「解除占用」时，Windows 会并发拉起 N 个
//! `uninstaller.exe unlock <path>` 实例。本模块通过以下机制将其无缝收敛为单一窗口：
//! 1. **命名互斥量竞争首实例**（`CreateMutexW` + `ERROR_ALREADY_EXISTS`）；
//! 2. **首实例**：立即创建受当前用户 SID ACL 保护（`PIPE_REJECT_REMOTE_CLIENTS`）的命名管道监听线程，
//!    在 [`MULTI_SELECT_MERGE_WINDOW`]（250ms）窗口内持续接收其余启动实例转发来的路径并统一合并展示；
//! 3. **后续实例**：连接命名管道将自身参数路径列表帧写入后等待服务端 ACK 确认，立即退出（`< 5ms`）。

use std::collections::HashSet;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, HANDLE, WAIT_OBJECT_0,
    WAIT_TIMEOUT,
};
use windows::Win32::Security::SECURITY_ATTRIBUTES;
use windows::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows::Win32::System::Threading::{CreateEventW, CreateMutexW, WaitForSingleObject};
use windows::core::{Error as WinError, HSTRING};

use crate::ipc::OwnedHandle;
use crate::ipc::pipe::{PipeStream, SecurityDescriptor, current_session_id};
use crate::ipc::protocol::{UserContext, read_frame, write_frame};
use crate::safety::normalize_path;

use super::rm::{UnlockError, strip_verbatim_prefix};

/// Explorer 多选并发启动合并时间窗（250 ms）。
pub const MULTI_SELECT_MERGE_WINDOW: Duration = Duration::from_millis(250);

const MULTI_SELECT_CONNECT_TIMEOUT: Duration = Duration::from_millis(1200);
const MULTI_SELECT_PIPE_BUF_BYTES: u32 = 32 * 1024;
const MULTI_SELECT_MAX_PATHS_PER_MSG: usize = 4096;

/// 多选命名管道传输帧负载。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MultiSelectWireMessage {
    /// 后续实例转发来的目标路径字符串列表
    Paths(Vec<String>),
    /// 首实例收到并合入队列后的确认帧
    Ack { accepted: usize },
}

/// 竞争命名互斥量后的实例角色判定结果。
pub enum SingleInstanceRole {
    /// 当前进程赢得互斥量成为首实例，持有互斥量内核句柄直至退出。
    Primary(PrimaryInstanceGuard),
    /// 已存在运行中的首实例，当前进程作为后续转发实例。
    Secondary,
}

/// 首实例互斥量生命周期守护，释放前维持首实例独占地位。
pub struct PrimaryInstanceGuard {
    _mutex: OwnedHandle,
    mutex_name: String,
    pipe_name: String,
    user_sid: String,
}

impl PrimaryInstanceGuard {
    /// 返回当前会话使用的互斥量名称。
    pub fn mutex_name(&self) -> &str {
        &self.mutex_name
    }

    /// 返回当前会话使用的多选合并命名管道路径。
    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }

    /// 返回采集到的当前用户 SID。
    pub fn user_sid(&self) -> &str {
        &self.user_sid
    }
}

/// 返回默认当前会话的多选合并互斥量与命名管道名称。
pub fn default_multi_select_names() -> Result<(String, String), UnlockError> {
    let session_id = current_session_id().unwrap_or(0);
    Ok((
        format!(r"Local\FastUninstaller_Unlock_Single_{session_id}"),
        format!(r"\\.\pipe\FastUninstaller_Unlock_Multi_{session_id}"),
    ))
}

/// 通过命名互斥量竞争判断当前进程是否为首实例。
pub fn acquire_single_instance_role(
    mutex_name: &str,
    pipe_name: &str,
    user_sid: &str,
) -> Result<SingleInstanceRole, UnlockError> {
    let mutex_h = HSTRING::from(mutex_name);
    // SAFETY: `mutex_h` 为有效以 `\0` 结尾宽字符串，返回句柄交由 `OwnedHandle` 接管。
    let raw = unsafe { CreateMutexW(None, false, &mutex_h) }
        .map_err(|e| UnlockError::from_win32_error("CreateMutexW(UnlockSingle)", e))?;
    let last_err = WinError::from_thread();
    let Some(handle) = OwnedHandle::from_raw(raw) else {
        return Err(UnlockError::Win32 {
            context: "CreateMutexW(UnlockSingle)",
            code: 0,
            message: "返回无效互斥量句柄".to_owned(),
        });
    };

    if last_err.code() == ERROR_ALREADY_EXISTS.to_hresult() {
        drop(handle);
        return Ok(SingleInstanceRole::Secondary);
    }

    Ok(SingleInstanceRole::Primary(PrimaryInstanceGuard {
        _mutex: handle,
        mutex_name: mutex_name.to_owned(),
        pipe_name: pipe_name.to_owned(),
        user_sid: user_sid.to_owned(),
    }))
}

/// 将路径列表编码为可直接经管道发送的线协议消息。
pub fn encode_paths_wire_message(paths: &[PathBuf]) -> MultiSelectWireMessage {
    let items = paths
        .iter()
        .take(MULTI_SELECT_MAX_PATHS_PER_MSG)
        .filter_map(|p| {
            let s = p.to_string_lossy().trim().to_owned();
            (!s.is_empty()).then_some(s)
        })
        .collect();
    MultiSelectWireMessage::Paths(items)
}

/// 将收到的线协议消息解码并规范化为 `PathBuf` 列表。
pub fn decode_paths_wire_message(msg: MultiSelectWireMessage) -> Vec<PathBuf> {
    match msg {
        MultiSelectWireMessage::Paths(items) => items
            .into_iter()
            .take(MULTI_SELECT_MAX_PATHS_PER_MSG)
            .filter_map(|raw| normalize_target_path_buf(Path::new(&raw)))
            .collect(),
        MultiSelectWireMessage::Ack { .. } => Vec::new(),
    }
}

/// 对目标路径做规范化清洗（尽量保留绝对路径并剥离 `\\?\` 逐字前缀）。
pub fn normalize_target_path_buf(path: &Path) -> Option<PathBuf> {
    let raw = path.to_str()?.trim();
    if raw.is_empty() {
        return None;
    }
    if let Ok(norm) = normalize_path(path) {
        return Some(norm.to_path_buf());
    }
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let clean = strip_verbatim_prefix(&abs.to_string_lossy());
    (!clean.trim().is_empty()).then(|| PathBuf::from(clean))
}

/// 将新一批路径去重合并进已有路径集合，返回本次实际新增的路径数量。
pub fn merge_target_paths(
    existing: &mut Vec<PathBuf>,
    incoming: impl IntoIterator<Item = PathBuf>,
) -> usize {
    let mut seen: HashSet<String> = existing
        .iter()
        .filter_map(|p| normalize_target_path_buf(p))
        .map(|p| p.to_string_lossy().to_ascii_lowercase())
        .collect();

    let mut added = 0usize;
    for candidate in incoming {
        let Some(norm) = normalize_target_path_buf(&candidate) else {
            continue;
        };
        let key = norm.to_string_lossy().to_ascii_lowercase();
        if seen.insert(key) {
            existing.push(norm);
            added += 1;
        }
    }
    added
}

/// 后续实例使用：连接首实例命名管道，发送当前路径列表并等待 ACK 后立刻返回。
pub fn forward_paths_to_primary(
    pipe_name: &str,
    paths: &[PathBuf],
    timeout: Duration,
) -> Result<usize, UnlockError> {
    let mut stream = PipeStream::connect(pipe_name, timeout)?;
    let msg = encode_paths_wire_message(paths);
    write_frame(&mut stream, &msg)?;
    let ack: MultiSelectWireMessage = stream.read_frame_with_timeout(timeout)?;
    match ack {
        MultiSelectWireMessage::Ack { accepted } => Ok(accepted),
        MultiSelectWireMessage::Paths(_) => Ok(paths.len()),
    }
}

/// 首实例使用：创建首个命名管道监听实例，在 `window`（默认 250ms）内持续接收其余实例转发的路径。
///
/// 之所以把首个 `CreateNamedPipeW` 从后台监听循环拆出来提前创建，是为了确保首实例在弹出窗口前
/// 命名管道就已经处于监听态，彻底消除并发启动时的 `ERROR_FILE_NOT_FOUND` 竞态窗口。
pub struct MultiSelectPipeListener {
    first_instance: OwnedHandle,
    pipe_name: String,
    user_sid: String,
}

impl MultiSelectPipeListener {
    /// 立即创建受当前用户 SID 保护的首个命名管道监听实例。
    pub fn bind(pipe_name: &str, user_sid: &str) -> Result<Self, UnlockError> {
        let first_instance = create_pipe_instance(pipe_name, user_sid, true)?;
        Ok(Self {
            first_instance,
            pipe_name: pipe_name.to_owned(),
            user_sid: user_sid.to_owned(),
        })
    }

    /// 在 `window` 时间窗内接收所有后续实例的路径；每收到一批即调用 `on_batch` 实时回调（便于 UI 线程增量合并），
    /// 窗口结束或 `stop_flag` 置位后返回全部收到的路径。
    pub fn collect_within_window<F>(
        self,
        window: Duration,
        stop_flag: Arc<AtomicBool>,
        mut on_batch: F,
    ) -> Vec<PathBuf>
    where
        F: FnMut(Vec<PathBuf>),
    {
        let mut collected = Vec::new();
        let deadline = Instant::now() + window;
        let mut current_handle = self.first_instance;

        while !stop_flag.load(Ordering::Relaxed) {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let remaining = deadline.saturating_duration_since(now);
            let wait_slice = remaining.min(Duration::from_millis(40));

            let connected = match accept_one_client(&current_handle, wait_slice, &stop_flag) {
                AcceptStep::Connected => true,
                AcceptStep::TimedOut => {
                    if Instant::now() >= deadline {
                        break;
                    }
                    continue;
                }
                AcceptStep::Stopped | AcceptStep::Error => break,
            };

            if !connected {
                break;
            }

            // 在读取并关闭当前客户端流之前先预创建下一个监听实例，保证管道无缝衔接不断档。
            let next_instance = create_pipe_instance(&self.pipe_name, &self.user_sid, false).ok();

            let mut client_pipe = current_handle;
            let batch = read_client_paths_and_ack(&mut client_pipe);
            drop(client_pipe);

            if !batch.is_empty() {
                merge_target_paths(&mut collected, batch.iter().cloned());
                on_batch(batch);
            }

            let Some(next) = next_instance else {
                break;
            };
            current_handle = next;
        }

        collected
    }
}

/// 在首实例端以阻塞/同步方式收集并合并初始路径 + 250ms 内到来的其余路径（便于 CLI 或测试复用）。
pub fn coordinate_or_forward(
    mutex_name: &str,
    pipe_name: &str,
    initial_paths: &[PathBuf],
    merge_window: Duration,
) -> Result<Option<(PrimaryInstanceGuard, MultiSelectPipeListener, Vec<PathBuf>)>, UnlockError> {
    let user_ctx = UserContext::capture_current()?;
    match acquire_single_instance_role(mutex_name, pipe_name, &user_ctx.user_sid)? {
        SingleInstanceRole::Primary(guard) => {
            let listener = MultiSelectPipeListener::bind(pipe_name, &user_ctx.user_sid)?;
            let mut normalized = Vec::new();
            merge_target_paths(&mut normalized, initial_paths.iter().cloned());
            let _ = merge_window;
            Ok(Some((guard, listener, normalized)))
        }
        SingleInstanceRole::Secondary => {
            forward_paths_to_primary(pipe_name, initial_paths, MULTI_SELECT_CONNECT_TIMEOUT)?;
            Ok(None)
        }
    }
}

enum AcceptStep {
    Connected,
    TimedOut,
    Stopped,
    Error,
}

fn accept_one_client(
    pipe_handle: &OwnedHandle,
    timeout: Duration,
    stop_flag: &AtomicBool,
) -> AcceptStep {
    // SAFETY: 创建手动重置事件，由 `OwnedHandle` 释放。
    let Ok(raw_ev) = (unsafe { CreateEventW(None, true, false, None) }) else {
        return AcceptStep::Error;
    };
    let Some(event) = OwnedHandle::from_raw(raw_ev) else {
        return AcceptStep::Error;
    };

    let mut overlapped = OVERLAPPED {
        hEvent: event.raw(),
        ..Default::default()
    };

    // SAFETY: `pipe_handle` 为重叠异步命名管道句柄，`overlapped` 在调用及等待期间保持有效。
    let res = unsafe { ConnectNamedPipe(pipe_handle.raw(), Some(&mut overlapped)) };
    match res {
        Ok(()) => AcceptStep::Connected,
        Err(err) if err.code() == ERROR_PIPE_CONNECTED.to_hresult() => AcceptStep::Connected,
        Err(err) if err.code() == ERROR_IO_PENDING.to_hresult() => {
            let wait_ms = u32::try_from(timeout.as_millis()).unwrap_or(40).max(1);
            if stop_flag.load(Ordering::Relaxed) {
                cancel_overlapped(pipe_handle.raw(), &overlapped);
                return AcceptStep::Stopped;
            }
            // SAFETY: `event` 为有效的事件对象句柄。
            let wait = unsafe { WaitForSingleObject(event.raw(), wait_ms) };
            if wait == WAIT_OBJECT_0 {
                let mut dummy = 0u32;
                // SAFETY: 连接已完成，获取重叠结果。
                let ok = unsafe {
                    GetOverlappedResult(pipe_handle.raw(), &overlapped, &mut dummy, false)
                };
                return if ok.is_ok() {
                    AcceptStep::Connected
                } else {
                    AcceptStep::Error
                };
            }
            if wait == WAIT_TIMEOUT {
                if cancel_overlapped(pipe_handle.raw(), &overlapped) {
                    return AcceptStep::Connected;
                }
                return AcceptStep::TimedOut;
            }
            if cancel_overlapped(pipe_handle.raw(), &overlapped) {
                return AcceptStep::Connected;
            }
            AcceptStep::Error
        }
        Err(_) => AcceptStep::Error,
    }
}

fn cancel_overlapped(handle: HANDLE, overlapped: &OVERLAPPED) -> bool {
    // SAFETY: 取消挂起的异步 `ConnectNamedPipe` 并排空 I/O 状态，确保栈上 `overlapped` 离开作用域前已无人引用。
    unsafe {
        let _ = CancelIoEx(handle, Some(overlapped));
        let mut dummy = 0u32;
        GetOverlappedResult(handle, overlapped, &mut dummy, true).is_ok()
    }
}

fn read_client_paths_and_ack(pipe_handle: &mut OwnedHandle) -> Vec<PathBuf> {
    // 为每个入站客户端构建只读/写包装（通过 DuplicateHandle 转移或借用，这里直接使用临时 PipeStream-like 读写）。
    // 注意：为避免改变 ipc::pipe::PipeStream 的私有构造函数，利用 ReadFile/WriteFile 重叠辅助帧。
    let mut stream = OwnedPipeIo::new(pipe_handle.raw());
    let Ok(msg) = read_frame::<_, MultiSelectWireMessage>(&mut stream) else {
        return Vec::new();
    };
    let paths = decode_paths_wire_message(msg);
    let ack = MultiSelectWireMessage::Ack {
        accepted: paths.len(),
    };
    let _ = write_frame(&mut stream, &ack);
    paths
}

struct OwnedPipeIo {
    raw: HANDLE,
    event: Option<OwnedHandle>,
}

impl OwnedPipeIo {
    fn new(raw: HANDLE) -> Self {
        // SAFETY: 调用 `CreateEventW(None, true, false, None)` 创建命名管道异步重叠 I/O 使用的匿名手动重置事件，
        // 若创建成功则立即移交至 RAII `OwnedHandle` 自动管理生命周期。
        let event = unsafe { CreateEventW(None, true, false, None) }
            .ok()
            .and_then(OwnedHandle::from_raw);
        Self { raw, event }
    }
}

impl std::io::Read for OwnedPipeIo {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use windows::Win32::Foundation::{ERROR_BROKEN_PIPE, ERROR_HANDLE_EOF};
        use windows::Win32::Storage::FileSystem::ReadFile;
        use windows::Win32::System::Threading::ResetEvent;

        if buf.is_empty() {
            return Ok(0);
        }
        let ev = self
            .event
            .as_ref()
            .ok_or_else(|| std::io::Error::other("管道 I/O 事件句柄无效"))?;
        // SAFETY: `ev` 为有效手动重置事件句柄。
        unsafe {
            ResetEvent(ev.raw()).map_err(|e| std::io::Error::from_raw_os_error(e.code().0))?;
        }
        let mut ov = OVERLAPPED {
            hEvent: ev.raw(),
            ..Default::default()
        };
        let mut n = 0u32;
        let len = buf.len().min(u32::MAX as usize);
        // SAFETY: `buf` 与 `ov` 在调用与等待期间保持有效。
        match unsafe { ReadFile(self.raw, Some(&mut buf[..len]), Some(&mut n), Some(&mut ov)) } {
            Ok(()) => Ok(n as usize),
            Err(e)
                if e.code() == ERROR_BROKEN_PIPE.to_hresult()
                    || e.code() == ERROR_HANDLE_EOF.to_hresult() =>
            {
                Ok(0)
            }
            Err(e) if e.code() == ERROR_IO_PENDING.to_hresult() => {
                // SAFETY: 等待最多 1 秒完成帧读取。
                let wait = unsafe { WaitForSingleObject(ev.raw(), 1000) };
                if wait != WAIT_OBJECT_0 {
                    cancel_overlapped(self.raw, &ov);
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "多选管道读取超时",
                    ));
                }
                let mut xfer = 0u32;
                // SAFETY: I/O 已完成。
                unsafe { GetOverlappedResult(self.raw, &ov, &mut xfer, false) }
                    .map(|()| xfer as usize)
                    .map_err(|err| std::io::Error::from_raw_os_error(err.code().0))
            }
            Err(e) => Err(std::io::Error::from_raw_os_error(e.code().0)),
        }
    }
}

impl std::io::Write for OwnedPipeIo {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        use windows::Win32::Storage::FileSystem::WriteFile;
        use windows::Win32::System::Threading::ResetEvent;

        if buf.is_empty() {
            return Ok(0);
        }
        let ev = self
            .event
            .as_ref()
            .ok_or_else(|| std::io::Error::other("管道 I/O 事件句柄无效"))?;
        // SAFETY: `ev` 为有效手动重置事件句柄。
        unsafe {
            ResetEvent(ev.raw()).map_err(|e| std::io::Error::from_raw_os_error(e.code().0))?;
        }
        let mut ov = OVERLAPPED {
            hEvent: ev.raw(),
            ..Default::default()
        };
        let mut n = 0u32;
        let len = buf.len().min(u32::MAX as usize);
        // SAFETY: `buf` 与 `ov` 在调用与等待期间保持有效。
        match unsafe { WriteFile(self.raw, Some(&buf[..len]), Some(&mut n), Some(&mut ov)) } {
            Ok(()) => Ok(n as usize),
            Err(e) if e.code() == ERROR_IO_PENDING.to_hresult() => {
                // SAFETY: 等待写入 ACK 完成。
                let wait = unsafe { WaitForSingleObject(ev.raw(), 1000) };
                if wait != WAIT_OBJECT_0 {
                    cancel_overlapped(self.raw, &ov);
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "多选管道写入超时",
                    ));
                }
                let mut xfer = 0u32;
                // SAFETY: I/O 已完成。
                unsafe { GetOverlappedResult(self.raw, &ov, &mut xfer, false) }
                    .map(|()| xfer as usize)
                    .map_err(|err| std::io::Error::from_raw_os_error(err.code().0))
            }
            Err(e) => Err(std::io::Error::from_raw_os_error(e.code().0)),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn create_pipe_instance(
    pipe_name: &str,
    user_sid: &str,
    first_instance: bool,
) -> Result<OwnedHandle, UnlockError> {
    let sd = SecurityDescriptor::for_pipe_user(user_sid)?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.as_ptr(),
        bInheritHandle: false.into(),
    };
    let name_h = HSTRING::from(pipe_name);
    let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if first_instance {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }

    // SAFETY: `name_h` 与 `sa` 在调用期间存活，内核会拷贝安全描述符；返回的管道句柄由 `OwnedHandle` 管理。
    let raw = unsafe {
        CreateNamedPipeW(
            &name_h,
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            MULTI_SELECT_PIPE_BUF_BYTES,
            MULTI_SELECT_PIPE_BUF_BYTES,
            0,
            Some(&sa),
        )
    };
    OwnedHandle::from_raw(raw).ok_or_else(|| UnlockError::Win32 {
        context: "CreateNamedPipeW(MultiSelect)",
        code: WinError::from_thread().code().0 as u32,
        message: WinError::from_thread().message(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::pipe::random_hex_128;

    #[test]
    fn wire_message_roundtrip_and_path_merging_dedup_work() {
        let mut paths = vec![PathBuf::from(r"C:\Temp\Demo\A.txt")];
        let msg = encode_paths_wire_message(&[
            PathBuf::from(r"C:\Temp\Demo\a.txt"),
            PathBuf::from(r"C:\Temp\Demo\B.txt"),
            PathBuf::from(r"\\?\C:\Temp\Demo\C.txt"),
        ]);
        let decoded = decode_paths_wire_message(msg);
        assert_eq!(decoded.len(), 3);

        let added = merge_target_paths(&mut paths, decoded);
        assert_eq!(added, 2, "大小写相同的 a.txt 应去重，仅新增 B.txt 与 C.txt");
        assert_eq!(paths.len(), 3);
    }

    #[test]
    fn multi_select_mutex_and_named_pipe_merges_secondary_instances_within_250ms() {
        let ctx = UserContext::capture_current().unwrap();
        let rand = random_hex_128().unwrap();
        let mutex_name = format!(
            r"Local\FastUninstallerTest_MS_{}_{rand}",
            std::process::id()
        );
        let pipe_name = format!(
            r"\\.\pipe\FastUninstallerTest_MS_{}_{rand}",
            std::process::id()
        );

        // 1) 首实例竞争成功
        let SingleInstanceRole::Primary(primary_guard) =
            acquire_single_instance_role(&mutex_name, &pipe_name, &ctx.user_sid).unwrap()
        else {
            panic!("首个实例应获得 Primary 角色");
        };
        let listener = MultiSelectPipeListener::bind(&pipe_name, &ctx.user_sid).unwrap();

        // 2) 后续实例（同线程/跨线程）看到已存在互斥量，转为 Secondary 并经管道转发路径
        assert!(matches!(
            acquire_single_instance_role(&mutex_name, &pipe_name, &ctx.user_sid).unwrap(),
            SingleInstanceRole::Secondary
        ));

        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop_flag);
        let pipe_clone1 = pipe_name.clone();
        let pipe_clone2 = pipe_name.clone();

        let server_thread = std::thread::spawn(move || {
            let mut merged = vec![PathBuf::from(r"C:\Temp\file1.txt")];
            let extra =
                listener.collect_within_window(Duration::from_millis(250), stop_clone, |_batch| {});
            merge_target_paths(&mut merged, extra);
            merged
        });

        let c1 = std::thread::spawn(move || {
            let accepted = forward_paths_to_primary(
                &pipe_clone1,
                &[PathBuf::from(r"C:\Temp\file2.txt")],
                Duration::from_secs(2),
            )
            .unwrap();
            assert_eq!(accepted, 1);
        });
        let c2 = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(30));
            let accepted = forward_paths_to_primary(
                &pipe_clone2,
                &[
                    PathBuf::from(r"C:\Temp\FILE2.txt"),
                    PathBuf::from(r"C:\Temp\file3.txt"),
                ],
                Duration::from_secs(2),
            )
            .unwrap();
            assert_eq!(accepted, 2);
        });

        c1.join().unwrap();
        c2.join().unwrap();
        let merged = server_thread.join().unwrap();
        drop(primary_guard);

        assert_eq!(
            merged.len(),
            3,
            "合并去重后应包含 file1/file2/file3：{merged:?}"
        );
    }
}
