//! 用户态 `ReadDirectoryChangesW` 实时目录监控回退引擎。
//!
//! # 适用场景
//! 当目标卷非 NTFS（如 ReFS/FAT32/exFAT）、未开启 USN 日志、或普通权限运行且用户取消 UAC 提权导致
//! `\\.\C:` 卷句柄打开返回 `AccessDenied` 时，由本模块在用户态启动轻量异步 `ReadDirectoryChangesW`
//! 递归目录监控，与两级 `DirSnapshot` 快照协同捕获任意深度的文件/目录创建、修改与删除事件。
//!
//! # 异步 I/O 与安全退出保障
//! - 每个受监控根目录使用独立后台线程 + `FILE_FLAG_OVERLAPPED` 异步读取；
//! - `start` 会等待全部监控线程完成首次 `ReadDirectoryChangesW` 挂接后才返回，消除启动初期漏事件窗口；
//! - `stop` 通过共享手动重置停止事件唤醒全部线程，并严格执行 `CancelIoEx` + `GetOverlappedResult(..., true)`
//!   排空未决异步 I/O 后再释放堆缓冲区与 `OVERLAPPED`，杜绝悬垂指针或退出卡死。

use std::collections::HashMap;
use std::ffi::c_void;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_IO_PENDING, ERROR_NOTIFY_ENUM_DIR, ERROR_OPERATION_ABORTED,
    WAIT_OBJECT_0,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ACTION_ADDED, FILE_ACTION_MODIFIED, FILE_ACTION_REMOVED,
    FILE_ACTION_RENAMED_NEW_NAME, FILE_ACTION_RENAMED_OLD_NAME, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_DIR_NAME,
    FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, ReadDirectoryChangesW,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::Threading::{
    CreateEventW, INFINITE, ResetEvent, SetEvent, WaitForMultipleObjects,
};
use windows::core::HSTRING;

use crate::ipc::OwnedHandle;

use super::TraceError;

/// 单次 `ReadDirectoryChangesW` 缓冲区大小（64 KiB，按 `u32` 分配以确保满足 `DWORD` 4 字节对齐要求）。
const WATCH_BUFFER_WORDS: usize = 16 * 1024;

/// 默认单个监控会话最多保留的原始目录变更事件上限，防止高频写盘导致内存膨胀。
pub const DEFAULT_WATCHER_MAX_EVENTS: usize = 200_000;

/// 停止监控前短暂排空末尾文件系统通知的缓冲等待毫秒数。
const STOP_FLUSH_DELAY_MS: u64 = 60;

/// 单个 `FILE_NOTIFY_INFORMATION` 原始解析记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawDirNotifyRecord {
    /// 结合监控根目录拼接后的完整路径。
    pub path: PathBuf,
    /// 末级文件或目录名称。
    pub file_name: String,
    /// Win32 `FILE_ACTION_*` 动作码。
    pub action: u32,
}

/// 折叠合并后的用户态目录监控文件事件。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchedDirEvent {
    /// 文件或目录完整路径。
    pub path: PathBuf,
    /// 末级文件或目录名称。
    pub file_name: String,
    /// 是否为目录（根据磁盘元数据与子路径推断）。
    pub is_dir: bool,
    /// 安装窗口期内是否发生新建或重命名移入。
    pub created: bool,
    /// 安装窗口期内是否发生内容修改。
    pub modified: bool,
    /// 安装窗口期内是否发生删除或重命名移出。
    pub deleted: bool,
}

/// 用户态 `ReadDirectoryChangesW` 目录监控配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirWatcherConfig {
    /// 要递归监控的根目录列表。
    pub roots: Vec<PathBuf>,
    /// 最多记录的原始通知条数上限。
    pub max_events: usize,
}

impl DirWatcherConfig {
    /// 使用指定根目录列表构造默认配置。
    pub fn with_roots(roots: Vec<PathBuf>) -> Self {
        Self {
            roots,
            max_events: DEFAULT_WATCHER_MAX_EVENTS,
        }
    }
}

/// 停止监控后返回的事件与状态汇总。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirWatchReport {
    /// 成功启动监控的根目录列表。
    pub watched_roots: Vec<PathBuf>,
    /// 因不存在或无权访问而被跳过的根目录及原因。
    pub skipped_roots: Vec<(PathBuf, String)>,
    /// 折叠合并后的净目录/文件变更事件。
    pub events: Vec<WatchedDirEvent>,
    /// 捕获到的原始通知总条数。
    pub raw_events_captured: u64,
    /// 是否因内核通知队列溢出或事件数超限发生截断。
    pub truncated: bool,
}

#[derive(Default)]
struct WatchSharedState {
    records: Mutex<Vec<RawDirNotifyRecord>>,
    raw_count: Mutex<u64>,
    truncated: AtomicBool,
    max_events: usize,
}

/// 基于 `ReadDirectoryChangesW` 的多根异步用户态目录监控会话。
pub struct UserModeDirWatcher {
    stop_event: Arc<OwnedHandle>,
    watched_roots: Vec<PathBuf>,
    skipped_roots: Vec<(PathBuf, String)>,
    shared: Arc<WatchSharedState>,
    threads: Vec<JoinHandle<()>>,
    stopped: bool,
}

impl std::fmt::Debug for UserModeDirWatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserModeDirWatcher")
            .field("watched_roots", &self.watched_roots)
            .field("skipped_roots", &self.skipped_roots)
            .field("threads", &self.threads.len())
            .field("stopped", &self.stopped)
            .finish()
    }
}

impl UserModeDirWatcher {
    /// 为配置中的根目录集合启动后台异步 `ReadDirectoryChangesW` 监控。
    ///
    /// 本函数会等待每个成功打开的监控线程完成首次 `ReadDirectoryChangesW` 挂接后才返回，
    /// 从而避免调用方紧接着写入文件时因线程尚未就绪而漏掉事件。
    pub fn start(cfg: DirWatcherConfig) -> Result<Self, TraceError> {
        let stop_event = Arc::new(create_manual_event()?);
        let shared = Arc::new(WatchSharedState {
            records: Mutex::new(Vec::new()),
            raw_count: Mutex::new(0),
            truncated: AtomicBool::new(false),
            max_events: cfg.max_events.max(1),
        });

        let mut watched_roots = Vec::new();
        let mut skipped_roots = Vec::new();
        let mut threads = Vec::new();
        let mut seen_lower = std::collections::HashSet::new();

        for root in cfg.roots {
            let norm_key = root
                .to_string_lossy()
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_ascii_lowercase();
            if norm_key.is_empty() || !seen_lower.insert(norm_key) {
                continue;
            }
            if !root.is_dir() {
                skipped_roots.push((root, "目录不存在，已跳过实时监控".to_owned()));
                continue;
            }

            let dir_handle = match open_watch_dir_handle(&root) {
                Ok(h) => h,
                Err(err) => {
                    skipped_roots.push((root, err));
                    continue;
                }
            };
            let io_event = match create_manual_event() {
                Ok(ev) => ev,
                Err(err) => {
                    skipped_roots.push((root, err.to_string()));
                    continue;
                }
            };

            let ready = Arc::new((
                Mutex::new(Option::<Result<(), String>>::None),
                Condvar::new(),
            ));
            let ready_clone = Arc::clone(&ready);
            let stop_clone = Arc::clone(&stop_event);
            let shared_clone = Arc::clone(&shared);
            let root_clone = root.clone();

            let handle = thread::Builder::new()
                .name("trace-rdc-watcher".to_owned())
                .spawn(move || {
                    watch_root_loop(
                        &root_clone,
                        dir_handle,
                        io_event,
                        stop_clone,
                        shared_clone,
                        ready_clone,
                    );
                })
                .map_err(TraceError::Io)?;

            // 等待该线程完成首次 ReadDirectoryChangesW 投递
            let (lock, cvar) = &*ready;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            while guard.is_none() {
                guard = cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
            }
            match guard.take() {
                Some(Ok(())) => {
                    watched_roots.push(root);
                    threads.push(handle);
                }
                Some(Err(reason)) => {
                    let _ = handle.join();
                    skipped_roots.push((root, reason));
                }
                None => {
                    let _ = handle.join();
                    skipped_roots.push((root, "目录监控线程初始化状态未知".to_owned()));
                }
            }
        }

        Ok(Self {
            stop_event,
            watched_roots,
            skipped_roots,
            shared,
            threads,
            stopped: false,
        })
    }

    /// 返回正在监控的根目录数量。
    pub fn watched_root_count(&self) -> usize {
        self.watched_roots.len()
    }

    /// 返回正在监控的根目录列表。
    pub fn watched_roots(&self) -> &[PathBuf] {
        &self.watched_roots
    }

    /// 停止全部后台监控线程并输出折叠合并后的变更报告。
    pub fn stop(mut self) -> DirWatchReport {
        self.stop_inner();
        let raw_records = {
            let mut guard = self
                .shared
                .records
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        let raw_events_captured = *self
            .shared
            .raw_count
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let events = collapse_notify_records(&raw_records);

        DirWatchReport {
            watched_roots: std::mem::take(&mut self.watched_roots),
            skipped_roots: std::mem::take(&mut self.skipped_roots),
            events,
            raw_events_captured,
            truncated: self.shared.truncated.load(Ordering::Relaxed),
        }
    }

    fn stop_inner(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        if !self.threads.is_empty() {
            thread::sleep(Duration::from_millis(STOP_FLUSH_DELAY_MS));
        }
        // SAFETY: `stop_event` 为有效的 Win32 手动重置事件句柄，置位后会唤醒全部阻塞中的监控线程。
        unsafe {
            let _ = SetEvent(self.stop_event.raw());
        }
        for handle in self.threads.drain(..) {
            let _ = handle.join();
        }
    }
}

impl Drop for UserModeDirWatcher {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

/// 纯 Rust 函数：解析 `ReadDirectoryChangesW` 返回的 `FILE_NOTIFY_INFORMATION` 连续字节缓冲区。
///
/// 本函数无 Win32 系统调用依赖，可直接用于单元测试。
pub fn parse_file_notify_information(
    root: &Path,
    buf: &[u8],
) -> Result<Vec<RawDirNotifyRecord>, TraceError> {
    let mut records = Vec::new();
    let mut offset = 0usize;

    while offset < buf.len() {
        let remaining = &buf[offset..];
        if remaining.len() < 12 {
            return Err(TraceError::InvalidUsnRecord(format!(
                "偏移 {offset} 处 FILE_NOTIFY_INFORMATION 头部不足 12 字节"
            )));
        }

        let next_entry_offset =
            u32::from_le_bytes([remaining[0], remaining[1], remaining[2], remaining[3]]) as usize;
        let action = u32::from_le_bytes([remaining[4], remaining[5], remaining[6], remaining[7]]);
        let name_len =
            u32::from_le_bytes([remaining[8], remaining[9], remaining[10], remaining[11]]) as usize;

        if !name_len.is_multiple_of(2) {
            return Err(TraceError::InvalidUsnRecord(format!(
                "偏移 {offset} 处 FILE_NOTIFY_INFORMATION FileNameLength={name_len} 非偶数"
            )));
        }
        let Some(name_end) = 12usize.checked_add(name_len) else {
            return Err(TraceError::InvalidUsnRecord(format!(
                "偏移 {offset} 处 FILE_NOTIFY_INFORMATION 文件名长度溢出"
            )));
        };
        if name_end > remaining.len() {
            return Err(TraceError::InvalidUsnRecord(format!(
                "偏移 {offset} 处 FILE_NOTIFY_INFORMATION 文件名越界（需要 {name_end}，剩余 {}）",
                remaining.len()
            )));
        }

        let utf16_units: Vec<u16> = remaining[12..name_end]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let rel_name = String::from_utf16_lossy(&utf16_units);
        if !rel_name.is_empty() {
            let full_path = root.join(rel_name.replace('/', "\\"));
            let file_name = full_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| rel_name.clone());
            records.push(RawDirNotifyRecord {
                path: full_path,
                file_name,
                action,
            });
        }

        if next_entry_offset == 0 {
            break;
        }
        if next_entry_offset < 12
            || offset
                .checked_add(next_entry_offset)
                .is_none_or(|n| n > buf.len())
        {
            return Err(TraceError::InvalidUsnRecord(format!(
                "偏移 {offset} 处 NextEntryOffset={next_entry_offset} 非法或越界"
            )));
        }
        offset += next_entry_offset;
    }

    Ok(records)
}

/// 纯 Rust 函数：将同一路径在监控期间产生的一组连续通知折叠为净状态事件。
pub fn collapse_notify_records(records: &[RawDirNotifyRecord]) -> Vec<WatchedDirEvent> {
    collapse_notify_records_with_is_dir(records, |p| {
        fs::symlink_metadata(p).is_ok_and(|m| m.is_dir())
    })
}

pub(crate) fn collapse_notify_records_with_is_dir<F>(
    records: &[RawDirNotifyRecord],
    mut probe_is_dir: F,
) -> Vec<WatchedDirEvent>
where
    F: FnMut(&Path) -> bool,
{
    let mut index_by_lower: HashMap<String, usize> = HashMap::new();
    let mut out: Vec<WatchedDirEvent> = Vec::new();

    // 预收集已知作为父目录出现的路径，便于在目录于窗口末尾被删或测试无真实磁盘时准确判断 is_dir。
    let mut parent_dirs_lower: std::collections::HashSet<String> = std::collections::HashSet::new();
    for rec in records {
        if let Some(parent) = rec.path.parent() {
            let key = parent
                .to_string_lossy()
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_ascii_lowercase();
            if !key.is_empty() {
                parent_dirs_lower.insert(key);
            }
        }
    }

    for rec in records {
        let key = rec
            .path
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        if key.is_empty() {
            continue;
        }

        let is_create = matches!(
            rec.action,
            x if x == FILE_ACTION_ADDED.0 || x == FILE_ACTION_RENAMED_NEW_NAME.0
        );
        let is_modify = rec.action == FILE_ACTION_MODIFIED.0;
        let is_delete = matches!(
            rec.action,
            x if x == FILE_ACTION_REMOVED.0 || x == FILE_ACTION_RENAMED_OLD_NAME.0
        );
        if !is_create && !is_modify && !is_delete {
            continue;
        }

        let is_dir = parent_dirs_lower.contains(&key) || probe_is_dir(&rec.path);
        if let Some(&idx) = index_by_lower.get(&key) {
            let entry = &mut out[idx];
            entry.is_dir = entry.is_dir || is_dir;
            if is_create {
                entry.created = true;
                entry.deleted = false;
            }
            if is_modify && !entry.deleted {
                entry.modified = true;
            }
            if is_delete {
                entry.deleted = true;
            }
        } else {
            let idx = out.len();
            index_by_lower.insert(key, idx);
            out.push(WatchedDirEvent {
                path: rec.path.clone(),
                file_name: rec.file_name.clone(),
                is_dir,
                created: is_create,
                modified: is_modify && !is_delete,
                deleted: is_delete,
            });
        }
    }

    out
}

fn open_watch_dir_handle(root: &Path) -> Result<OwnedHandle, String> {
    let root_h = HSTRING::from(root.as_os_str());
    // SAFETY: `root_h` 为存在的目录路径；以 `FILE_LIST_DIRECTORY` + 全共享 + `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED`
    // 打开目录句柄供 `ReadDirectoryChangesW` 异步监控，返回的句柄由 `OwnedHandle` RAII 管理释放。
    let raw = unsafe {
        CreateFileW(
            &root_h,
            FILE_LIST_DIRECTORY.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
            None,
        )
    }
    .map_err(|e| {
        if e.code() == ERROR_ACCESS_DENIED.to_hresult() {
            format!(
                "打开监控目录 {} 权限不足，将使用快照差分兜底",
                root.display()
            )
        } else {
            format!("打开监控目录 {} 失败：{}", root.display(), e.message())
        }
    })?;

    OwnedHandle::from_raw(raw)
        .ok_or_else(|| format!("打开监控目录 {} 返回无效句柄", root.display()))
}

fn create_manual_event() -> Result<OwnedHandle, TraceError> {
    // SAFETY: 创建匿名手动重置事件，立即交由 `OwnedHandle` 托管关闭。
    let raw = unsafe { CreateEventW(None, true, false, None) }.map_err(|e| TraceError::Win32 {
        context: "CreateEventW",
        code: e.code().0 as u32,
        message: e.message(),
    })?;
    OwnedHandle::from_raw(raw).ok_or_else(|| TraceError::Win32 {
        context: "CreateEventW",
        code: 0,
        message: "CreateEventW 返回无效事件句柄".to_owned(),
    })
}

type WatchReadySignal = Arc<(Mutex<Option<Result<(), String>>>, Condvar)>;

fn watch_root_loop(
    root: &Path,
    dir_handle: OwnedHandle,
    io_event: OwnedHandle,
    stop_event: Arc<OwnedHandle>,
    shared: Arc<WatchSharedState>,
    ready: WatchReadySignal,
) {
    let mut buf_words = vec![0u32; WATCH_BUFFER_WORDS];
    let notify_filter = FILE_NOTIFY_CHANGE_FILE_NAME
        | FILE_NOTIFY_CHANGE_DIR_NAME
        | FILE_NOTIFY_CHANGE_LAST_WRITE
        | FILE_NOTIFY_CHANGE_SIZE;

    let mut signaled_ready = false;
    let notify_ready = |result: Result<(), String>, signaled: &mut bool| {
        if !*signaled {
            *signaled = true;
            let (lock, cvar) = &*ready;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some(result);
            cvar.notify_all();
        }
    };

    loop {
        // SAFETY: `io_event` 为有效的手动重置事件句柄。
        if unsafe { ResetEvent(io_event.raw()) }.is_err() {
            notify_ready(
                Err(format!("重置监控目录 {} I/O 事件失败", root.display())),
                &mut signaled_ready,
            );
            break;
        }

        let mut overlapped = OVERLAPPED {
            hEvent: io_event.raw(),
            ..Default::default()
        };
        let byte_len = (buf_words.len() * std::mem::size_of::<u32>()) as u32;

        // SAFETY: `dir_handle` 为 `FILE_FLAG_OVERLAPPED` 打开的目录句柄，`buf_words` 为 4 字节对齐的
        // 64 KiB 缓冲区，`overlapped` 在本轮 `WaitForMultipleObjects` 结束或 `CancelIoEx + GetOverlappedResult`
        // 排空之前始终保持固定栈地址且不被释放。
        let issue_res = unsafe {
            ReadDirectoryChangesW(
                dir_handle.raw(),
                buf_words.as_mut_ptr().cast::<c_void>(),
                byte_len,
                true,
                notify_filter,
                None,
                Some(&mut overlapped),
                None,
            )
        };

        if let Err(err) = issue_res
            && err.code() != ERROR_IO_PENDING.to_hresult()
        {
            notify_ready(
                Err(format!(
                    "投递目录 {} ReadDirectoryChangesW 监控失败：{}",
                    root.display(),
                    err.message()
                )),
                &mut signaled_ready,
            );
            break;
        }

        notify_ready(Ok(()), &mut signaled_ready);

        let handles = [stop_event.raw(), io_event.raw()];
        // SAFETY: `handles` 内两个事件句柄均由 `Arc<OwnedHandle>` 或本函数局部 `OwnedHandle` 保证存活。
        let wait_res = unsafe { WaitForMultipleObjects(&handles, false, INFINITE) };
        if wait_res == WAIT_OBJECT_0 {
            cancel_overlapped_and_drain(dir_handle.raw(), &overlapped);
            break;
        }
        if wait_res.0 != WAIT_OBJECT_0.0 + 1 {
            cancel_overlapped_and_drain(dir_handle.raw(), &overlapped);
            break;
        }

        let mut bytes_transferred = 0u32;
        // SAFETY: `io_event` 已就绪，`overlapped` 有效。
        let ov_res = unsafe {
            GetOverlappedResult(dir_handle.raw(), &overlapped, &mut bytes_transferred, false)
        };

        match ov_res {
            Ok(()) => {
                if bytes_transferred == 0 {
                    // 通知缓冲区溢出，标记截断，后续仍由 DirSnapshot 兜底补全。
                    shared.truncated.store(true, Ordering::Relaxed);
                    continue;
                }
                let raw_slice = unsafe {
                    // SAFETY: `buf_words` 总字节长度为 `byte_len`，`bytes_transferred <= byte_len`。
                    let valid_bytes = (bytes_transferred as usize).min(byte_len as usize);
                    std::slice::from_raw_parts(buf_words.as_ptr().cast::<u8>(), valid_bytes)
                };
                if let Ok(parsed) = parse_file_notify_information(root, raw_slice)
                    && !parsed.is_empty()
                {
                    append_records(&shared, parsed);
                }
            }
            Err(err) if err.code() == ERROR_NOTIFY_ENUM_DIR.to_hresult() => {
                shared.truncated.store(true, Ordering::Relaxed);
            }
            Err(err) if err.code() == ERROR_OPERATION_ABORTED.to_hresult() => {
                break;
            }
            Err(_) => {
                break;
            }
        }
    }
}

fn append_records(shared: &WatchSharedState, parsed: Vec<RawDirNotifyRecord>) {
    {
        let mut cnt = shared.raw_count.lock().unwrap_or_else(|e| e.into_inner());
        *cnt = cnt.saturating_add(parsed.len() as u64);
    }

    let mut recs = shared.records.lock().unwrap_or_else(|e| e.into_inner());
    for rec in parsed {
        if recs.len() >= shared.max_events {
            shared.truncated.store(true, Ordering::Relaxed);
            break;
        }
        recs.push(rec);
    }
}

fn cancel_overlapped_and_drain(
    handle: windows::Win32::Foundation::HANDLE,
    overlapped: &OVERLAPPED,
) {
    // SAFETY: 取消挂起的异步 `ReadDirectoryChangesW` 请求并阻塞等待内核确认 I/O 完成，
    // 确保返回后内核不再访问 `buf_words` 与 `overlapped`。
    unsafe {
        let _ = CancelIoEx(handle, Some(overlapped));
        let mut transferred = 0u32;
        let _ = GetOverlappedResult(handle, overlapped, &mut transferred, true);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static NEXT_ID: AtomicU64 = AtomicU64::new(1);

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "fast_uninstall_p3_1_watcher_{tag}_{}_{}",
                std::process::id(),
                seq
            ));
            let _ = fs::create_dir_all(&p);
            Self(p)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn build_notify_entry(action: u32, rel_name: &str, has_next: bool) -> Vec<u8> {
        let units: Vec<u16> = rel_name.encode_utf16().collect();
        let name_bytes = units.len() * 2;
        let raw_len = 12 + name_bytes;
        let aligned_len = (raw_len + 3) & !3;
        let next_offset = if has_next { aligned_len as u32 } else { 0 };

        let mut buf = vec![0u8; aligned_len];
        buf[0..4].copy_from_slice(&next_offset.to_le_bytes());
        buf[4..8].copy_from_slice(&action.to_le_bytes());
        buf[8..12].copy_from_slice(&(name_bytes as u32).to_le_bytes());
        for (i, u) in units.iter().enumerate() {
            let off = 12 + i * 2;
            buf[off..off + 2].copy_from_slice(&u.to_le_bytes());
        }
        buf
    }

    #[test]
    fn parse_file_notify_information_handles_multiple_records_and_cjk() {
        let root = PathBuf::from(r"C:\Program Files\Demo");
        let mut bytes = build_notify_entry(FILE_ACTION_ADDED.0, r"Vendor\应用主程序.exe", true);
        bytes.extend_from_slice(&build_notify_entry(
            FILE_ACTION_MODIFIED.0,
            r"Vendor\应用主程序.exe",
            true,
        ));
        bytes.extend_from_slice(&build_notify_entry(
            FILE_ACTION_RENAMED_OLD_NAME.0,
            "old.tmp",
            true,
        ));
        bytes.extend_from_slice(&build_notify_entry(
            FILE_ACTION_RENAMED_NEW_NAME.0,
            "new.dat",
            false,
        ));

        let parsed = parse_file_notify_information(&root, &bytes).expect("parse notify buffer");
        assert_eq!(parsed.len(), 4);
        assert_eq!(parsed[0].path, root.join(r"Vendor\应用主程序.exe"));
        assert_eq!(parsed[0].file_name, "应用主程序.exe");
        assert_eq!(parsed[0].action, FILE_ACTION_ADDED.0);
        assert_eq!(parsed[3].path, root.join("new.dat"));
        assert_eq!(parsed[3].action, FILE_ACTION_RENAMED_NEW_NAME.0);

        let collapsed = collapse_notify_records_with_is_dir(&parsed, |_| false);
        assert_eq!(collapsed.len(), 3);
        assert!(collapsed[0].created);
        assert!(collapsed[0].modified);
        assert!(!collapsed[0].deleted);
        assert!(collapsed[1].deleted);
        assert!(collapsed[2].created);
    }

    #[test]
    fn parse_file_notify_information_rejects_truncated_and_corrupt_offsets() {
        let root = PathBuf::from(r"C:\Temp");
        assert!(matches!(
            parse_file_notify_information(&root, &[1, 2, 3]),
            Err(TraceError::InvalidUsnRecord(_))
        ));

        let mut bad_next = build_notify_entry(FILE_ACTION_ADDED.0, "a.txt", false);
        bad_next[0..4].copy_from_slice(&4u32.to_le_bytes());
        assert!(matches!(
            parse_file_notify_information(&root, &bad_next),
            Err(TraceError::InvalidUsnRecord(_))
        ));
    }

    #[test]
    fn user_mode_dir_watcher_captures_deep_nested_writes_and_stops_cleanly() {
        let guard = TempDirGuard::new("live");
        let missing_dir = guard.0.join("DoesNotExist");

        let watcher = UserModeDirWatcher::start(DirWatcherConfig::with_roots(vec![
            guard.0.clone(),
            missing_dir,
        ]))
        .expect("start user mode watcher");
        assert_eq!(watcher.watched_root_count(), 1);

        // 写入 4 层深层嵌套目录与文件（超过两级目录快照深度），验证 ReadDirectoryChangesW 实时捕获。
        let deep_dir = guard
            .0
            .join("Vendor")
            .join("App")
            .join("plugins")
            .join("v2");
        fs::create_dir_all(&deep_dir).expect("mkdir deep");
        let deep_file = deep_dir.join("plugin_core.dll");
        fs::write(&deep_file, b"plugin-binary-content").expect("write deep dll");
        let transient = guard.0.join("transient.tmp");
        fs::write(&transient, b"tmp").expect("write tmp");
        fs::remove_file(&transient).expect("remove tmp");

        // 给予内核通知队列极短到达时间，然后调用 stop() 排空并关闭线程。
        thread::sleep(Duration::from_millis(80));
        let report = watcher.stop();

        assert_eq!(report.watched_roots.len(), 1);
        assert_eq!(report.skipped_roots.len(), 1);
        assert!(
            report
                .events
                .iter()
                .any(|e| e.created && e.path == deep_file),
            "ReadDirectoryChangesW 应捕获深层嵌套文件创建：{:?}",
            report.events
        );
        assert!(
            report
                .events
                .iter()
                .any(|e| e.deleted && e.path == transient),
            "ReadDirectoryChangesW 应捕获瞬态文件删除：{:?}",
            report.events
        );
    }
}
