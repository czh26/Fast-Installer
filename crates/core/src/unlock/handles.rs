//! 全局内核句柄枚举与三级前置防死锁探测（通道 B，需 `SeDebugPrivilege` 与管理员权限）。
//!
//! # 为什么必须严格执行三级前置过滤（对应 PLAN.md 8.1）
//! 在 Windows 内核中，对处于同步等待状态的命名管道（`FILE_TYPE_PIPE`）或字符设备句柄直接调用
//! `GetFinalPathNameByHandleW` / `NtQueryObject(ObjectNameInformation)` 会阻塞在内核态 IRP 上且无法安全中断。
//! 因此本模块严格按以下顺序逐级过滤：
//! 1. **类型索引初筛**：运行时打开自身临时文件动态测定内核 `File` 对象对应的 `ObjectTypeIndex`
//!    （绝不硬编码索引号，避免不同 Windows 版本变动失效），非 `File` 类型的句柄直接跳过；
//! 2. **无阻塞文件类型检查**：按 PID 分组缓存 `OpenProcess(PROCESS_DUP_HANDLE)` 句柄，
//!    `DuplicateHandle` 复制到当前进程后，第一时间调用无阻塞 `GetFileType`；
//!    只要返回值不是 `FILE_TYPE_DISK`（如 `FILE_TYPE_PIPE` / `FILE_TYPE_CHAR` / `FILE_TYPE_UNKNOWN`），
//!    立即关闭副本句柄并跳过，**绝不对非磁盘句柄查询路径**；
//! 3. **可超时的常驻探测工作线程**：仅将通过前两级的 `FILE_TYPE_DISK` 句柄交给专用常驻工作线程执行
//!    `GetFinalPathNameByHandleW`（单句柄上限 [`HANDLE_QUERY_TIMEOUT`] = `150 ms`）；
//!    一旦因断网 SMB 盘等原因超时，记录「无法查询（超时）」、放弃阻塞的旧工作线程并重建新线程，
//!    超过 [`MAX_PROBE_WORKER_REBUILDS`] 上限则中止扫描并给出友好提示。

use std::collections::{BTreeMap, HashSet};
use std::ffi::c_void;
use std::fs::OpenOptions;
use std::mem::{offset_of, size_of};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
#[cfg(test)]
use std::sync::mpsc::RecvTimeoutError;
use std::sync::{
    Arc, Condvar, Mutex, OnceLock,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{
    DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_ACCESS_DENIED, HANDLE,
};
use windows::Win32::Storage::FileSystem::{
    FILE_TYPE_CHAR, FILE_TYPE_DISK, FILE_TYPE_PIPE, FILE_TYPE_UNKNOWN, GetFileType,
    GetFinalPathNameByHandleW, VOLUME_NAME_DOS,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, PROCESS_DUP_HANDLE, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::core::Error as WinError;

use crate::ipc::OwnedHandle;
use crate::safety::{NormalizedPath, normalize_path};

use super::rm::{
    UnlockError, is_critical_system_process, query_handle_creation_time, query_process_exe_path,
    snapshot_process_exe_names, strip_verbatim_prefix,
};

/// `NtQuerySystemInformation` 查询系统扩展句柄表信息类号（`SystemExtendedHandleInformation`）。
const SYSTEM_EXTENDED_HANDLE_INFORMATION: u32 = 64;

/// `STATUS_INFO_LENGTH_MISMATCH`（缓冲区不足，需按返回长度或倍增扩容重试）。
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;

/// 系统全句柄表初始查询缓冲区字节数（2 MiB）。
const INITIAL_HANDLE_BUFFER_BYTES: usize = 2 * 1024 * 1024;

/// 系统全句柄表扩容硬上限（256 MiB），防止内核异常导致失控分配。
const MAX_HANDLE_BUFFER_BYTES: usize = 256 * 1024 * 1024;

/// `NtQuerySystemInformation` 因 `STATUS_INFO_LENGTH_MISMATCH` 允许的最大重试次数。
const MAX_HANDLE_QUERY_RETRIES: usize = 16;

/// 单个 `FILE_TYPE_DISK` 句柄执行 `GetFinalPathNameByHandleW` 的超时阈值（150 ms）。
pub const HANDLE_QUERY_TIMEOUT: Duration = Duration::from_millis(150);

/// 探测工作线程超时卡死后允许重建的最大次数上限，防止有意泄漏失控。
pub const MAX_PROBE_WORKER_REBUILDS: usize = 8;

static FILE_OBJECT_TYPE_INDEX_CACHE: OnceLock<u16> = OnceLock::new();
static PROBE_TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[repr(C)]
#[derive(Clone, Copy)]
struct SystemHandleTableEntryInfoEx {
    object: *mut c_void,
    unique_process_id: usize,
    handle_value: usize,
    granted_access: u32,
    creator_back_trace_index: u16,
    object_type_index: u16,
    handle_attributes: u32,
    reserved: u32,
}

#[repr(C)]
struct SystemHandleInformationEx {
    number_of_handles: usize,
    reserved: usize,
    handles: [SystemHandleTableEntryInfoEx; 1],
}

// SAFETY: 声明静态链接 `ntdll.dll` 的只读系统句柄快照 API `NtQuerySystemInformation`，
// 调用方必须传入与 `system_information_length` 字节数匹配的可写缓冲区及有效 `return_length` 指针。
#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQuerySystemInformation(
        system_information_class: u32,
        system_information: *mut c_void,
        system_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

/// 单个命中的文件句柄占用记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandleMatch {
    /// 持有句柄的进程 PID
    pub pid: u32,
    /// 进程创建时间（`FILETIME` 64 位整数）
    pub creation_time: u64,
    /// 进程名称
    pub process_name: String,
    /// 进程可执行文件完整路径
    pub exe_path: Option<String>,
    /// 句柄数值（目标进程地址空间中的原始句柄值）
    pub handle_value: u64,
    /// 句柄授予的访问掩码
    pub granted_access: u32,
    /// 命中的用户查询目标路径
    pub matched_target: String,
    /// 句柄实际指向的已规范化文件/目录路径
    pub opened_path: String,
    /// 是否为受保护系统关键进程
    pub is_critical_system: bool,
}

/// 探测过程中因权限不足或 PPL 保护无法打开的进程诊断信息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InaccessibleProcess {
    /// 进程 PID
    pub pid: u32,
    /// 进程名称
    pub name: String,
    /// 不可访问原因
    pub reason: String,
}

/// 在第 3 级路径查询阶段超过 [`HANDLE_QUERY_TIMEOUT`] 的句柄记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimedOutHandleRecord {
    /// 进程 PID
    pub pid: u32,
    /// 进程名称
    pub process_name: String,
    /// 超时的句柄数值
    pub handle_value: u64,
    /// 不可查询提示（如「无法查询（超时）」）
    pub reason: String,
}

/// 全局句柄扫描统计信息（用于性能观测与诊断）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandleScanStats {
    /// 系统句柄表总条目数
    pub total_system_handles: usize,
    /// 动态测定的 `File` 对象类型索引
    pub file_object_type_index: u16,
    /// 通过第 1 级筛选（`ObjectTypeIndex == File`）的句柄数
    pub file_type_handles: usize,
    /// 第 1 级跳过的非 `File` 句柄数
    pub skipped_non_file: usize,
    /// 因跨进程复制失败跳过的句柄数
    pub duplicate_failed: usize,
    /// 第 2 级通过 `GetFileType` 跳过的非磁盘句柄总数
    pub skipped_non_disk: usize,
    /// 其中明确属于管道（`FILE_TYPE_PIPE`）的跳过数量
    pub skipped_pipes: usize,
    /// 其中明确属于字符设备（`FILE_TYPE_CHAR`）的跳过数量
    pub skipped_char_devices: usize,
    /// 其中属于未知类型（`FILE_TYPE_UNKNOWN`）的跳过数量
    pub skipped_unknown_file_type: usize,
    /// 进入第 3 级探测的纯磁盘文件句柄数量
    pub disk_handles_queried: usize,
    /// 路径查询超时次数
    pub timeout_count: usize,
    /// 探测工作线程重建次数
    pub worker_rebuilds: usize,
    /// 全流程耗时（毫秒）
    pub elapsed_ms: u64,
}

/// 全局内核句柄探测完整结果。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandleScanResult {
    /// 命中的占用句柄列表
    pub matches: Vec<HandleMatch>,
    /// 无法打开检查的受保护进程记录
    pub inaccessible_processes: Vec<InaccessibleProcess>,
    /// 查询超时的磁盘句柄记录
    pub timed_out_handles: Vec<TimedOutHandleRecord>,
    /// 是否因探测工作线程重建达到上限而提前中止后续扫描
    pub aborted_due_to_timeouts: bool,
    /// 友好的状态或降级提示文案
    pub warning_message: Option<String>,
    /// 扫描统计指标
    pub stats: HandleScanStats,
}

/// 句柄探测配置参数（支持单元测试注入自定义超时与重建上限）。
#[derive(Debug, Clone)]
pub struct HandleScanOptions {
    /// 额外需要跳过的进程 PID 列表（当前进程自身会自动跳过）
    pub skip_pids: Vec<u32>,
    /// 单句柄路径查询超时（默认 [`HANDLE_QUERY_TIMEOUT`] = 150ms）
    pub query_timeout: Duration,
    /// 探测工作线程最大允许重建次数（默认 [`MAX_PROBE_WORKER_REBUILDS`]）
    pub max_worker_rebuilds: usize,
}

impl Default for HandleScanOptions {
    fn default() -> Self {
        Self {
            skip_pids: Vec::new(),
            query_timeout: HANDLE_QUERY_TIMEOUT,
            max_worker_rebuilds: MAX_PROBE_WORKER_REBUILDS,
        }
    }
}

/// 临时文件 RAII 守护，析构时自动关闭句柄并清理临时探测文件。
struct TempProbeFileGuard {
    file: Option<std::fs::File>,
    path: PathBuf,
}

impl TempProbeFileGuard {
    fn create() -> Result<Self, UnlockError> {
        let seq = PROBE_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "fu_handle_type_probe_{}_{}.tmp",
            std::process::id(),
            seq
        ));
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&path)?;
        Ok(Self {
            file: Some(file),
            path,
        })
    }

    fn raw_handle_value(&self) -> usize {
        self.file.as_ref().map_or(0, |f| f.as_raw_handle() as usize)
    }
}

impl Drop for TempProbeFileGuard {
    fn drop(&mut self) {
        drop(self.file.take());
        let _ = std::fs::remove_file(&self.path);
    }
}

/// 解析好的规范化目标路径，区分目录前缀匹配与文件精确匹配。
#[derive(Debug, Clone)]
pub(crate) struct MatchTarget {
    pub(crate) raw_display: String,
    pub(crate) normalized: NormalizedPath,
    pub(crate) is_dir: bool,
}

impl MatchTarget {
    pub(crate) fn from_path(path: &Path) -> Option<Self> {
        let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
        let clean_str = strip_verbatim_prefix(&abs.to_string_lossy());
        let clean_path = Path::new(&clean_str);
        let norm = normalize_path(clean_path).ok()?;
        let is_dir = std::fs::symlink_metadata(norm.as_path())
            .map(|m| m.is_dir())
            .unwrap_or_else(|_| clean_str.ends_with('\\') || clean_str.ends_with('/'));
        Some(Self {
            raw_display: norm.as_str().to_owned(),
            normalized: norm,
            is_dir,
        })
    }

    pub(crate) fn matches_candidate(&self, candidate_norm: &NormalizedPath) -> bool {
        if self.is_dir {
            candidate_norm.starts_with_components(&self.normalized)
        } else {
            candidate_norm == &self.normalized
        }
    }
}

/// 运行期动态测定当前系统内核 `File` 对象的 `ObjectTypeIndex`（结果进程内缓存）。
///
/// 通过在临时目录打开一个常规磁盘文件并在系统扩展句柄表中定位「本进程 PID + 该句柄值」读出其
/// `ObjectTypeIndex`，彻底规避不同 Windows 构建版本硬编码索引失效的问题。
pub fn detect_file_object_type_index() -> Result<u16, UnlockError> {
    if let Some(&cached) = FILE_OBJECT_TYPE_INDEX_CACHE.get() {
        return Ok(cached);
    }
    let idx = probe_file_object_type_index_uncached()?;
    let _ = FILE_OBJECT_TYPE_INDEX_CACHE.set(idx);
    Ok(idx)
}

/// 不走缓存实时测定内核 `File` 对象 `ObjectTypeIndex`（主要用于单测验证稳定性）。
pub fn probe_file_object_type_index_uncached() -> Result<u16, UnlockError> {
    let probe_file = TempProbeFileGuard::create()?;
    let self_pid = std::process::id() as usize;
    let raw_handle = probe_file.raw_handle_value();
    let table = SystemHandleTable::query()?;
    find_object_type_in_entries(table.entries(), self_pid, raw_handle).ok_or_else(|| {
        UnlockError::Win32 {
            context: "detect_file_object_type_index",
            code: 0,
            message: "系统句柄表中未找到自打开临时探测文件的 File 句柄索引".to_owned(),
        }
    })
}

fn find_object_type_in_entries(
    entries: &[SystemHandleTableEntryInfoEx],
    pid: usize,
    handle_value: usize,
) -> Option<u16> {
    entries
        .iter()
        .find(|e| e.unique_process_id == pid && e.handle_value == handle_value)
        .map(|e| e.object_type_index)
}

/// 对外暴露的句柄占用探测入口（使用默认 150ms 超时与 8 次重建上限）。
pub fn find_file_handle_lockers(
    paths: &[PathBuf],
    skip_pids: &[u32],
) -> Result<HandleScanResult, UnlockError> {
    let opts = HandleScanOptions {
        skip_pids: skip_pids.to_vec(),
        ..Default::default()
    };
    find_file_handle_lockers_with_options(paths, &opts)
}

/// 支持自定义选项的全局内核句柄探测入口。
pub fn find_file_handle_lockers_with_options(
    paths: &[PathBuf],
    options: &HandleScanOptions,
) -> Result<HandleScanResult, UnlockError> {
    let start = Instant::now();
    let targets: Vec<MatchTarget> = paths
        .iter()
        .filter_map(|p| MatchTarget::from_path(p))
        .collect();
    if targets.is_empty() {
        return Ok(HandleScanResult::default());
    }

    // 若尚未缓存 File ObjectTypeIndex，保持临时探测文件开启与本次全句柄表快照合并查询，节省一次内核枚举。
    let (file_type_index, table) = if let Some(&cached) = FILE_OBJECT_TYPE_INDEX_CACHE.get() {
        (cached, SystemHandleTable::query()?)
    } else {
        let probe_file = TempProbeFileGuard::create()?;
        let self_pid = std::process::id() as usize;
        let raw_handle = probe_file.raw_handle_value();
        let table = SystemHandleTable::query()?;
        let idx = find_object_type_in_entries(table.entries(), self_pid, raw_handle).ok_or_else(
            || UnlockError::Win32 {
                context: "detect_file_object_type_index",
                code: 0,
                message: "系统句柄表中未找到自打开临时探测文件的 File 句柄索引".to_owned(),
            },
        )?;
        let _ = FILE_OBJECT_TYPE_INDEX_CACHE.set(idx);
        (idx, table)
    };

    let mut result = scan_handle_entries_with_probe(
        table.entries(),
        file_type_index,
        &targets,
        options,
        query_final_path_by_handle,
    );
    result.stats.elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(result)
}

/// 持有原始系统句柄表缓冲并安全提供切片视图的 RAII 容器。
struct SystemHandleTable {
    buffer: Vec<usize>,
    entry_count: usize,
}

impl SystemHandleTable {
    fn query() -> Result<Self, UnlockError> {
        let mut buf_bytes = INITIAL_HANDLE_BUFFER_BYTES;
        let mut retries = 0usize;

        loop {
            let word_len = buf_bytes.div_ceil(size_of::<usize>());
            let mut buffer = vec![0usize; word_len];
            let actual_cap = buffer.len() * size_of::<usize>();
            let cap_u32 = u32::try_from(actual_cap).unwrap_or(u32::MAX);
            let mut return_length = 0u32;

            // SAFETY: `buffer` 按 `usize` 对齐（满足 `SystemHandleInformationEx` 的对齐要求），
            // 字节容量严格等于 `cap_u32`，`return_length` 为有效的栈上可写 `u32`。
            let status = unsafe {
                NtQuerySystemInformation(
                    SYSTEM_EXTENDED_HANDLE_INFORMATION,
                    buffer.as_mut_ptr().cast(),
                    cap_u32,
                    &mut return_length,
                )
            };

            if status == STATUS_INFO_LENGTH_MISMATCH {
                retries += 1;
                if retries > MAX_HANDLE_QUERY_RETRIES {
                    return Err(UnlockError::NtStatus {
                        context: "NtQuerySystemInformation(SystemExtendedHandleInformation)",
                        status,
                        message: "系统句柄表扩容重试次数超出上限".to_owned(),
                    });
                }
                let hinted = (return_length as usize).saturating_add(256 * 1024);
                let doubled = buf_bytes.saturating_mul(2);
                let next = hinted.max(doubled);
                if next > MAX_HANDLE_BUFFER_BYTES {
                    return Err(UnlockError::NtStatus {
                        context: "NtQuerySystemInformation(SystemExtendedHandleInformation)",
                        status,
                        message: format!(
                            "系统句柄表所需缓冲区（{next} 字节）超出安全上限 {MAX_HANDLE_BUFFER_BYTES} 字节"
                        ),
                    });
                }
                buf_bytes = next;
                continue;
            }

            if status < 0 {
                return Err(UnlockError::NtStatus {
                    context: "NtQuerySystemInformation(SystemExtendedHandleInformation)",
                    status,
                    message: format!("查询系统扩展句柄表失败，NTSTATUS={status:#010x}"),
                });
            }

            let header_offset = offset_of!(SystemHandleInformationEx, handles);
            if actual_cap < header_offset {
                return Err(UnlockError::NtStatus {
                    context: "SystemHandleInformationEx",
                    status,
                    message: "返回缓冲区小于句柄表头部尺寸".to_owned(),
                });
            }

            // SAFETY: 调用已成功，`buffer` 头部即为有效的 `SystemHandleInformationEx`。
            let declared_count = unsafe {
                let header = &*(buffer.as_ptr().cast::<SystemHandleInformationEx>());
                header.number_of_handles
            };
            let max_entries_fit =
                (actual_cap - header_offset) / size_of::<SystemHandleTableEntryInfoEx>();
            let entry_count = declared_count.min(max_entries_fit);

            return Ok(Self {
                buffer,
                entry_count,
            });
        }
    }

    fn entries(&self) -> &[SystemHandleTableEntryInfoEx] {
        if self.entry_count == 0 {
            return &[];
        }
        let header_offset = offset_of!(SystemHandleInformationEx, handles);
        // SAFETY: `self.buffer` 起始按 `usize` 对齐，且 `header_offset = 2 * size_of::<usize>()`，
        // 故 `handles` 首地址同样满足 `SystemHandleTableEntryInfoEx` 对齐要求，长度经 `entry_count` 边界校验。
        unsafe {
            let base = self.buffer.as_ptr().cast::<u8>().add(header_offset);
            std::slice::from_raw_parts(
                base.cast::<SystemHandleTableEntryInfoEx>(),
                self.entry_count,
            )
        }
    }
}

/// 单批提交给常驻探测线程的纯磁盘句柄最大数量（控制单批复制句柄峰值并消除逐句柄上下文切换）。
const PROBE_BATCH_SIZE: usize = 128;

struct ProbeBatchItem {
    raw_handle_val: usize,
    granted_access: u32,
    dup_handle: OwnedHandle,
}

struct ActiveProbeBatch {
    handles: Vec<Mutex<Option<OwnedHandle>>>,
    results: Mutex<Vec<(usize, Option<String>)>>,
    done_state: Mutex<bool>,
    done_cv: Condvar,
    progress_seq: AtomicU64,
    abandoned: AtomicBool,
}

enum BatchProbeStep {
    Completed {
        items: Vec<(usize, u32, Option<String>)>,
    },
    TimedOut {
        completed: Vec<(usize, u32, Option<String>)>,
        hung_handle_val: usize,
        remaining: Vec<ProbeBatchItem>,
    },
    Disconnected {
        completed: Vec<(usize, u32, Option<String>)>,
        remaining: Vec<ProbeBatchItem>,
    },
}

/// 专用于第 3 级句柄路径查询的可复用后台工作线程。
struct HandlePathProbeWorker {
    req_tx: Option<mpsc::SyncSender<Arc<ActiveProbeBatch>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl HandlePathProbeWorker {
    fn spawn<F>(worker_id: usize, probe_fn: F) -> Result<Self, std::io::Error>
    where
        F: Fn(&OwnedHandle) -> Option<String> + Send + 'static,
    {
        let (req_tx, req_rx) = mpsc::sync_channel::<Arc<ActiveProbeBatch>>(1);

        let thread = std::thread::Builder::new()
            .name(format!("handle-path-probe-{worker_id}"))
            .spawn(move || {
                while let Ok(batch) = req_rx.recv() {
                    let count = batch.handles.len();
                    for idx in 0..count {
                        if batch.abandoned.load(Ordering::Acquire) {
                            break;
                        }
                        let Some(handle) = batch.handles[idx]
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .take()
                        else {
                            continue;
                        };
                        // 奇数序号表示当前正在探测第 `idx` 号句柄。
                        batch
                            .progress_seq
                            .store((idx as u64) * 2 + 1, Ordering::Release);
                        let resolved = probe_fn(&handle);
                        // 立即释放复制来的句柄，避免长期占用目标文件引用。
                        drop(handle);
                        batch
                            .results
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .push((idx, resolved));
                        // 偶数序号表示第 `idx` 号句柄已完成。
                        batch
                            .progress_seq
                            .store((idx as u64) * 2 + 2, Ordering::Release);
                    }
                    let mut done = batch.done_state.lock().unwrap_or_else(|e| e.into_inner());
                    *done = true;
                    batch.done_cv.notify_one();
                }
            })?;

        Ok(Self {
            req_tx: Some(req_tx),
            thread: Some(thread),
        })
    }

    fn probe_batch_with_timeout(
        &self,
        items: Vec<ProbeBatchItem>,
        timeout: Duration,
    ) -> BatchProbeStep {
        if items.is_empty() {
            return BatchProbeStep::Completed { items: Vec::new() };
        }
        let Some(tx) = self.req_tx.as_ref() else {
            return BatchProbeStep::Disconnected {
                completed: Vec::new(),
                remaining: items,
            };
        };

        let meta: Vec<(usize, u32)> = items
            .iter()
            .map(|it| (it.raw_handle_val, it.granted_access))
            .collect();
        let handles: Vec<Mutex<Option<OwnedHandle>>> = items
            .into_iter()
            .map(|it| Mutex::new(Some(it.dup_handle)))
            .collect();

        let batch = Arc::new(ActiveProbeBatch {
            handles,
            results: Mutex::new(Vec::with_capacity(meta.len())),
            done_state: Mutex::new(false),
            done_cv: Condvar::new(),
            progress_seq: AtomicU64::new(0),
            abandoned: AtomicBool::new(false),
        });

        if tx.send(Arc::clone(&batch)).is_err() {
            let remaining = meta
                .iter()
                .enumerate()
                .filter_map(|(i, &(raw_val, access))| {
                    batch.handles[i]
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .take()
                        .map(|h| ProbeBatchItem {
                            raw_handle_val: raw_val,
                            granted_access: access,
                            dup_handle: h,
                        })
                })
                .collect();
            return BatchProbeStep::Disconnected {
                completed: Vec::new(),
                remaining,
            };
        }

        let poll_slice = (timeout / 2)
            .min(Duration::from_millis(20))
            .max(Duration::from_millis(1));
        let mut last_seq = batch.progress_seq.load(Ordering::Acquire);
        let mut stall_since = Instant::now();

        loop {
            {
                let guard = batch.done_state.lock().unwrap_or_else(|e| e.into_inner());
                let (done_guard, _) = batch
                    .done_cv
                    .wait_timeout_while(guard, poll_slice, |done| !*done)
                    .unwrap_or_else(|e| e.into_inner());
                if *done_guard {
                    drop(done_guard);
                    let raw_results = std::mem::take(
                        &mut *batch.results.lock().unwrap_or_else(|e| e.into_inner()),
                    );
                    let out = raw_results
                        .into_iter()
                        .map(|(idx, path)| (meta[idx].0, meta[idx].1, path))
                        .collect();
                    return BatchProbeStep::Completed { items: out };
                }
            }

            let cur_seq = batch.progress_seq.load(Ordering::Acquire);
            if cur_seq != last_seq {
                last_seq = cur_seq;
                stall_since = Instant::now();
                continue;
            }

            // `cur_seq % 2 == 1` 表示工作线程正在 `probe_fn` 内部处理 `hung_idx` 且已停滞超过 `timeout`。
            if cur_seq % 2 == 1 && stall_since.elapsed() >= timeout {
                batch.abandoned.store(true, Ordering::Release);
                let hung_idx = ((cur_seq - 1) / 2) as usize;
                let raw_results =
                    std::mem::take(&mut *batch.results.lock().unwrap_or_else(|e| e.into_inner()));
                let completed: Vec<(usize, u32, Option<String>)> = raw_results
                    .iter()
                    .map(|(idx, path)| (meta[*idx].0, meta[*idx].1, path.clone()))
                    .collect();

                let max_done = raw_results.iter().map(|(idx, _)| *idx).max();
                let next_start = match max_done {
                    Some(m) => (m + 1).max(hung_idx + 1),
                    None => hung_idx + 1,
                };
                let remaining = (next_start..meta.len())
                    .filter_map(|i| {
                        batch.handles[i]
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .take()
                            .map(|h| ProbeBatchItem {
                                raw_handle_val: meta[i].0,
                                granted_access: meta[i].1,
                                dup_handle: h,
                            })
                    })
                    .collect();

                return BatchProbeStep::TimedOut {
                    completed,
                    hung_handle_val: meta[hung_idx].0,
                    remaining,
                };
            }
        }
    }

    #[cfg(test)]
    fn query_with_timeout(
        &self,
        handle: OwnedHandle,
        timeout: Duration,
    ) -> Result<Option<String>, RecvTimeoutError> {
        let item = ProbeBatchItem {
            raw_handle_val: 0,
            granted_access: 0,
            dup_handle: handle,
        };
        match self.probe_batch_with_timeout(vec![item], timeout) {
            BatchProbeStep::Completed { mut items } => {
                Ok(items.pop().and_then(|(_, _, path)| path))
            }
            BatchProbeStep::TimedOut { .. } => Err(RecvTimeoutError::Timeout),
            BatchProbeStep::Disconnected { .. } => Err(RecvTimeoutError::Disconnected),
        }
    }

    /// 放弃托管当前卡死的旧探测线程（不调用 `join`，防止内核阻塞拖死主扫）。
    ///
    /// 有意泄漏说明：当 `GetFinalPathNameByHandleW` 卡死在断网 SMB 驱动或阻塞内核态时，
    /// 无法在不破坏进程锁状态的前提下强制销毁线程，只能放弃该线程及其正在查询的单份副本句柄，
    /// 并通过 `MAX_PROBE_WORKER_REBUILDS` 严格限制最大泄漏数量。
    fn abandon_hung_worker(mut self) {
        let _ = self.req_tx.take();
        let _ = self.thread.take();
    }

    /// 正常结束扫描时优雅关闭并回收探测工作线程。
    fn shutdown(mut self) {
        drop(self.req_tx.take());
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

fn scan_handle_entries_with_probe<F>(
    entries: &[SystemHandleTableEntryInfoEx],
    file_type_index: u16,
    targets: &[MatchTarget],
    options: &HandleScanOptions,
    probe_fn: F,
) -> HandleScanResult
where
    F: Fn(&OwnedHandle) -> Option<String> + Clone + Send + 'static,
{
    scan_handle_entries_with_probe_inner(
        entries,
        file_type_index,
        targets,
        options,
        false,
        probe_fn,
    )
}

fn scan_handle_entries_with_probe_inner<F>(
    entries: &[SystemHandleTableEntryInfoEx],
    file_type_index: u16,
    targets: &[MatchTarget],
    options: &HandleScanOptions,
    include_self: bool,
    probe_fn: F,
) -> HandleScanResult
where
    F: Fn(&OwnedHandle) -> Option<String> + Clone + Send + 'static,
{
    let mut result = HandleScanResult::default();
    result.stats.total_system_handles = entries.len();
    result.stats.file_object_type_index = file_type_index;

    let self_pid = std::process::id();
    let mut skip_set: HashSet<u32> = options.skip_pids.iter().copied().collect();
    if !include_self {
        skip_set.insert(self_pid);
    }

    // 第 1 级筛选：仅保留 ObjectTypeIndex == File 的句柄，并按进程 PID 分组以便复用 OpenProcess 句柄。
    let mut grouped_by_pid: BTreeMap<u32, Vec<(usize, u32)>> = BTreeMap::new();
    for entry in entries {
        if entry.object_type_index != file_type_index {
            result.stats.skipped_non_file += 1;
            continue;
        }
        result.stats.file_type_handles += 1;

        let Ok(pid) = u32::try_from(entry.unique_process_id) else {
            continue;
        };
        if skip_set.contains(&pid) {
            continue;
        }
        grouped_by_pid
            .entry(pid)
            .or_default()
            .push((entry.handle_value, entry.granted_access));
    }

    if grouped_by_pid.is_empty() {
        return result;
    }

    let snapshot_names = snapshot_process_exe_names();
    let mut worker_id = 0usize;
    let Ok(mut probe_worker) = HandlePathProbeWorker::spawn(worker_id, probe_fn.clone()) else {
        result.warning_message = Some("无法创建句柄路径探测工作线程".to_owned());
        return result;
    };

    // SAFETY: `GetCurrentProcess` 返回伪句柄，无需释放。
    let current_process = unsafe { GetCurrentProcess() };
    let mut seen_match_keys: HashSet<(u32, u64, String)> = HashSet::new();

    'pid_loop: for (pid, pid_handles) in grouped_by_pid {
        let th_name = snapshot_names.get(&pid).cloned();
        let display_name_fallback = th_name.clone().unwrap_or_else(|| format!("PID {pid}"));

        if pid == 0 || pid == 4 {
            result.inaccessible_processes.push(InaccessibleProcess {
                pid,
                name: if pid == 4 {
                    "System".to_owned()
                } else {
                    "System Idle Process".to_owned()
                },
                reason: "内核系统进程受保护，无法复制句柄".to_owned(),
            });
            continue;
        }

        // 每进程仅打开并缓存一次进程句柄，扫描完该进程全部候选句柄后立即关闭。
        let proc_open = open_process_for_dup(pid);
        let proc_handle = match proc_open {
            Ok(h) => h,
            Err(err) => {
                let reason = if err.code() == ERROR_ACCESS_DENIED.to_hresult() {
                    "权限不足或受内核 PPL 保护，无法检查其文件句柄".to_owned()
                } else {
                    format!("打开进程失败（{}）", err.message())
                };
                result.inaccessible_processes.push(InaccessibleProcess {
                    pid,
                    name: display_name_fallback,
                    reason,
                });
                continue;
            }
        };

        let exe_path = query_process_exe_path(pid);
        let creation_time = query_handle_creation_time(&proc_handle).unwrap_or(0);
        let process_name = exe_path
            .as_deref()
            .and_then(|p| p.rsplit(['\\', '/']).next())
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or(display_name_fallback);
        let is_critical_system =
            is_critical_system_process(pid, &process_name, exe_path.as_deref())
                || (exe_path.is_none()
                    && th_name
                        .as_deref()
                        .is_some_and(|n| is_critical_system_process(pid, n, None)));

        let mut disk_batch: Vec<ProbeBatchItem> = Vec::with_capacity(PROBE_BATCH_SIZE);
        for (raw_handle_val, granted_access) in pid_handles {
            let mut dup_raw = HANDLE::default();
            // SAFETY: `proc_handle` 持有 `PROCESS_DUP_HANDLE`，`current_process` 为当前进程伪句柄，
            // `dup_raw` 为栈上可写 `HANDLE` 并立即交由 `OwnedHandle` 管理关闭。
            let dup_res = unsafe {
                DuplicateHandle(
                    proc_handle.raw(),
                    HANDLE(raw_handle_val as *mut c_void),
                    current_process,
                    &mut dup_raw,
                    0,
                    false,
                    DUPLICATE_SAME_ACCESS,
                )
            };
            if dup_res.is_err() {
                result.stats.duplicate_failed += 1;
                continue;
            }
            let Some(dup_handle) = OwnedHandle::from_raw(dup_raw) else {
                result.stats.duplicate_failed += 1;
                continue;
            };

            // 第 2 级筛选：必须在查询任何路径之前调用无阻塞 `GetFileType`。
            // 只要不是 `FILE_TYPE_DISK`，立即 CloseHandle（drop）跳过，绝对不送去查询路径！
            // SAFETY: `dup_handle` 为刚复制到本进程的有效文件/管道/设备句柄。
            let file_type = unsafe { GetFileType(dup_handle.raw()) };
            if file_type != FILE_TYPE_DISK {
                result.stats.skipped_non_disk += 1;
                if file_type == FILE_TYPE_PIPE {
                    result.stats.skipped_pipes += 1;
                } else if file_type == FILE_TYPE_CHAR {
                    result.stats.skipped_char_devices += 1;
                } else if file_type == FILE_TYPE_UNKNOWN {
                    result.stats.skipped_unknown_file_type += 1;
                }
                drop(dup_handle);
                continue;
            }

            result.stats.disk_handles_queried += 1;
            disk_batch.push(ProbeBatchItem {
                raw_handle_val,
                granted_access,
                dup_handle,
            });
            if disk_batch.len() >= PROBE_BATCH_SIZE {
                let batch =
                    std::mem::replace(&mut disk_batch, Vec::with_capacity(PROBE_BATCH_SIZE));
                if !flush_probe_batch(
                    batch,
                    pid,
                    creation_time,
                    &process_name,
                    &exe_path,
                    is_critical_system,
                    targets,
                    options,
                    &probe_fn,
                    &mut worker_id,
                    &mut probe_worker,
                    &mut seen_match_keys,
                    &mut result,
                ) {
                    if result.aborted_due_to_timeouts {
                        return result;
                    }
                    break 'pid_loop;
                }
            }
        }

        if !disk_batch.is_empty()
            && !flush_probe_batch(
                disk_batch,
                pid,
                creation_time,
                &process_name,
                &exe_path,
                is_critical_system,
                targets,
                options,
                &probe_fn,
                &mut worker_id,
                &mut probe_worker,
                &mut seen_match_keys,
                &mut result,
            )
        {
            if result.aborted_due_to_timeouts {
                return result;
            }
            break 'pid_loop;
        }
    }

    probe_worker.shutdown();
    if result.stats.timeout_count > 0 && result.warning_message.is_none() {
        result.warning_message = Some(format!(
            "共有 {} 个磁盘句柄在 {}ms 内未能完成路径解析（已跳过并记录为「无法查询（超时）」）",
            result.stats.timeout_count,
            options.query_timeout.as_millis()
        ));
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn flush_probe_batch<F>(
    mut pending: Vec<ProbeBatchItem>,
    pid: u32,
    creation_time: u64,
    process_name: &str,
    exe_path: &Option<String>,
    is_critical_system: bool,
    targets: &[MatchTarget],
    options: &HandleScanOptions,
    probe_fn: &F,
    worker_id: &mut usize,
    probe_worker: &mut HandlePathProbeWorker,
    seen_match_keys: &mut HashSet<(u32, u64, String)>,
    result: &mut HandleScanResult,
) -> bool
where
    F: Fn(&OwnedHandle) -> Option<String> + Clone + Send + 'static,
{
    while !pending.is_empty() {
        match probe_worker.probe_batch_with_timeout(pending, options.query_timeout) {
            BatchProbeStep::Completed { items } => {
                record_probed_items(
                    items,
                    pid,
                    creation_time,
                    process_name,
                    exe_path,
                    is_critical_system,
                    targets,
                    seen_match_keys,
                    result,
                );
                return true;
            }
            BatchProbeStep::TimedOut {
                completed,
                hung_handle_val,
                remaining,
            } => {
                record_probed_items(
                    completed,
                    pid,
                    creation_time,
                    process_name,
                    exe_path,
                    is_critical_system,
                    targets,
                    seen_match_keys,
                    result,
                );
                result.stats.timeout_count += 1;
                result.timed_out_handles.push(TimedOutHandleRecord {
                    pid,
                    process_name: process_name.to_owned(),
                    handle_value: hung_handle_val as u64,
                    reason: format!("无法查询（超时 > {}ms）", options.query_timeout.as_millis()),
                });

                let old_worker = std::mem::replace(
                    probe_worker,
                    HandlePathProbeWorker {
                        req_tx: None,
                        thread: None,
                    },
                );
                old_worker.abandon_hung_worker();
                result.stats.worker_rebuilds += 1;
                if result.stats.worker_rebuilds > options.max_worker_rebuilds {
                    result.aborted_due_to_timeouts = true;
                    result.warning_message = Some(format!(
                        "句柄路径查询超时已超过重建上限（{} 次），已停止继续深度句柄扫描以避免资源泄漏",
                        options.max_worker_rebuilds
                    ));
                    return false;
                }
                *worker_id += 1;
                match HandlePathProbeWorker::spawn(*worker_id, probe_fn.clone()) {
                    Ok(new_worker) => {
                        *probe_worker = new_worker;
                        pending = remaining;
                    }
                    Err(err) => {
                        result.aborted_due_to_timeouts = true;
                        result.warning_message =
                            Some(format!("重建句柄探测线程失败，已提前停止扫描：{err}"));
                        return false;
                    }
                }
            }
            BatchProbeStep::Disconnected {
                completed,
                remaining,
            } => {
                record_probed_items(
                    completed,
                    pid,
                    creation_time,
                    process_name,
                    exe_path,
                    is_critical_system,
                    targets,
                    seen_match_keys,
                    result,
                );
                *worker_id += 1;
                match HandlePathProbeWorker::spawn(*worker_id, probe_fn.clone()) {
                    Ok(new_worker) => {
                        *probe_worker = new_worker;
                        pending = remaining;
                    }
                    Err(err) => {
                        result.warning_message = Some(format!("句柄探测工作线程异常退出：{err}"));
                        return false;
                    }
                }
            }
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn record_probed_items(
    items: Vec<(usize, u32, Option<String>)>,
    pid: u32,
    creation_time: u64,
    process_name: &str,
    exe_path: &Option<String>,
    is_critical_system: bool,
    targets: &[MatchTarget],
    seen_match_keys: &mut HashSet<(u32, u64, String)>,
    result: &mut HandleScanResult,
) {
    for (raw_handle_val, granted_access, resolved_opt) in items {
        let Some(opened_raw) = resolved_opt else {
            continue;
        };
        let Some((opened_display, opened_norm)) = normalize_opened_path(&opened_raw) else {
            continue;
        };
        for target in targets {
            if target.matches_candidate(&opened_norm) {
                let dedup_key = (
                    pid,
                    raw_handle_val as u64,
                    target.raw_display.to_ascii_lowercase(),
                );
                if seen_match_keys.insert(dedup_key) {
                    result.matches.push(HandleMatch {
                        pid,
                        creation_time,
                        process_name: process_name.to_owned(),
                        exe_path: exe_path.clone(),
                        handle_value: raw_handle_val as u64,
                        granted_access,
                        matched_target: target.raw_display.clone(),
                        opened_path: opened_display.clone(),
                        is_critical_system,
                    });
                }
                break;
            }
        }
    }
}

fn open_process_for_dup(pid: u32) -> Result<OwnedHandle, WinError> {
    // 优先同时申请查询受限信息（用于取创建时间防止 PID 复用），失败时降级仅申请 PROCESS_DUP_HANDLE。
    // SAFETY: 句柄立即由 `OwnedHandle` 接管释放。
    let first = unsafe {
        OpenProcess(
            PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            pid,
        )
    };
    let raw = match first {
        Ok(h) => h,
        Err(_) => {
            // SAFETY: 降级仅申请 `PROCESS_DUP_HANDLE`。
            unsafe { OpenProcess(PROCESS_DUP_HANDLE, false, pid) }?
        }
    };
    OwnedHandle::from_raw(raw).ok_or_else(WinError::from_thread)
}

fn query_final_path_by_handle(handle: &OwnedHandle) -> Option<String> {
    use std::cell::RefCell;

    thread_local! {
        static PATH_SCRATCH: RefCell<Vec<u16>> = RefCell::new(vec![0u16; 512]);
    }

    PATH_SCRATCH.with(|cell| {
        let mut buf = cell.borrow_mut();
        if buf.len() < 512 {
            buf.resize(512, 0);
        }
        // SAFETY: `handle` 为已复制的纯磁盘句柄，`buf` 为线程局部有效可写缓冲区。
        let len = unsafe { GetFinalPathNameByHandleW(handle.raw(), &mut buf, VOLUME_NAME_DOS) };
        if len == 0 {
            return None;
        }
        let resolved = if (len as usize) >= buf.len() {
            buf.resize((len as usize) + 1, 0);
            // SAFETY: 按首次返回所需长度扩容后的缓冲区足以容纳路径与终止符。
            let len2 =
                unsafe { GetFinalPathNameByHandleW(handle.raw(), &mut buf, VOLUME_NAME_DOS) };
            if len2 == 0 || (len2 as usize) >= buf.len() {
                return None;
            }
            String::from_utf16_lossy(&buf[..len2 as usize])
        } else {
            String::from_utf16_lossy(&buf[..len as usize])
        };
        Some(strip_verbatim_prefix(&resolved))
    })
}

fn normalize_opened_path(raw: &str) -> Option<(String, NormalizedPath)> {
    let clean = strip_verbatim_prefix(raw.trim());
    if clean.is_empty() {
        return None;
    }
    let norm = normalize_path(Path::new(&clean)).ok()?;
    Some((norm.as_str().to_owned(), norm))
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Child, Command, Stdio};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;
    use crate::unlock::actions::close_handle;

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
            std::fs::create_dir_all(&dir).expect("创建临时测试目录失败");
            Self(dir)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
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

        let stdout = child.stdout.take().expect("获取 stdout 失败");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).expect("读取 READY 信号失败");
        assert_eq!(line.trim(), "READY", "未收到 READY 信号：{line:?}");
        child
    }

    fn spawn_blocking_named_pipe_powershell(pipe_short_name: &str) -> Child {
        use std::os::windows::process::CommandExt;

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let escaped = pipe_short_name.replace('\'', "''");
        // 创建同步 NamedPipeServerStream + 已连接的同步 NamedPipeClientStream 并阻塞在 ReadByte()，
        // 还原真实内核态 npfs 同步等待管道句柄场景（未加 FILE_TYPE_DISK 前置过滤时极易卡死查询）。
        let script = format!(
            "$srv = [System.IO.Pipes.NamedPipeServerStream]::new('{escaped}', [System.IO.Pipes.PipeDirection]::InOut, 1, [System.IO.Pipes.PipeTransmissionMode]::Byte, [System.IO.Pipes.PipeOptions]::None); \
             $t1 = [System.Threading.Tasks.Task]::Run([Action]{{ $srv.WaitForConnection(); try {{ $srv.ReadByte() | Out-Null }} catch {{}} }}); \
             $cli = [System.IO.Pipes.NamedPipeClientStream]::new('.', '{escaped}', [System.IO.Pipes.PipeDirection]::InOut, [System.IO.Pipes.PipeOptions]::None); \
             $cli.Connect(5000); \
             $t2 = [System.Threading.Tasks.Task]::Run([Action]{{ try {{ $cli.ReadByte() | Out-Null }} catch {{}} }}); \
             [Console]::Out.WriteLine('PIPE_BLOCKED'); \
             [Console]::Out.Flush(); \
             [Console]::In.ReadLine() | Out-Null; \
             $cli.Dispose(); $srv.Dispose()"
        );

        let mut child = Command::new("powershell.exe")
            .args(["-NoProfile", "-Command", &script])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("启动阻塞命名管道子进程失败");

        let stdout = child.stdout.take().expect("获取 stdout 失败");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .expect("读取 PIPE_BLOCKED 信号失败");
        assert_eq!(line.trim(), "PIPE_BLOCKED", "未收到 PIPE_BLOCKED：{line:?}");
        child
    }

    #[test]
    fn detects_file_object_type_index_dynamically_and_consistently() {
        let idx1 = probe_file_object_type_index_uncached().expect("首次测定 File 类型索引失败");
        let idx2 = detect_file_object_type_index().expect("缓存测定 File 类型索引失败");
        assert!(idx1 > 0, "File ObjectTypeIndex 应大于 0");
        assert_eq!(idx1, idx2);
    }

    #[test]
    fn path_matching_respects_file_dir_case_and_long_paths() {
        let dir = TempDirGuard::new("fu_handle_match");
        let app_dir = dir.0.join("AppOne");
        let sibling_dir = dir.0.join("AppOnePlus");
        let sub_dir = app_dir.join("nested");
        std::fs::create_dir_all(&sub_dir).unwrap();
        std::fs::create_dir_all(&sibling_dir).unwrap();

        let target_file = sub_dir.join("DataFile.bin");
        let other_file = sub_dir.join("Other.bin");
        let sibling_file = sibling_dir.join("DataFile.bin");
        std::fs::write(&target_file, b"1").unwrap();
        std::fs::write(&other_file, b"2").unwrap();
        std::fs::write(&sibling_file, b"3").unwrap();

        // 文件精确匹配（大小写不敏感 + \\?\ 长路径格式）
        let file_target = MatchTarget::from_path(&target_file).unwrap();
        let upper_verbatim = format!(r"\\?\{}", target_file.display()).to_ascii_uppercase();
        let (_, cand_same) = normalize_opened_path(&upper_verbatim).unwrap();
        let (_, cand_other) = normalize_opened_path(&other_file.display().to_string()).unwrap();
        assert!(file_target.matches_candidate(&cand_same));
        assert!(!file_target.matches_candidate(&cand_other));

        // 目录前缀匹配（严格分量边界，不误匹配 AppOnePlus）
        let dir_target = MatchTarget::from_path(&app_dir).unwrap();
        let (_, cand_sibling) = normalize_opened_path(&sibling_file.display().to_string()).unwrap();
        assert!(dir_target.matches_candidate(&cand_same));
        assert!(dir_target.matches_candidate(&cand_other));
        assert!(!dir_target.matches_candidate(&cand_sibling));

        // 超长路径匹配（> 260 字符）
        let deep_dir = app_dir
            .join("a".repeat(90))
            .join("b".repeat(90))
            .join("c".repeat(60));
        let long_prefixed = format!(r"\\?\{}", deep_dir.display());
        std::fs::create_dir_all(&long_prefixed).unwrap();
        let deep_file = deep_dir.join("deep.lock");
        let deep_file_prefixed = format!(r"\\?\{}", deep_file.display());
        std::fs::write(&deep_file_prefixed, b"x").unwrap();
        let (_, cand_deep) = normalize_opened_path(&deep_file_prefixed).unwrap();
        assert!(dir_target.matches_candidate(&cand_deep));
    }

    #[test]
    fn stability_1_detects_child_file_handle_closes_it_and_deletes_temp_file() {
        let dir = TempDirGuard::new("fu_p3_2_s1");
        let file_path = dir.0.join("locked_by_child.dat");
        std::fs::write(&file_path, b"locked-payload").unwrap();

        let mut child_guard = ChildGuard(Some(spawn_file_locking_powershell(&file_path)));
        let child_pid = child_guard.0.as_ref().unwrap().id();

        let scan = find_file_handle_lockers(std::slice::from_ref(&file_path), &[])
            .expect("全局句柄扫描失败");
        let matched: Vec<&HandleMatch> =
            scan.matches.iter().filter(|m| m.pid == child_pid).collect();
        eprintln!(
            "[P3-2 稳定性1] 句柄探测统计：{:?}, matched={:?}",
            scan.stats, matched
        );
        assert!(
            !matched.is_empty(),
            "必须探测到测试子进程持有的临时文件句柄"
        );
        assert!(!matched[0].is_critical_system);

        // 此时文件被独占锁定，直接删除应失败
        assert!(
            std::fs::remove_file(&file_path).is_err(),
            "关闭句柄前测试文件应当被独占锁定无法删除"
        );

        // 通过 actions::close_handle 远端关闭该句柄后，应能直接删除文件
        for m in matched {
            close_handle(m.pid, m.handle_value, false, None)
                .expect("关闭测试子进程持有的临时文件句柄失败");
        }
        std::fs::remove_file(&file_path).expect("关闭句柄后应能立即删除临时测试文件");

        if let Some(child) = child_guard.0.as_mut()
            && let Some(mut stdin) = child.stdin.take()
        {
            let _ = writeln!(stdin);
        }
        if let Some(mut child) = child_guard.0.take() {
            let _ = child.wait();
        }
    }

    #[test]
    fn stability_2_blocking_named_pipe_does_not_hang_handle_scan() {
        let dir = TempDirGuard::new("fu_p3_2_s2");
        let dummy_file = dir.0.join("probe_target.txt");
        std::fs::write(&dummy_file, b"ok").unwrap();

        let pipe_short = format!("FastUninstallerTest_BlockPipe_{}", std::process::id());
        let mut child_guard = ChildGuard(Some(spawn_blocking_named_pipe_powershell(&pipe_short)));

        let t0 = Instant::now();
        let scan = find_file_handle_lockers(std::slice::from_ref(&dummy_file), &[])
            .expect("存在阻塞命名管道时句柄扫描不应出错");
        let wall_elapsed = t0.elapsed();

        eprintln!(
            "[P3-2 稳定性2] 阻塞命名管道扫描实测：wall_elapsed={:?}, total_handles={}, file_handles={}, skipped_non_file={}, skipped_non_disk={}, skipped_pipes={}, disk_queried={}, timeouts={}, rebuilds={}",
            wall_elapsed,
            scan.stats.total_system_handles,
            scan.stats.file_type_handles,
            scan.stats.skipped_non_file,
            scan.stats.skipped_non_disk,
            scan.stats.skipped_pipes,
            scan.stats.disk_handles_queried,
            scan.stats.timeout_count,
            scan.stats.worker_rebuilds
        );

        assert!(
            scan.stats.skipped_pipes > 0,
            "应当通过第 2 级 GetFileType 过滤跳过至少一个 FILE_TYPE_PIPE 句柄"
        );
        assert!(
            wall_elapsed < Duration::from_secs(35),
            "存在阻塞同步命名管道时全系统扫描绝不能卡死（实际耗时 {wall_elapsed:?}）"
        );

        if let Some(mut c) = child_guard.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    #[test]
    fn probe_worker_handles_timeout_rebuilds_and_stops_at_limit() {
        let dir = TempDirGuard::new("fu_timeout_rebuild");
        let target_file = dir.0.join("a.txt");
        std::fs::write(&target_file, b"hi").unwrap();
        let f = OpenOptions::new().read(true).open(&target_file).unwrap();

        // 构造一个属于另一假想 PID 的句柄表测试不方便直接 DuplicateHandle；
        // 直接测试 HandlePathProbeWorker 的超时放弃 + 重建机制。
        let mut dup_raw = HANDLE::default();
        // SAFETY: 从当前进程复制自身打开的临时磁盘文件句柄用于测试工作线程超时机制。
        unsafe {
            let cur = GetCurrentProcess();
            DuplicateHandle(
                cur,
                HANDLE(f.as_raw_handle()),
                cur,
                &mut dup_raw,
                0,
                false,
                DUPLICATE_SAME_ACCESS,
            )
            .unwrap();
        }
        let dup = OwnedHandle::from_raw(dup_raw).unwrap();

        let worker = HandlePathProbeWorker::spawn(0, |_h| {
            std::thread::sleep(Duration::from_millis(120));
            Some(r"C:\Temp\late.txt".to_owned())
        })
        .unwrap();

        let err = worker
            .query_with_timeout(dup, Duration::from_millis(25))
            .expect_err("超时探针应返回 Timeout");
        assert_eq!(err, RecvTimeoutError::Timeout);
        worker.abandon_hung_worker();

        // 正常高速探测可顺利返回并在 shutdown 时完整 join 退出。
        let mut dup_raw2 = HANDLE::default();
        unsafe {
            let cur = GetCurrentProcess();
            DuplicateHandle(
                cur,
                HANDLE(f.as_raw_handle()),
                cur,
                &mut dup_raw2,
                0,
                false,
                DUPLICATE_SAME_ACCESS,
            )
            .unwrap();
        }
        let dup2 = OwnedHandle::from_raw(dup_raw2).unwrap();
        let fast_worker = HandlePathProbeWorker::spawn(1, query_final_path_by_handle).unwrap();
        let resolved = fast_worker
            .query_with_timeout(dup2, Duration::from_millis(500))
            .expect("快速探测不应超时")
            .expect("应成功解析测试文件完整路径");
        assert!(
            resolved.to_ascii_lowercase().ends_with("a.txt"),
            "解析路径不符合预期：{resolved}"
        );
        fast_worker.shutdown();

        // 验证 scan_handle_entries_with_probe_inner 在连续超时超出 max_worker_rebuilds 时主动中止扫描
        let f2 = OpenOptions::new().read(true).open(&target_file).unwrap();
        let b_file = dir.0.join("b.txt");
        let c_file = dir.0.join("c.txt");
        std::fs::write(&b_file, b"hi2").unwrap();
        std::fs::write(&c_file, b"hi3").unwrap();
        let f3 = OpenOptions::new().read(true).open(&b_file).unwrap();
        let f4 = OpenOptions::new().read(true).open(&c_file).unwrap();

        let file_type_index = detect_file_object_type_index().expect("测定 File 类型索引失败");
        let self_pid = std::process::id() as usize;
        let target_raws = [
            f.as_raw_handle() as usize,
            f2.as_raw_handle() as usize,
            f3.as_raw_handle() as usize,
            f4.as_raw_handle() as usize,
        ];
        let entries: Vec<SystemHandleTableEntryInfoEx> = target_raws
            .into_iter()
            .map(|h| SystemHandleTableEntryInfoEx {
                object: core::ptr::null_mut(),
                unique_process_id: self_pid,
                handle_value: h,
                granted_access: 0,
                creator_back_trace_index: 0,
                object_type_index: file_type_index,
                handle_attributes: 0,
                reserved: 0,
            })
            .collect();
        let targets = vec![MatchTarget::from_path(&dir.0).unwrap()];
        let opts = HandleScanOptions {
            skip_pids: Vec::new(),
            query_timeout: Duration::from_millis(20),
            max_worker_rebuilds: 2,
        };
        let aborted_scan = scan_handle_entries_with_probe_inner(
            &entries,
            file_type_index,
            &targets,
            &opts,
            true,
            |_h| {
                std::thread::sleep(Duration::from_millis(80));
                None
            },
        );
        assert!(
            aborted_scan.aborted_due_to_timeouts,
            "超过重建上限后必须标记 aborted_due_to_timeouts"
        );
        assert_eq!(aborted_scan.stats.timeout_count, 3);
        assert_eq!(aborted_scan.stats.worker_rebuilds, 3);
        assert_eq!(aborted_scan.timed_out_handles.len(), 3);
        assert!(aborted_scan.warning_message.is_some());
        std::thread::sleep(Duration::from_millis(90));
    }

    #[test]
    fn current_process_blocking_named_pipe_returns_in_milliseconds_without_hanging() {
        use windows::Win32::Foundation::{ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE};
        use windows::Win32::Storage::FileSystem::{
            CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_NONE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
            ReadFile, WriteFile,
        };
        use windows::Win32::System::Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
        };
        use windows::core::HSTRING;

        let dir = TempDirGuard::new("fu_self_pipe_scan");
        let dummy_file = dir.0.join("self_probe_target.txt");
        std::fs::write(&dummy_file, b"probe").unwrap();

        let seq_a = PROBE_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let seq_b = PROBE_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pipe_a = format!(
            r"\\.\pipe\FastUninstallerTest_SelfSyncPipeA_{}_{}",
            std::process::id(),
            seq_a
        );
        let pipe_b = format!(
            r"\\.\pipe\FastUninstallerTest_SelfSyncPipeB_{}_{}",
            std::process::id(),
            seq_b
        );
        let pipe_a_h = HSTRING::from(pipe_a.as_str());
        let pipe_b_h = HSTRING::from(pipe_b.as_str());

        // 1) 创建两组同步阻塞（非 OVERLAPPED、PIPE_WAIT）的双工命名管道：
        //    - Pipe A：服务端在独立线程同步 ReadFile 阻塞，主线程保留空闲客户端句柄用于唤醒；
        //    - Pipe B：客户端在独立线程同步 ReadFile 阻塞，主线程保留空闲服务端句柄用于唤醒。
        //    这样既同时覆盖服务端与客户端阻塞句柄，又避免同一同步 FILE_OBJECT 上 WriteFile 与 ReadFile 互抢锁死锁。
        // SAFETY: `pipe_a_h` / `pipe_b_h` 为有效宽字符串，返回句柄交由 `OwnedHandle` 管理。
        let srv_a = OwnedHandle::from_raw(unsafe {
            CreateNamedPipeW(
                &pipe_a_h,
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                1,
                4096,
                4096,
                0,
                None,
            )
        })
        .expect("创建测试命名管道 A 失败");
        let srv_b = OwnedHandle::from_raw(unsafe {
            CreateNamedPipeW(
                &pipe_b_h,
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                1,
                4096,
                4096,
                0,
                None,
            )
        })
        .expect("创建测试命名管道 B 失败");

        let (srv_a_ready_tx, srv_a_ready_rx) = mpsc::channel();
        let srv_a_thread = std::thread::spawn(move || {
            // SAFETY: `srv_a` 为有效的同步命名管道服务端句柄。
            if let Err(err) = unsafe { ConnectNamedPipe(srv_a.raw(), None) }
                && err.code() != ERROR_PIPE_CONNECTED.to_hresult()
            {
                return;
            }
            let _ = srv_a_ready_tx.send(());
            let mut buf = [0u8; 16];
            let mut read = 0u32;
            // SAFETY: `srv_a` 与 `buf` 在同步阻塞读取期间保持有效。
            unsafe {
                let _ = ReadFile(srv_a.raw(), Some(&mut buf), Some(&mut read), None);
            }
        });

        // SAFETY: `pipe_a_h` 指向 Pipe A，返回句柄交由 `OwnedHandle` 管理。
        let cli_a = OwnedHandle::from_raw(
            unsafe {
                CreateFileW(
                    &pipe_a_h,
                    GENERIC_READ.0 | GENERIC_WRITE.0,
                    FILE_SHARE_NONE,
                    None,
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    None,
                )
            }
            .expect("连接测试命名管道 A 客户端失败"),
        )
        .expect("客户端命名管道 A 句柄无效");
        srv_a_ready_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("Pipe A ConnectNamedPipe 超时");

        let (srv_b_ready_tx, srv_b_ready_rx) = mpsc::channel();
        let cli_b_pipe_h = pipe_b_h.clone();
        let cli_b_thread = std::thread::spawn(move || {
            // SAFETY: `cli_b_pipe_h` 指向 Pipe B，返回句柄交由 `OwnedHandle` 管理。
            let Ok(raw_cli) = (unsafe {
                CreateFileW(
                    &cli_b_pipe_h,
                    GENERIC_READ.0 | GENERIC_WRITE.0,
                    FILE_SHARE_NONE,
                    None,
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    None,
                )
            }) else {
                return;
            };
            let Some(cli_b) = OwnedHandle::from_raw(raw_cli) else {
                return;
            };
            let _ = srv_b_ready_tx.send(());
            let mut buf = [0u8; 16];
            let mut read = 0u32;
            // SAFETY: `cli_b` 与 `buf` 在同步阻塞读取期间保持有效。
            unsafe {
                let _ = ReadFile(cli_b.raw(), Some(&mut buf), Some(&mut read), None);
            }
        });

        // SAFETY: `srv_b` 等待 Pipe B 客户端连入。
        if let Err(err) = unsafe { ConnectNamedPipe(srv_b.raw(), None) }
            && err.code() != ERROR_PIPE_CONNECTED.to_hresult()
        {
            panic!("Pipe B ConnectNamedPipe 失败：{err}");
        }
        srv_b_ready_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("Pipe B 客户端连接超时");

        // 稍作等待确保两个线程都已进入内核态 npfs.sys 同步 ReadFile 阻塞。
        std::thread::sleep(Duration::from_millis(30));

        // 2) 对当前进程自身句柄执行三级过滤探测（包含刚刚创建的阻塞同步命名管道服务端与客户端句柄）。
        let file_type_index = detect_file_object_type_index().expect("动态测定 File 类型索引失败");
        let table = SystemHandleTable::query().expect("查询系统扩展句柄表失败");
        let self_pid = std::process::id() as usize;
        let self_entries: Vec<SystemHandleTableEntryInfoEx> = table
            .entries()
            .iter()
            .copied()
            .filter(|e| e.unique_process_id == self_pid)
            .collect();
        let targets = vec![MatchTarget::from_path(&dummy_file).unwrap()];
        let opts = HandleScanOptions::default();

        let t0 = Instant::now();
        let scan = scan_handle_entries_with_probe_inner(
            &self_entries,
            file_type_index,
            &targets,
            &opts,
            true,
            query_final_path_by_handle,
        );
        let elapsed = t0.elapsed();

        eprintln!(
            "[P3-2 实测] 当前进程阻塞命名管道探测：pipes=({}, {}), elapsed={:.2}ms, self_handles={}, file_handles={}, skipped_pipes={}, disk_queried={}, timeouts={}",
            pipe_a,
            pipe_b,
            elapsed.as_secs_f64() * 1000.0,
            scan.stats.total_system_handles,
            scan.stats.file_type_handles,
            scan.stats.skipped_pipes,
            scan.stats.disk_handles_queried,
            scan.stats.timeout_count
        );

        assert!(
            scan.stats.skipped_pipes >= 2,
            "当前进程的两个阻塞命名管道句柄必须被第 2 级 GetFileType 过滤跳过：{:?}",
            scan.stats
        );
        assert_eq!(
            scan.stats.timeout_count, 0,
            "管道已被前置过滤，不应进入超时"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "当前进程含阻塞同步命名管道时句柄探测应毫秒级返回（实际 {elapsed:?}）"
        );

        // 3) 通过各自对端未阻塞句柄写入 1 字节唤醒并干净回收两个阻塞管道线程。
        let mut written = 0u32;
        let wake_byte = [1u8; 1];
        // SAFETY: 对 Pipe A 客户端与 Pipe B 服务端各写 1 字节，分别唤醒对端阻塞 `ReadFile`。
        unsafe {
            let _ = WriteFile(cli_a.raw(), Some(&wake_byte), Some(&mut written), None);
            let _ = WriteFile(srv_b.raw(), Some(&wake_byte), Some(&mut written), None);
        }
        drop(cli_a);
        drop(srv_b);
        srv_a_thread.join().expect("回收服务端阻塞管道线程失败");
        cli_b_thread.join().expect("回收客户端阻塞管道线程失败");
    }
}
