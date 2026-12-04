//! Install & Trace（安装并追踪）混合式高精度安装追踪引擎（P3-1）。
//!
//! 结合「NTFS USN 日志增量游标 + 注册表增量快照 + Job Object 进程树与 `Global\_MSIExecute` 监控 +
//! 非 NTFS/重置降级目录快照 + 可配置噪音过滤」，精确捕获安装器及 `msiexec.exe /V` 系统服务代写的
//! 全部文件与注册表变更，并与残留扫描及 P1-4 零误删安全引擎闭环联动。
//!
//! - [`usn_journal`]：固定卷枚举、USN 游标查询/增量读取、`USN_RECORD_V2` / `V3` 纯 Rust 解析与 `OpenFileById` 路径还原
//! - [`snapshot`]：注册表两级 + 热点子树增量快照比对，以及不支持 USN 卷的两级目录快照降级比对
//! - [`watcher`]：用户态 `ReadDirectoryChangesW` 异步监控引擎，在无 USN/权限时作为任意深度子目录实时捕获降级后端
//! - [`tracker`]：噪音过滤规则表、`start_trace` / `finish_trace` / `run_install_and_trace` 编排与 `TraceLog` 持久化索引

pub mod snapshot;
pub mod tracker;
pub mod usn_journal;
pub mod watcher;

use thiserror::Error;

use crate::ipc::IpcError;
use crate::uninstall::UninstallError;

pub use snapshot::{
    DirFallbackEntry, DirSnapshot, DirSnapshotConfig, RegHotspotNode, RegSnapshotDiff,
    RegTwoLevelRoot, RegValueDigest, RegistryChangeAction, RegistrySnapshot,
    RegistrySnapshotConfig, RegistryTestRootMapping, capture_dir_snapshot,
    capture_registry_snapshot, diff_dir_snapshots, diff_registry_snapshots,
};
pub use tracker::{
    ActiveTraceSession, DEFAULT_MSI_IDLE_WAIT_MS, DEFAULT_USN_MAX_RECORDS_PER_VOLUME,
    NoiseCategory, NoiseFilterConfig, NoiseMatch, NoiseMatcher, NoiseRule, TraceChangeSource,
    TraceFileAction, TraceFileChange, TraceIntegrity, TraceLog, TraceOptions, TraceRegChange,
    TraceSummary, VolumeTraceStatus, annotate_traced_apps, annotate_traced_apps_in,
    compute_file_sha256, finish_trace, is_app_traced, list_all_traces, list_all_traces_in,
    list_trace_summaries, list_trace_summaries_in, list_traced_app_ids, list_traced_app_ids_in,
    load_trace_for_app, load_trace_for_app_in, run_install_and_trace, sanitize_app_id,
    save_trace_log, save_trace_log_in, start_trace, traces_dir, wait_for_msi_idle,
};
pub use usn_journal::{
    FixedVolumeInfo, RawUsnRecord, TRACKED_USN_REASON_MASK, UsnFileId, UsnJournalState,
    UsnResolvedEvent, VolumeUsnCursor, VolumeUsnDelta, enumerate_fixed_volumes,
    parse_read_usn_journal_output, parse_usn_records_buffer, query_all_volume_usn_cursors,
    query_volume_usn_cursor, read_usn_deltas, read_volume_usn_delta, worker_exec_query_usn_cursors,
    worker_exec_read_usn_delta,
};
pub use watcher::{
    DirWatchReport, DirWatcherConfig, RawDirNotifyRecord, UserModeDirWatcher, WatchedDirEvent,
    collapse_notify_records, parse_file_notify_information,
};

/// Install & Trace 模块错误类型。
#[derive(Debug, Error)]
pub enum TraceError {
    /// 文件系统或持久化 I/O 错误。
    #[error("追踪 I/O 错误：{0}")]
    Io(#[from] std::io::Error),

    /// 安装包路径不存在或参数无效。
    #[error("无效的安装追踪参数：{0}")]
    InvalidArgument(String),

    /// Windows 系统调用失败。
    #[error("Windows 追踪系统调用失败（{context}，错误码 {code:#010x}）：{message}")]
    Win32 {
        /// 发生错误的 Win32 调用上下文。
        context: &'static str,
        /// Win32 错误码。
        code: u32,
        /// 详细错误描述。
        message: String,
    },

    /// USN 记录字节流格式非法或损坏。
    #[error("USN 记录字节流解析失败：{0}")]
    InvalidUsnRecord(String),

    /// 运行安装包或等待进程树退出失败。
    #[error("安装进程执行或等待失败：{0}")]
    Uninstall(#[from] UninstallError),

    /// 提权 Worker IPC 通信失败。
    #[error("提权 Worker 通信失败：{0}")]
    Ipc(#[from] IpcError),

    /// `TraceLog` JSON 序列化或反序列化失败。
    #[error("TraceLog 序列化或解析失败：{0}")]
    Serialization(String),
}
