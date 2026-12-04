//! 启动项管理、自启动实时监控与 Explorer 右键菜单管理器模块（P3-3）。
//!
//! 本模块在普通权限（`asInvoker`）下即可完成全量只读枚举，所有变更操作严格遵循安全与可逆原则：
//! - [`items`]：枚举与管理注册表 `Run`/`RunOnce`、用户与公共启动文件夹、Logon/Boot 计划任务及第三方自启动服务；
//!   禁用采用与 Windows 任务管理器完全兼容的 12 字节 `StartupApproved` 状态标志或原生启用状态切换，
//!   删除通过 P1-5 事务隔离区落盘（支持在撤销中心 100% 还原），需要管理员权限时按需经由提权 Worker 执行；
//! - [`monitor`]：可选的托盘自启动守护引擎（`--tray-monitor` 共享核心引擎），支持写入与 `StartupApproved` 兼容的
//!   `HKCU\...\Run` 自启动项、`RegNotifyChangeKeyValue` 注册表监控、`ReadDirectoryChangesW` 启动目录监控、
//!   计划任务定期差分比对以及进程工作集内存探测；
//! - [`context_menu`]：枚举与管理 `HKCU`/`HKLM\Software\Classes` 经典静态 `shell` 与 COM `shellex\ContextMenuHandlers`
//!   右键菜单扩展，调用 `SHLoadIndirectString` 解析 `@dll,-id` 多语言资源文本，支持非破坏性禁用/启用
//!   （`LegacyDisable` / `Shell Extensions\Blocked`）、断链检测、P1-5 隔离删除及 `SHChangeNotify` 刷新。

pub mod context_menu;
pub mod items;
pub mod monitor;

use thiserror::Error;
use windows::Win32::Foundation::WIN32_ERROR;
use windows::core::Error as WinError;

pub use context_menu::{
    CONTEXT_MENU_ALLOWED_CONTAINERS, ContextMenuDeleteReport, ContextMenuItem, ContextMenuKind,
    ContextMenuScanRoot, ContextMenuScope, ContextMenuToggleOutcome,
    delete_broken_context_menu_items, delete_broken_context_menu_items_with_options,
    resolve_indirect_string, scan_context_menu_items, scan_context_menu_items_at,
    set_context_menu_enabled, set_context_menu_enabled_at,
    worker_exec_context_menu_set_extension_blocked, worker_exec_context_menu_set_legacy_disable,
};
pub use items::{
    StartupApprovedKey, StartupApprovedState, StartupDeleteReport, StartupDisabledServiceRecord,
    StartupDisabledServicesStore, StartupItem, StartupScanOptions, StartupSourceKind,
    StartupToggleOutcome, delete_startup_items, delete_startup_items_with_options,
    encode_startup_approved_disabled, encode_startup_approved_enabled,
    parse_startup_approved_bytes, query_startup_approved_at, scan_startup_items,
    set_startup_approved_at, set_startup_item_enabled, set_startup_item_enabled_with_store,
    worker_exec_startup_set_approved, worker_exec_startup_set_service_start_type,
    worker_exec_startup_set_task_enabled,
};
pub use monitor::{
    DEFAULT_TRAY_MONITOR_EVENT_NAME, DEFAULT_TRAY_MONITOR_MUTEX_NAME, DetectionActionState,
    FolderStartupSnapshot, ProcessMemoryReport, RegistryRunSnapshot, StartupDetection,
    StartupMonitorConfig, StartupMonitorHandle, StartupSnapshot, StartupSnapshotDiff,
    TRAY_MONITOR_RUN_VALUE_NAME, TaskStartupSnapshot, capture_folder_snapshot,
    capture_registry_run_snapshot, capture_startup_baseline, diff_folder_snapshots,
    diff_registry_run_snapshots, diff_task_snapshots, is_tray_monitor_autostart_enabled,
    is_tray_monitor_autostart_enabled_at, query_process_memory_info, set_tray_monitor_autostart,
    set_tray_monitor_autostart_at, start_startup_monitor,
};

/// 启动项、自启动监控与右键菜单管理统一错误类型。
#[derive(Debug, Error)]
pub enum StartupError {
    /// 文件系统 I/O 错误。
    #[error("文件系统操作失败：{0}")]
    Io(#[from] std::io::Error),

    /// JSON 序列化或反序列化错误。
    #[error("状态文件 JSON 解析失败：{0}")]
    Json(#[from] serde_json::Error),

    /// Win32 API 系统调用失败。
    #[error("Windows 系统调用失败（{context}，错误码 {code:#010x}）：{message}")]
    Win32 {
        /// 发生错误的调用上下文。
        context: &'static str,
        /// Win32 错误码。
        code: u32,
        /// 系统错误描述。
        message: String,
    },

    /// COM 接口调用失败。
    #[error("Windows COM 调用失败（{context}，HRESULT {hr:#010x}）：{message}")]
    Com {
        /// 调用上下文。
        context: &'static str,
        /// COM HRESULT 数值。
        hr: i32,
        /// 错误描述。
        message: String,
    },

    /// 安全引擎拒绝操作。
    #[error("安全引擎阻止当前操作：{0}")]
    Safety(#[from] crate::safety::SafetyError),

    /// P1-5 事务隔离区执行失败。
    #[error("隔离区事务执行失败：{0}")]
    Quarantine(#[from] crate::quarantine::QuarantineError),

    /// 提权 Worker IPC 通信或执行失败。
    #[error("提权工作进程调用失败：{0}")]
    Ipc(#[from] crate::ipc::IpcError),

    /// 需要管理员权限但未传入提权客户端（或用户取消 UAC）。
    #[error("当前操作需要管理员权限：{0}")]
    ElevationRequired(String),

    /// 非法或缺失参数。
    #[error("参数无效：{0}")]
    InvalidArgument(String),

    /// 当前条目类型不支持该操作（例如 `RunOnce` 不支持 `StartupApproved` 禁用）。
    #[error("当前启动项不支持该操作：{0}")]
    UnsupportedOperation(String),
}

impl StartupError {
    pub(crate) fn from_win32_code(context: &'static str, err: WIN32_ERROR) -> Self {
        let win_err = WinError::from(err);
        Self::Win32 {
            context,
            code: err.0,
            message: win_err.message(),
        }
    }

    pub(crate) fn from_win_error(context: &'static str, err: WinError) -> Self {
        Self::Win32 {
            context,
            code: err.code().0 as u32,
            message: err.message(),
        }
    }

    pub(crate) fn is_access_denied(&self) -> bool {
        matches!(
            self,
            StartupError::Win32 { code, .. }
                if *code == 5 || (*code & 0xFFFF) == 5 || *code == 0x8007_0005
        ) || matches!(
            self,
            StartupError::Com { hr, .. }
                if *hr as u32 == 0x8007_0005 || *hr as u32 == 0x8004_131F
        )
    }
}
