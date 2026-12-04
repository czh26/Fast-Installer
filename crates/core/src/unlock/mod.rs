//! 文件/目录占用探测与安全解除模块。
//!
//! - [`rm`]：通道 A —— 基于 Windows Restart Manager（`RmStartSession` / `RmRegisterResources` / `RmGetList` / `RmShutdown`）
//!   的占用进程与服务探测及安全分级关闭，内置系统关键进程硬编码保护防线。

pub mod rm;

pub use rm::{
    Locker, LockerAppType, MAX_RM_DIR_DEPTH, MAX_RM_FILES, ShutdownFailure, ShutdownReport,
    UnlockError, find_lockers, is_critical_system_process, shutdown_lockers,
};
