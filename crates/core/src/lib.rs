//! uninstaller-core：与 UI 无关的核心逻辑。
//!
//! - [`registry`]：从注册表并行枚举已安装程序
//! - [`broken_entry`]：失效卸载条目的安全校验、备份导出、注册表定位与清理
//! - [`uninstall`]：解析、启动并基于 Job Object 等待卸载进程树
//! - [`unlock`]：基于 Restart Manager 探测与安全解除文件占用
//! - [`leftovers`]：只读残留扫描引擎（文件、快捷方式与注册表）
//! - [`ipc`]：普通权限主进程与提权 Worker 之间的安全命名管道 IPC

pub mod broken_entry;
pub mod ipc;
pub mod leftovers;
pub mod model;
pub mod registry;
pub mod uninstall;
pub mod unlock;

pub use broken_entry::{
    BrokenEntryError, BrokenEntryRemovalReport, check_broken_entry_eligible, default_backup_dir,
    default_data_dir, format_regedit_last_key, open_in_regedit, plan_backup_file_path,
    remove_broken_entry,
};

pub use leftovers::{
    LeftoverError, MatchTerms, RegistryRootOverride, ScanContext, ScanReport, ShortcutSearchDir,
    match_terms, scan_leftovers,
};
pub use model::{
    AppCategory, AppFlags, Confidence, DataNature, Evidence, InstalledApp, LeftoverItem,
    LeftoverKind, LeftoverLocation, Scope,
};
pub use registry::{RegistryError, ScanResult};
pub use uninstall::{
    CommandSpec, CompletionFallback, RunOptions, RunOutcome, UninstallCompletionStatus,
    UninstallError, is_msi_installer_busy, run_and_wait_tree,
};
pub use unlock::{
    Locker, LockerAppType, ShutdownFailure, ShutdownReport, UnlockError, find_lockers,
    is_critical_system_process, shutdown_lockers,
};
