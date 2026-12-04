//! uninstaller-core：与 UI 无关的核心逻辑。
//!
//! - [`registry`]：从注册表并行枚举已安装程序
//! - [`uninstall`]：解析、启动并基于 Job Object 等待卸载进程树
//! - [`unlock`]：基于 Restart Manager 探测与安全解除文件占用
//! - [`leftovers`]：只读残留扫描引擎（文件、快捷方式与注册表）
//! - [`search`]：多音字拼音与 `nucleo` 模糊打分搜索引擎
//! - [`ipc`]：普通权限主进程与提权 Worker 之间的安全命名管道 IPC

pub mod ipc;
pub mod leftovers;
pub mod model;
pub mod registry;
pub mod search;
pub mod uninstall;
pub mod unlock;

pub use leftovers::{
    LeftoverError, MatchTerms, RegistryRootOverride, ScanContext, ScanReport, ShortcutSearchDir,
    match_terms, scan_leftovers,
};
pub use model::{
    AppCategory, AppFlags, Confidence, DataNature, Evidence, InstalledApp, LeftoverItem,
    LeftoverKind, LeftoverLocation, Scope,
};
pub use registry::{RegistryError, ScanResult};
pub use search::{
    SCORE_EXACT_PREFIX, SCORE_EXE_OR_KEY_MATCH, SCORE_NAME_FUZZY, SCORE_PINYIN_FULL,
    SCORE_PINYIN_INITIALS_FULL, SCORE_PUBLISHER_MATCH, SearchHit, SearchIndex,
};
pub use uninstall::{
    CommandSpec, CompletionFallback, RunOptions, RunOutcome, UninstallCompletionStatus,
    UninstallError, is_msi_installer_busy, run_and_wait_tree,
};
pub use unlock::{
    Locker, LockerAppType, ShutdownFailure, ShutdownReport, UnlockError, find_lockers,
    is_critical_system_process, shutdown_lockers,
};
