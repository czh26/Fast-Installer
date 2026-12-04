//! uninstaller-core：与 UI 无关的核心逻辑。
//!
//! - [`registry`]：从注册表并行枚举已安装程序
//! - [`uninstall`]：解析、启动并基于 Job Object 等待卸载进程树
//! - [`unlock`]：基于 Restart Manager 探测与安全解除文件占用
//! - [`leftovers`]：只读残留扫描引擎（文件、快捷方式与注册表）
//! - [`safety`]：零误删安全引擎（路径规范化、硬黑名单、跨软件前缀树、白名单与双维度分类）
//! - [`ipc`]：普通权限主进程与提权 Worker 之间的安全命名管道 IPC

pub mod ipc;
pub mod leftovers;
pub mod model;
pub mod registry;
pub mod safety;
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
pub use safety::{
    BlacklistHit, ConflictInfo, CoreWhitelist, EvaluatedItem, EvaluatedLeftovers,
    KnownFoldersBlacklist, MIXED_UNRELATED_EXES_THRESHOLD, MIXED_UNRELATED_SUBDIRS_THRESHOLD,
    MixedDirReason, NormalizedPath, PathPrefixTrie, SafetyApproved, SafetyContext, SafetyError,
    SafetyGroup, Verdict, WhitelistMatch, WhitelistRuleKind, detect_mixed_install_dir,
    evaluate_and_partition, evaluate_item, evaluate_leftovers, normalize_for_compare,
    normalize_path, ordinal_eq, ordinal_starts_with_components,
};
pub use uninstall::{
    CommandSpec, CompletionFallback, RunOptions, RunOutcome, UninstallCompletionStatus,
    UninstallError, is_msi_installer_busy, run_and_wait_tree,
};
pub use unlock::{
    Locker, LockerAppType, ShutdownFailure, ShutdownReport, UnlockError, find_lockers,
    is_critical_system_process, shutdown_lockers,
};
