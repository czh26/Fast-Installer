//! uninstaller-core：与 UI 无关的核心逻辑。
//!
//! - [`registry`]：从注册表并行枚举已安装程序
//! - [`uninstall`]：解析并启动卸载命令
//! - [`leftovers`]：只读残留扫描引擎（文件、快捷方式与注册表）
//! - [`ipc`]：主进程与提权 Worker 命名管道通信协议

pub mod ipc;
pub mod leftovers;
pub mod model;
pub mod registry;
pub mod uninstall;

pub use leftovers::{
    LeftoverError, MatchTerms, RegistryRootOverride, ScanContext, ScanReport, ShortcutSearchDir,
    match_terms, scan_leftovers,
};
pub use model::{
    AppCategory, AppFlags, Confidence, DataNature, Evidence, InstalledApp, LeftoverItem,
    LeftoverKind, LeftoverLocation, Scope,
};
pub use registry::{RegistryError, ScanResult};
