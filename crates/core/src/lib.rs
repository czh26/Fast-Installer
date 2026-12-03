//! uninstaller-core：与 UI 无关的核心逻辑。
//!
//! - [`registry`]：从注册表并行枚举已安装程序
//! - [`uninstall`]：解析并启动卸载命令
//!
//! 以后可以继续加：`leftovers`（残留扫描）、`uwp`（商店应用）、`tracker`（安装监控）…

pub mod ipc;
pub mod model;
pub mod registry;
pub mod uninstall;

pub use model::{AppCategory, AppFlags, InstalledApp, Scope};
pub use registry::{RegistryError, ScanResult};
