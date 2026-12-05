//! 核心数据模型定义。

use std::fmt;
use std::path::PathBuf;

use bitflags::bitflags;
use serde::{Deserialize, Serialize};

use crate::ipc::protocol::{RegistryHive, RegistryView};

/// 程序来自哪个注册表位置（架构与作用域）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Scope {
    /// HKLM，64 位视图。
    MachineX64,
    /// HKLM，32 位视图（WOW6432Node）。
    MachineX86,
    /// HKCU，仅当前用户。
    User,
}

impl Scope {
    /// 构造该作用域下对应子键的完整注册表路径。
    pub fn registry_path(self, key_name: &str) -> String {
        let prefix = match self {
            Scope::MachineX64 => r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            Scope::MachineX86 => {
                r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
            }
            Scope::User => r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        };
        format!(r"{prefix}\{key_name}")
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Scope::MachineX64 => "系统 (64位)",
            Scope::MachineX86 => "系统 (32位)",
            Scope::User => "当前用户",
        })
    }
}

bitflags! {
    /// 注册表安装条目的属性标志位。
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
    pub struct AppFlags: u32 {
        /// 标记为系统组件（`SystemComponent == 1`）。
        const SYSTEM_COMPONENT = 1 << 0;
        /// 系统更新、补丁或关联子组件（`ParentKeyName` 非空或 `ReleaseType` 为更新类）。
        const UPDATE_OR_HOTFIX = 1 << 1;
        /// 由 Windows Installer 管理（`WindowsInstaller == 1`）。
        const WINDOWS_INSTALLER = 1 << 2;
        /// 不可移除（`NoRemove == 1` 或未提供任何卸载命令）。
        const NO_REMOVE = 1 << 3;
        /// 不可修改（`NoModify == 1`）。
        const NO_MODIFY = 1 << 4;
        /// 不可修复（`NoRepair == 1`）。
        const NO_REPAIR = 1 << 5;
        /// 非 MSI 条目且存在卸载命令，但解析出的主程序不存在。
        const BROKEN_UNINSTALLER = 1 << 6;
        /// 注册表中 `DisplayName` 缺失或为空。
        const NO_DISPLAY_NAME = 1 << 7;
        /// 软件已关联 Install & Trace 安装追踪日志。
        const TRACED_INSTALL = 1 << 8;
    }
}

/// 应用程序数据来源类型。
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default, Serialize, Deserialize,
)]
pub enum SourceKind {
    /// Windows 注册表卸载项（Win32 / MSI）。
    #[default]
    Registry,
    /// Windows 应用商店 / UWP / MSIX 应用包。
    Uwp,
    /// Scoop 命令行包管理器安装的应用。
    Scoop,
    /// Winget 包管理器关联的条目。
    Winget,
    /// Chocolatey 包管理器安装的应用。
    Chocolatey,
    /// 独立绿色便携软件。
    Portable,
}

impl SourceKind {
    /// 返回用于界面和日志展示的简体中文来源名称。
    pub fn label(self) -> &'static str {
        match self {
            SourceKind::Registry => "注册表",
            SourceKind::Uwp => "Windows 商店",
            SourceKind::Scoop => "Scoop",
            SourceKind::Winget => "Winget",
            SourceKind::Chocolatey => "Chocolatey",
            SourceKind::Portable => "绿色便携",
        }
    }
}

impl fmt::Display for SourceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// 可执行文件或安装包的数字签名验证状态。
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default, Serialize, Deserialize,
)]
pub enum SignatureStatus {
    /// 尚未校验或无法定位到可校验的主可执行文件。
    #[default]
    Unknown,
    /// 通过本地 WinVerifyTrust 数字签名校验（受信任证书链有效）。
    Valid,
    /// 目标可执行文件未包含数字签名。
    Unsigned,
    /// 包含数字签名但校验失败（签名篡改、证书吊销或不受信任）。
    Invalid,
}

impl SignatureStatus {
    /// 返回用于界面和日志展示的简体中文签名状态名称。
    pub fn label(self) -> &'static str {
        match self {
            SignatureStatus::Unknown => "未知 / 未校验",
            SignatureStatus::Valid => "有效签名",
            SignatureStatus::Unsigned => "无签名",
            SignatureStatus::Invalid => "签名无效",
        }
    }
}

impl fmt::Display for SignatureStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// 应用程序分类（对应界面分类标签页）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AppCategory {
    /// 正常可展示软件。
    Apps,
    /// 系统组件。
    SystemComponents,
    /// 隐藏条目与更新补丁。
    HiddenAndUpdates,
    /// 卸载程序已失效的僵尸条目。
    Broken,
    /// Windows 商店 / UWP / MSIX 应用。
    Store,
    /// 绿色便携软件（含未匹配主源的独立 Scoop / Chocolatey 包）。
    Portable,
}

/// 一个已安装程序条目。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledApp {
    /// 注册表子键名（MSI 程序通常是 `{GUID}`；UWP 为 `PackageFullName`）。
    pub key_name: String,
    /// 注册表作用域与架构视图。
    pub scope: Option<Scope>,
    /// 完整注册表路径（如 `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\...`）。
    pub registry_path: String,
    /// 注册表中的 `DisplayName`（可能为空；展示时可调用 [`Self::display_name`]）。
    pub name: String,
    /// 发布者（`Publisher`）。
    pub publisher: String,
    /// 版本号（`DisplayVersion`）。
    pub version: String,
    /// 安装日期（`YYYY-MM-DD`，未知为空）。
    pub install_date: String,
    /// `install_date` 是否由注册表键的最后写入时间推断而来。
    pub install_date_inferred: bool,
    /// 安装目录（`InstallLocation`）。
    pub install_location: String,
    /// 图标路径（`DisplayIcon` 或 UWP Logo 路径）。
    pub display_icon: String,
    /// 估算大小（来自 `EstimatedSize`，单位 KB；后续可后台精确计算）。
    pub size_kb: u64,
    /// 卸载命令行（`UninstallString`）。
    pub uninstall_string: String,
    /// 静默卸载命令行（`QuietUninstallString`）。
    pub quiet_uninstall_string: String,
    /// 修改/修复命令行（`ModifyPath`）。
    pub modify_path: String,
    /// 安装源路径（`InstallSource`）。
    pub install_source: String,
    /// 关于链接（`URLInfoAbout`）。
    pub url_info_about: String,
    /// 帮助链接（`HelpLink`）。
    pub help_link: String,
    /// 备注信息（`Comments`）。
    pub comments: String,
    /// 是否为 MSI 安装包（`WindowsInstaller == 1`）。
    pub is_msi: bool,
    /// 注册表或包属性标志位。
    pub flags: AppFlags,
    /// 程序的主要来源类型（主源为注册表或 UWP，独立包管理器为 Scoop / Chocolatey / Portable）。
    pub source_kind: SourceKind,
    /// 来源标签徽章集合（例如 `["winget"]`、`["scoop"]`、`["商店"]`）。
    pub source_badges: Vec<String>,
    /// 包管理器或商店包唯一标识符（如 UWP `PackageFullName`、Scoop 应用名、Winget Id、Choco Id）。
    pub package_id: String,
    /// 主程序数字签名验证状态。
    pub signature_status: SignatureStatus,
    /// 主程序数字签名签署者名称（可选，未校验或无签名时为空）。
    pub signature_signer: String,
    /// 最近使用日期（本地时区 `YYYY-MM-DD`，未知为空）。
    pub last_used_date: String,
    /// 最近使用时间（Unix 秒时间戳，供「半年未用」筛选）。
    pub last_used_timestamp: Option<u64>,
    /// 若存在 Install & Trace 安装追踪归档，记录对应的追踪 ID（未追踪时为空）。
    #[serde(default)]
    pub trace_id: String,
}

impl InstalledApp {
    /// 返回用于界面展示的名称：优先返回 `name`，若为空则回退到 `key_name`。
    pub fn display_name(&self) -> &str {
        if self.name.trim().is_empty() {
            &self.key_name
        } else {
            &self.name
        }
    }

    /// 判断是否提供了任意卸载命令（`UninstallString` 或 `QuietUninstallString`）。
    pub fn has_uninstall_command(&self) -> bool {
        !self.uninstall_string.trim().is_empty() || !self.quiet_uninstall_string.trim().is_empty()
    }

    /// 查询该软件是否已被 Install & Trace 安装追踪记录标记（供「已追踪」角标与筛选胶囊使用）。
    pub fn is_traced(&self) -> bool {
        self.flags.contains(AppFlags::TRACED_INSTALL) || !self.trace_id.trim().is_empty()
    }

    /// 标记或清除该软件的「已追踪」状态，并可选关联追踪记录 ID。
    pub fn set_traced(&mut self, traced: bool, trace_id: Option<&str>) {
        if traced {
            self.flags.insert(AppFlags::TRACED_INSTALL);
            if let Some(tid) = trace_id.map(str::trim).filter(|s| !s.is_empty()) {
                self.trace_id = tid.to_owned();
            }
        } else {
            self.flags.remove(AppFlags::TRACED_INSTALL);
            self.trace_id.clear();
        }
    }

    /// 判定当前条目的所属分类。
    ///
    /// 优先级（从高到低）：
    /// 1. `NO_DISPLAY_NAME`（或 `name` 为空）或 `UPDATE_OR_HOTFIX` → [`AppCategory::HiddenAndUpdates`]
    ///    （无名称占位键与系统更新/子补丁即使同时带有 `SYSTEM_COMPONENT` 或 `BROKEN_UNINSTALLER` 也归入隐藏与更新）；
    /// 2. `SYSTEM_COMPONENT` → [`AppCategory::SystemComponents`]
    ///    （包括系统签名的 UWP 包与 Win32 系统组件，即使缺少卸载命令或卸载器失效也保留在系统组件中）；
    /// 3. `source_kind == SourceKind::Uwp` → [`AppCategory::Store`]
    ///    （非系统签名的普通 Windows 商店 / UWP / MSIX 应用）；
    /// 4. `source_kind` 为 `Scoop` / `Chocolatey` / `Portable` → [`AppCategory::Portable`]
    ///    （独立绿色便携软件；若已归并到 Win32 注册表主源条目，则 `source_kind` 保持 `Registry` 仅附加徽章，保留原分类）；
    /// 5. `BROKEN_UNINSTALLER` → [`AppCategory::Broken`]
    ///    （非系统组件/更新的常规条目，存在卸载命令但主程序路径不存在）；
    /// 6. 无任何卸载命令（`uninstall_string` 与 `quiet_uninstall_string` 均为空）→ [`AppCategory::HiddenAndUpdates`]；
    /// 7. 其余正常可展示软件 → [`AppCategory::Apps`]。
    pub fn category(&self) -> AppCategory {
        if self
            .flags
            .intersects(AppFlags::NO_DISPLAY_NAME | AppFlags::UPDATE_OR_HOTFIX)
            || self.name.trim().is_empty()
        {
            return AppCategory::HiddenAndUpdates;
        }
        if self.flags.contains(AppFlags::SYSTEM_COMPONENT) {
            return AppCategory::SystemComponents;
        }
        match self.source_kind {
            SourceKind::Uwp => return AppCategory::Store,
            SourceKind::Scoop | SourceKind::Chocolatey | SourceKind::Portable => {
                return AppCategory::Portable;
            }
            SourceKind::Registry | SourceKind::Winget => {}
        }
        if self.flags.contains(AppFlags::BROKEN_UNINSTALLER) {
            return AppCategory::Broken;
        }
        if !self.has_uninstall_command() {
            return AppCategory::HiddenAndUpdates;
        }
        AppCategory::Apps
    }

    /// 人类可读的大小，例如 `12.3 MB`。
    pub fn size_display(&self) -> String {
        format_size_kb(self.size_kb)
    }
}

/// 将 KB 数值格式化为人类可读的体积字符串。
pub fn format_size_kb(kb: u64) -> String {
    if kb == 0 {
        return String::new();
    }
    let kb = kb as f64;
    if kb < 1024.0 {
        format!("{kb:.0} KB")
    } else if kb < 1024.0 * 1024.0 {
        format!("{:.1} MB", kb / 1024.0)
    } else {
        format!("{:.2} GB", kb / 1024.0 / 1024.0)
    }
}

/// 候选残留项目的资源类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LeftoverKind {
    /// 单个文件（如临时日志或独立配置文件）。
    File,
    /// 文件夹（如安装目录或 AppData 子目录）。
    Dir,
    /// 注册表键（包含其下子键与值）。
    RegKey,
    /// 单个注册表值（如 `Run` / `RunOnce` 自启动值）。
    RegValue,
    /// 快捷方式文件（`.lnk` 或 `.url`）。
    Shortcut,
    /// Windows 系统服务或内核/文件系统驱动服务。
    Service,
    /// Windows 任务计划程序任务。
    ScheduledTask,
    /// Windows Defender 防火墙规则。
    FirewallRule,
    /// 环境变量 `PATH` 中的单个目录段。
    EnvPathSegment,
    /// `SharedDLLs` 注册表引用计数减一（`> 1` 时仅减一不删值）。
    SharedDllDecrement,
    /// 文件关联与打开方式（`.ext` 引用、`ProgID`、`OpenWithProgids`、`RegisteredApplications`）。
    FileAssoc,
    /// Explorer 右键菜单项（静态 `shell` 或 `shellex\ContextMenuHandlers`）。
    ContextMenu,
    /// COM 注册对象（`CLSID` / `TypeLib` / `Interface`）。
    ComObject,
    /// Windows Installer (MSI) 元数据残留。
    MsiResidue,
    /// 系统缓存/兼容性痕迹（`MUICache` / `AppCompatFlags`）。
    MuiAndCompat,
}

impl LeftoverKind {
    /// 返回用于界面与日志展示的简体中文类型名称。
    pub fn label(self) -> &'static str {
        match self {
            LeftoverKind::File => "文件",
            LeftoverKind::Dir => "目录",
            LeftoverKind::RegKey => "注册表键",
            LeftoverKind::RegValue => "注册表值",
            LeftoverKind::Shortcut => "快捷方式",
            LeftoverKind::Service => "系统服务",
            LeftoverKind::ScheduledTask => "计划任务",
            LeftoverKind::FirewallRule => "防火墙规则",
            LeftoverKind::EnvPathSegment => "环境变量PATH",
            LeftoverKind::SharedDllDecrement => "共享DLL计数",
            LeftoverKind::FileAssoc => "文件关联",
            LeftoverKind::ContextMenu => "右键菜单",
            LeftoverKind::ComObject => "COM 组件",
            LeftoverKind::MsiResidue => "MSI 残留",
            LeftoverKind::MuiAndCompat => "MUI/兼容痕迹",
        }
    }

    /// 判断该类型是否以注册表键或值作为载体（用于体积显示省略等判断）。
    pub fn is_registry_backed(self) -> bool {
        matches!(
            self,
            LeftoverKind::RegKey
                | LeftoverKind::RegValue
                | LeftoverKind::SharedDllDecrement
                | LeftoverKind::FileAssoc
                | LeftoverKind::ContextMenu
                | LeftoverKind::ComObject
                | LeftoverKind::MsiResidue
                | LeftoverKind::MuiAndCompat
        )
    }
}

impl fmt::Display for LeftoverKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// 候选残留项目所在位置（文件系统路径、注册表键/值或系统级对象）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LeftoverLocation {
    /// 文件系统绝对路径。
    Path(PathBuf),
    /// 注册表键或具体值位置。
    Registry {
        /// 根键（`HKLM` 或 `HKCU`）。
        hive: RegistryHive,
        /// 注册表架构视图（64 位原生、32 位 WOW64 或默认视图）。
        view: RegistryView,
        /// 相对根键的子键路径（例如 `SOFTWARE\Vendor\App`）。
        key_path: String,
        /// 若为注册表值项则包含值名（空字符串表示默认 `(Default)` 值）；若为整个键则为 `None`。
        value_name: Option<String>,
    },
    /// Windows 系统服务或驱动服务。
    Service {
        /// 服务内部名（对应 `HKLM\SYSTEM\CurrentControlSet\Services\<name>`）。
        name: String,
        /// 服务显示名。
        display_name: String,
        /// Win32 `dwServiceType`（`1` = 内核驱动，`2` = 文件系统驱动）。
        service_type: u32,
        /// 是否为内核/文件系统驱动服务（`Type == 1 || Type == 2`）。
        is_driver: bool,
        /// 解析后的可执行文件、`.sys` 驱动或 `svchost` `ServiceDll` 路径。
        binary_path: String,
    },
    /// Windows 计划任务。
    ScheduledTask {
        /// 任务在任务计划程序中的完整路径（如 `\Vendor\Updater`）。
        task_path: String,
        /// 命中的 `Exec` 动作摘要（目标可执行文件路径）。
        action_summary: String,
    },
    /// Windows Defender 防火墙规则。
    FirewallRule {
        /// 防火墙规则名称（`INetFwRule::Name`）。
        name: String,
        /// 方向（`入站` / `出站`）。
        direction: String,
        /// 规则动作（`允许` / `阻止`）。
        action: String,
        /// 关联的应用程序路径（`INetFwRule::ApplicationName`）。
        application_name: String,
        /// 协议编号（如 `6 = TCP`、`17 = UDP`、`256 = ANY`），用于精确区分同应用同名的多条规则。
        #[serde(default)]
        protocol: Option<i32>,
    },
    /// 环境变量 `PATH` 中的单个目录段。
    EnvPathSegment {
        /// 所属注册表根键（`HKCU` 或 `HKLM`）。
        hive: RegistryHive,
        /// 环境变量注册表父键相对根键的路径。
        key_path: String,
        /// 注册表值名称（通常为 `Path`）。
        value_name: String,
        /// 原始未展开的分段文本。
        segment: String,
    },
    /// `SharedDLLs` 注册表引用计数条目（`> 1` 时仅安全减一，不删除值）。
    SharedDllRef {
        /// 根键。
        hive: RegistryHive,
        /// 注册表视图。
        view: RegistryView,
        /// `SharedDLLs` 键相对根键的路径。
        key_path: String,
        /// 值名（完整 DLL/文件绝对路径）。
        value_name: String,
        /// 扫描时观测到的引用计数（`DWORD`）。
        current_count: u32,
    },
}

impl LeftoverLocation {
    /// 返回便于打印、日志和界面展示的路径文本。
    pub fn display_path(&self) -> String {
        match self {
            LeftoverLocation::Path(path) => path.display().to_string(),
            LeftoverLocation::Registry {
                hive,
                view,
                key_path,
                value_name,
            } => format_registry_display_path(*hive, *view, key_path, value_name.as_deref()),
            LeftoverLocation::Service {
                name,
                display_name,
                is_driver,
                binary_path,
                ..
            } => {
                let prefix = if *is_driver {
                    "服务[内核驱动]"
                } else {
                    "服务"
                };
                let title = if display_name.trim().is_empty() || display_name == name {
                    name.clone()
                } else {
                    format!("{name} [{display_name}]")
                };
                if binary_path.trim().is_empty() {
                    format!("{prefix}: {title}")
                } else {
                    format!("{prefix}: {title} -> {binary_path}")
                }
            }
            LeftoverLocation::ScheduledTask {
                task_path,
                action_summary,
            } => {
                if action_summary.trim().is_empty() {
                    format!("计划任务: {task_path}")
                } else {
                    format!("计划任务: {task_path} -> {action_summary}")
                }
            }
            LeftoverLocation::FirewallRule {
                name,
                direction,
                action,
                application_name,
                ..
            } => {
                if application_name.trim().is_empty() {
                    format!("防火墙规则 ({direction}/{action}): {name}")
                } else {
                    format!("防火墙规则 ({direction}/{action}): {name} -> {application_name}")
                }
            }
            LeftoverLocation::EnvPathSegment {
                hive,
                key_path,
                value_name,
                segment,
            } => {
                let root = match hive {
                    RegistryHive::Hklm => "HKLM",
                    RegistryHive::Hkcu => "HKCU",
                };
                let clean_key = key_path.trim_matches('\\');
                format!(r"{root}\{clean_key} [{value_name}] -> {segment}")
            }
            LeftoverLocation::SharedDllRef {
                hive,
                view,
                key_path,
                value_name,
                current_count,
            } => {
                let base =
                    format_registry_display_path(*hive, *view, key_path, Some(value_name.as_str()));
                if *current_count > 1 {
                    format!("{base} (引用计数 {current_count} -> {})", current_count - 1)
                } else {
                    format!("{base} (引用计数 {current_count} -> 移除)")
                }
            }
        }
    }
}

fn format_registry_display_path(
    hive: RegistryHive,
    view: RegistryView,
    key_path: &str,
    value_name: Option<&str>,
) -> String {
    let clean_key = key_path.trim_matches('\\');
    let base = match (hive, view) {
        (RegistryHive::Hklm, RegistryView::Wow6432) => {
            if let Some(rest) = strip_prefix_ascii_ci(clean_key, "SOFTWARE\\") {
                let rest_lower = rest.to_ascii_lowercase();
                if rest_lower == "wow6432node" || rest_lower.starts_with("wow6432node\\") {
                    format!(r"HKLM\{clean_key}")
                } else {
                    format!(r"HKLM\SOFTWARE\WOW6432Node\{rest}")
                }
            } else if clean_key.eq_ignore_ascii_case("SOFTWARE") {
                r"HKLM\SOFTWARE\WOW6432Node".to_owned()
            } else if clean_key.is_empty() {
                "HKLM (32位视图)".to_owned()
            } else {
                format!(r"HKLM\{clean_key} (32位视图)")
            }
        }
        (RegistryHive::Hklm, _) => {
            if clean_key.is_empty() {
                "HKLM".to_owned()
            } else {
                format!(r"HKLM\{clean_key}")
            }
        }
        (RegistryHive::Hkcu, _) => {
            if clean_key.is_empty() {
                "HKCU".to_owned()
            } else {
                format!(r"HKCU\{clean_key}")
            }
        }
    };
    match value_name {
        Some("") => format!("{base} -> (默认)"),
        Some(name) => format!("{base} -> {name}"),
        None => base,
    }
}

impl fmt::Display for LeftoverLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.display_path())
    }
}

fn strip_prefix_ascii_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() < prefix.len() {
        return None;
    }
    let head = s.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

/// 命中候选残留项的判断依据（证据链）。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Evidence {
    /// 路径与注册表记录的 `InstallLocation` 完全一致。
    PathEqualsInstallLocation,
    /// 路径位于 `InstallLocation` 目录内部。
    PathUnderInstallLocation,
    /// 注册表值或配置内容引用了程序安装目录。
    ValueReferencesInstallDir {
        /// 引用安装目录的注册表值名称（默认值为空字符串）。
        value_name: String,
    },
    /// 目录、文件或注册表键名匹配程序名称衍生词。
    NameMatchesAppName {
        /// 命中的程序名关键词。
        matched_term: String,
    },
    /// 目录或注册表键名匹配发布者名称衍生词。
    NameMatchesPublisher {
        /// 命中的发布者关键词。
        matched_term: String,
    },
    /// 快捷方式的目标路径、工作目录或图标路径指向安装目录内。
    ShortcutTargetsInstallDir {
        /// 解析到的目标或关联路径。
        target: String,
    },
    /// 快捷方式指向的目标已不存在且路径/名称命中目标程序特征词。
    ShortcutBrokenTarget {
        /// 失效快捷方式指向的目标路径。
        target: String,
    },
    /// 目标软件自身的 `Uninstall\<key_name>` 注册表子键仍存在。
    UninstallKeySelf,
    /// 名称或路径命中软件主可执行文件名。
    ExecutableNameMatch {
        /// 命中的可执行文件名（如 `firefox.exe`）。
        exe_name: String,
    },
    /// Windows 服务的可执行文件或驱动路径指向目标安装目录。
    ServiceBinaryInInstallDir {
        /// 服务名。
        service_name: String,
        /// 解析出的主程序或驱动文件路径。
        binary_path: String,
        /// 是否为内核/文件系统驱动服务。
        is_driver: bool,
    },
    /// `svchost -k` 共享服务的 `Parameters\ServiceDll` 指向目标安装目录。
    ServiceDllInInstallDir {
        /// 服务名。
        service_name: String,
        /// `ServiceDll` 完整路径。
        dll_path: String,
    },
    /// 计划任务 `Exec` 动作（Path / Arguments / WorkingDirectory）指向目标安装目录。
    ScheduledTaskExecInInstallDir {
        /// 任务完整路径。
        task_path: String,
        /// 命中的执行路径或命令。
        exec_path: String,
    },
    /// 防火墙规则的 `ApplicationName` 指向目标安装目录。
    FirewallRuleInInstallDir {
        /// 规则名称。
        rule_name: String,
        /// 规则关联程序路径。
        app_path: String,
    },
    /// `PATH` 环境变量分段指向目标安装目录或已失效的程序目录。
    EnvPathPointsToInstallDir {
        /// 原始未展开的分段文本。
        segment: String,
        /// 展开后在磁盘上是否已不存在。
        missing_on_disk: bool,
    },
    /// 文件关联（`ProgID` / `OpenWithProgids` / `RegisteredApplications`）指向目标安装目录。
    FileAssocTargetsInstallDir {
        /// 关联的 `ProgID` 或应用注册名。
        prog_id: String,
        /// 命中的命令行或图标等明细。
        detail: String,
    },
    /// Explorer 右键菜单项（`shell` 或 `ContextMenuHandlers`）指向目标安装目录。
    ContextMenuTargetsInstallDir {
        /// 菜单项或处理器名。
        handler_name: String,
        /// 指向的程序或 COM DLL 路径。
        target: String,
    },
    /// COM 对象（`InprocServer32` / `LocalServer32` / `TypeLib` / `Interface`）归属目标安装目录。
    ComServerInInstallDir {
        /// COM 节点类型（如 `InprocServer32` / `LocalServer32` / `TypeLib` / `ProxyStubClsid32`）。
        server_type: String,
        /// 模块路径或关联 CLSID/TypeLib。
        server_path: String,
        /// 模块文件在磁盘上是否已不存在。
        missing_on_disk: bool,
    },
    /// Windows Installer (MSI) 产品元数据在卸载后仍残留。
    MsiProductResidue {
        /// 标准 `{GUID}`。
        product_guid: String,
        /// 32 字符压缩 Packed GUID。
        packed_guid: String,
    },
    /// `SharedDLLs` 注册表共享计数项。
    SharedDllReference {
        /// DLL 路径。
        dll_path: String,
        /// 当前引用计数值。
        ref_count: u32,
        /// 文件在磁盘上是否已不存在。
        missing_on_disk: bool,
    },
    /// `MUICache` 或 `AppCompatFlags` 缓存记录了安装目录内的可执行文件。
    MuiOrCompatReferencesInstallDir {
        /// 痕迹来源（如 `MUICache` / `AppCompatFlags`）。
        source: String,
        /// 命中的可执行文件路径。
        exe_path: String,
    },
    /// 安装追踪日志（Install & Trace）记录到该资源在安装期间被新建。
    TracedInstall {
        /// 追踪记录 ID（通常为关联软件注册表路径或安全化追踪标识）。
        trace_id: String,
        /// 追踪记录简要说明（例如 `"安装追踪新建文件"`）。
        summary: String,
    },
}

impl Evidence {
    /// 返回面向用户展示的简体中文简短证据说明。
    pub fn description(&self) -> String {
        match self {
            Evidence::PathEqualsInstallLocation => "与程序安装目录完全一致".to_owned(),
            Evidence::PathUnderInstallLocation => "位于程序安装目录内部".to_owned(),
            Evidence::ValueReferencesInstallDir { value_name } => {
                if value_name.is_empty() {
                    "默认值引用了程序安装目录".to_owned()
                } else {
                    format!("值 \"{value_name}\" 引用了程序安装目录")
                }
            }
            Evidence::NameMatchesAppName { matched_term } => {
                format!("名称匹配软件关键词 \"{matched_term}\"")
            }
            Evidence::NameMatchesPublisher { matched_term } => {
                format!("名称匹配发布者 \"{matched_term}\"")
            }
            Evidence::ShortcutTargetsInstallDir { target } => {
                format!("快捷方式指向安装目录（{target}）")
            }
            Evidence::ShortcutBrokenTarget { target } => {
                format!("快捷方式指向已失效目标（{target}）")
            }
            Evidence::UninstallKeySelf => "软件自身的 Uninstall 注册表键仍存在".to_owned(),
            Evidence::ExecutableNameMatch { exe_name } => {
                format!("关联主程序可执行文件 \"{exe_name}\"")
            }
            Evidence::ServiceBinaryInInstallDir {
                service_name,
                binary_path,
                is_driver,
            } => {
                if *is_driver {
                    format!(
                        "【高风险】内核/文件系统驱动服务 \"{service_name}\" 指向安装目录（{binary_path}）"
                    )
                } else {
                    format!("系统服务 \"{service_name}\" 指向安装目录（{binary_path}）")
                }
            }
            Evidence::ServiceDllInInstallDir {
                service_name,
                dll_path,
            } => {
                format!("svchost 服务 \"{service_name}\" 的 ServiceDll 指向安装目录（{dll_path}）")
            }
            Evidence::ScheduledTaskExecInInstallDir {
                task_path,
                exec_path,
            } => format!("计划任务 \"{task_path}\" 执行目标指向安装目录（{exec_path}）"),
            Evidence::FirewallRuleInInstallDir {
                rule_name,
                app_path,
            } => format!("防火墙规则 \"{rule_name}\" 关联程序指向安装目录（{app_path}）"),
            Evidence::EnvPathPointsToInstallDir {
                segment,
                missing_on_disk,
            } => {
                if *missing_on_disk {
                    format!("环境变量 PATH 段 \"{segment}\" 指向已不存在的程序目录")
                } else {
                    format!("环境变量 PATH 段 \"{segment}\" 指向程序安装目录")
                }
            }
            Evidence::FileAssocTargetsInstallDir { prog_id, detail } => {
                format!("文件关联 \"{prog_id}\" 指向安装目录（{detail}）")
            }
            Evidence::ContextMenuTargetsInstallDir {
                handler_name,
                target,
            } => format!("右键菜单项 \"{handler_name}\" 指向安装目录（{target}）"),
            Evidence::ComServerInInstallDir {
                server_type,
                server_path,
                missing_on_disk,
            } => {
                let miss = if *missing_on_disk {
                    "，文件已缺失"
                } else {
                    ""
                };
                format!("COM {server_type} 指向安装目录（{server_path}{miss}）")
            }
            Evidence::MsiProductResidue {
                product_guid,
                packed_guid,
            } => {
                format!("MSI 产品 {product_guid}（Packed: {packed_guid}）卸载后仍残留注册表元数据")
            }
            Evidence::SharedDllReference {
                dll_path,
                ref_count,
                missing_on_disk,
            } => {
                if *ref_count > 1 {
                    format!(
                        "SharedDLLs \"{dll_path}\" 当前引用计数={ref_count}，将安全减一（不删除）"
                    )
                } else if *missing_on_disk {
                    format!("SharedDLLs \"{dll_path}\" 引用计数={ref_count} 且文件已不存在")
                } else {
                    format!("SharedDLLs \"{dll_path}\" 引用计数={ref_count} 且位于独占目录")
                }
            }
            Evidence::MuiOrCompatReferencesInstallDir { source, exe_path } => {
                format!("{source} 缓存记录了程序可执行文件 \"{exe_path}\"")
            }
            Evidence::TracedInstall { trace_id, summary } => {
                if summary.trim().is_empty() {
                    format!("安装追踪日志 ({trace_id}) 记录为安装期新建")
                } else {
                    format!("安装追踪日志 ({trace_id})：{summary}")
                }
            }
        }
    }
}

impl fmt::Display for Evidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.description())
    }
}

/// 残留项目的证据置信度等级（由后续安全分类器计算，扫描阶段默认为 [`Confidence::Unknown`]）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum Confidence {
    /// 尚未经安全分类器评估。
    #[default]
    Unknown,
    /// 高置信度（如明确路径指向安装目录、自有 Uninstall 键等）。
    High,
    /// 中置信度（名称精确匹配但缺少绝对路径引用证据）。
    Medium,
    /// 低置信度（弱关键词或宽泛名称命中）。
    Low,
}

/// 残留项目的数据性质分类（用于将程序垃圾与用户个人数据强制隔离）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum DataNature {
    /// 尚未经安全分类器分类。
    #[default]
    Unknown,
    /// 程序本体、缓存、日志与配置残留。
    ProgramResidue,
    /// 用户存档、聊天记录、工程文件或浏览器配置等个人数据。
    PersonalData,
}

/// 一条候选残留项目及其大小与证据链。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeftoverItem {
    /// 稳定唯一标识（基于类型与规范化位置生成）。
    pub id: String,
    /// 资源类型（文件、目录、注册表键、注册表值、快捷方式及各类系统级对象）。
    pub kind: LeftoverKind,
    /// 资源所在位置。
    pub location: LeftoverLocation,
    /// 占用字节数（注册表项与系统级对象默认为 `0`）。
    pub size_bytes: u64,
    /// 触发该候选项的证据链。
    pub evidence: Vec<Evidence>,
    /// 证据置信度（P1-3 扫描阶段默认填 [`Confidence::Unknown`]）。
    pub confidence: Confidence,
    /// 数据性质（P1-3 扫描阶段默认填 [`DataNature::Unknown`]）。
    pub data_nature: DataNature,
}

impl LeftoverItem {
    /// 判断该条目是否为高风险内核或文件系统驱动服务。
    pub fn is_driver_service(&self) -> bool {
        matches!(
            &self.location,
            LeftoverLocation::Service {
                is_driver: true,
                ..
            }
        )
    }

    /// 返回面向界面展示的细化类型标签（内核驱动服务额外区分显示为「内核驱动服务」）。
    pub fn effective_kind_label(&self) -> &'static str {
        if self.is_driver_service() {
            "内核驱动服务"
        } else {
            self.kind.label()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_app() -> InstalledApp {
        InstalledApp {
            key_name: "DemoApp".into(),
            scope: Some(Scope::MachineX64),
            registry_path: Scope::MachineX64.registry_path("DemoApp"),
            name: "Demo App".into(),
            uninstall_string: r"C:\Demo\uninstall.exe".into(),
            ..Default::default()
        }
    }

    #[test]
    fn size_format() {
        assert_eq!(format_size_kb(0), "");
        assert_eq!(format_size_kb(512), "512 KB");
        assert_eq!(format_size_kb(2048), "2.0 MB");
        assert_eq!(format_size_kb(3 * 1024 * 1024), "3.00 GB");
    }

    #[test]
    fn registry_path_by_scope() {
        assert_eq!(
            Scope::MachineX64.registry_path("Git_is1"),
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Git_is1"
        );
        assert_eq!(
            Scope::MachineX86.registry_path("Steam"),
            r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Steam"
        );
        assert_eq!(
            Scope::User.registry_path("Rustup"),
            r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Rustup"
        );
    }

    #[test]
    fn category_classification_and_priorities() {
        // 1. 正常应用
        let normal = base_app();
        assert_eq!(normal.category(), AppCategory::Apps);

        // 带 NoRemove=1 但存在有效卸载命令（例如 Microsoft Edge），仍属于 Apps
        let mut no_remove_with_cmd = base_app();
        no_remove_with_cmd.flags |= AppFlags::NO_REMOVE;
        assert_eq!(no_remove_with_cmd.category(), AppCategory::Apps);

        // 仅有 QuietUninstallString 也属于 Apps
        let mut quiet_only = base_app();
        quiet_only.uninstall_string.clear();
        quiet_only.quiet_uninstall_string = r"C:\Demo\uninst.exe /S".into();
        assert_eq!(quiet_only.category(), AppCategory::Apps);

        // 2. 系统组件
        let mut sys = base_app();
        sys.flags |= AppFlags::SYSTEM_COMPONENT;
        assert_eq!(sys.category(), AppCategory::SystemComponents);

        // 系统组件即使无卸载命令或带 BROKEN_UNINSTALLER 仍归为 SystemComponents
        let mut sys_no_cmd = base_app();
        sys_no_cmd.uninstall_string.clear();
        sys_no_cmd.flags |= AppFlags::SYSTEM_COMPONENT | AppFlags::NO_REMOVE;
        assert_eq!(sys_no_cmd.category(), AppCategory::SystemComponents);

        let mut sys_broken = base_app();
        sys_broken.flags |= AppFlags::SYSTEM_COMPONENT | AppFlags::BROKEN_UNINSTALLER;
        assert_eq!(sys_broken.category(), AppCategory::SystemComponents);

        // 3. 优先级：NO_DISPLAY_NAME / UPDATE_OR_HOTFIX 高于 SYSTEM_COMPONENT 与 BROKEN_UNINSTALLER
        let mut sys_nameless = base_app();
        sys_nameless.name.clear();
        sys_nameless.flags |= AppFlags::SYSTEM_COMPONENT | AppFlags::NO_DISPLAY_NAME;
        assert_eq!(sys_nameless.category(), AppCategory::HiddenAndUpdates);
        assert_eq!(sys_nameless.display_name(), "DemoApp");

        let mut sys_update = base_app();
        sys_update.flags |= AppFlags::SYSTEM_COMPONENT | AppFlags::UPDATE_OR_HOTFIX;
        assert_eq!(sys_update.category(), AppCategory::HiddenAndUpdates);

        let mut broken_update = base_app();
        broken_update.flags |= AppFlags::UPDATE_OR_HOTFIX | AppFlags::BROKEN_UNINSTALLER;
        assert_eq!(broken_update.category(), AppCategory::HiddenAndUpdates);

        // 4. 无卸载命令的普通隐藏条目 -> HiddenAndUpdates
        let mut no_cmd = base_app();
        no_cmd.uninstall_string.clear();
        no_cmd.flags |= AppFlags::NO_REMOVE;
        assert_eq!(no_cmd.category(), AppCategory::HiddenAndUpdates);

        // 5. 失效条目（非系统组件、非更新、具名、有卸载命令但失效）-> Broken
        let mut broken = base_app();
        broken.flags |= AppFlags::BROKEN_UNINSTALLER;
        assert_eq!(broken.category(), AppCategory::Broken);

        // 6. 普通 UWP/商店应用 -> Store；系统签名 UWP -> SystemComponents
        let uwp_store = InstalledApp {
            key_name: "Contoso.App_1.0.0.0_x64__8wekyb3d8bbwe".into(),
            name: "Contoso Store App".into(),
            source_kind: SourceKind::Uwp,
            package_id: "Contoso.App_1.0.0.0_x64__8wekyb3d8bbwe".into(),
            source_badges: vec!["商店".into()],
            ..Default::default()
        };
        assert_eq!(uwp_store.category(), AppCategory::Store);

        let uwp_system = InstalledApp {
            flags: AppFlags::SYSTEM_COMPONENT | AppFlags::NO_REMOVE,
            ..uwp_store.clone()
        };
        assert_eq!(uwp_system.category(), AppCategory::SystemComponents);

        // 7. 独立 Scoop / Chocolatey / Portable -> Portable；归并到主源 Registry 的保持原分类
        let scoop_app = InstalledApp {
            key_name: "scoop:ripgrep".into(),
            name: "ripgrep".into(),
            source_kind: SourceKind::Scoop,
            package_id: "ripgrep".into(),
            source_badges: vec!["scoop".into()],
            ..Default::default()
        };
        assert_eq!(scoop_app.category(), AppCategory::Portable);

        let choco_app = InstalledApp {
            key_name: "choco:7zip.portable".into(),
            name: "7-Zip Portable".into(),
            source_kind: SourceKind::Chocolatey,
            package_id: "7zip.portable".into(),
            source_badges: vec!["choco".into()],
            ..Default::default()
        };
        assert_eq!(choco_app.category(), AppCategory::Portable);

        let merged_registry_app = InstalledApp {
            source_badges: vec!["winget".into(), "scoop".into()],
            package_id: "Demo.App".into(),
            ..base_app()
        };
        assert_eq!(merged_registry_app.category(), AppCategory::Apps);
    }

    #[test]
    fn leftover_location_display_and_evidence_description() {
        let fs_loc = LeftoverLocation::Path(PathBuf::from(r"C:\Program Files\DemoApp"));
        assert_eq!(fs_loc.display_path(), r"C:\Program Files\DemoApp");

        let wow_key = LeftoverLocation::Registry {
            hive: RegistryHive::Hklm,
            view: RegistryView::Wow6432,
            key_path: r"SOFTWARE\DemoVendor\DemoApp".to_owned(),
            value_name: None,
        };
        assert_eq!(
            wow_key.display_path(),
            r"HKLM\SOFTWARE\WOW6432Node\DemoVendor\DemoApp"
        );

        let run_val = LeftoverLocation::Registry {
            hive: RegistryHive::Hkcu,
            view: RegistryView::Default,
            key_path: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run".to_owned(),
            value_name: Some("DemoApp".to_owned()),
        };
        assert_eq!(
            run_val.display_path(),
            r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run -> DemoApp"
        );

        let default_val = LeftoverLocation::Registry {
            hive: RegistryHive::Hklm,
            view: RegistryView::Native64,
            key_path: r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\demo.exe".to_owned(),
            value_name: Some(String::new()),
        };
        assert_eq!(
            default_val.display_path(),
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\demo.exe -> (默认)"
        );

        assert_eq!(LeftoverKind::Shortcut.label(), "快捷方式");
        assert!(!Evidence::PathEqualsInstallLocation.description().is_empty());
        assert!(
            Evidence::ValueReferencesInstallDir {
                value_name: "InstallPath".into()
            }
            .description()
            .contains("InstallPath")
        );
        assert!(
            Evidence::UninstallKeySelf
                .description()
                .contains("Uninstall")
        );

        let traced_ev = Evidence::TracedInstall {
            trace_id: "tr_demo_1".to_owned(),
            summary: "2026-12-04T05:00:00Z 安装期新建文件".to_owned(),
        };
        assert!(traced_ev.description().contains("tr_demo_1"));
        assert!(traced_ev.description().contains("安装期新建文件"));

        let mut app = base_app();
        assert!(!app.is_traced());
        app.set_traced(true, Some("tr_demo_1"));
        assert!(app.is_traced());
        assert!(app.flags.contains(AppFlags::TRACED_INSTALL));
        assert_eq!(app.trace_id, "tr_demo_1");
        app.set_traced(false, None);
        assert!(!app.is_traced());
        assert!(app.trace_id.is_empty());
    }
}
