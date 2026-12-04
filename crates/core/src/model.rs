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
}

/// 一个已安装程序条目。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledApp {
    /// 注册表子键名（MSI 程序通常是 `{GUID}`）。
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
    /// 图标路径（`DisplayIcon`）。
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
    /// 注册表属性标志位。
    pub flags: AppFlags,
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

    /// 判定当前条目的所属分类。
    ///
    /// 优先级（从高到低）：
    /// 1. `NO_DISPLAY_NAME`（或 `name` 为空）或 `UPDATE_OR_HOTFIX` → [`AppCategory::HiddenAndUpdates`]
    ///    （无名称占位键与系统更新/子补丁即使同时带有 `SYSTEM_COMPONENT` 或 `BROKEN_UNINSTALLER` 也归入隐藏与更新）；
    /// 2. `SYSTEM_COMPONENT` → [`AppCategory::SystemComponents`]
    ///    （具名系统组件即使缺少卸载命令或卸载器失效也保留在系统组件中，避免误归为普通失效软件）；
    /// 3. `BROKEN_UNINSTALLER` → [`AppCategory::Broken`]
    ///    （非系统组件/更新的常规条目，存在卸载命令但主程序路径不存在）；
    /// 4. 无任何卸载命令（`uninstall_string` 与 `quiet_uninstall_string` 均为空）→ [`AppCategory::HiddenAndUpdates`]
    ///    （注：若设置了 `NoRemove = 1` 但仍提供了有效 `UninstallString`，例如 Microsoft Edge，仍归为 [`AppCategory::Apps`]，与原有行为一致）；
    /// 5. 其余正常可展示软件 → [`AppCategory::Apps`]。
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
        }
    }
}

impl fmt::Display for LeftoverKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// 候选残留项目所在位置（文件系统路径或注册表键/值）。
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
            } => {
                let clean_key = key_path.trim_matches('\\');
                let base = match (hive, view) {
                    (RegistryHive::Hklm, RegistryView::Wow6432) => {
                        if let Some(rest) = strip_prefix_ascii_ci(clean_key, "SOFTWARE\\") {
                            let rest_lower = rest.to_ascii_lowercase();
                            if rest_lower == "wow6432node"
                                || rest_lower.starts_with("wow6432node\\")
                            {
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
                    Some(name) if name.is_empty() => format!("{base} -> (默认)"),
                    Some(name) => format!("{base} -> {name}"),
                    None => base,
                }
            }
        }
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
    /// 资源类型（文件、目录、注册表键、注册表值、快捷方式）。
    pub kind: LeftoverKind,
    /// 资源所在位置。
    pub location: LeftoverLocation,
    /// 占用字节数（注册表项默认为 `0`）。
    pub size_bytes: u64,
    /// 触发该候选项的证据链。
    pub evidence: Vec<Evidence>,
    /// 证据置信度（P1-3 扫描阶段默认填 [`Confidence::Unknown`]）。
    pub confidence: Confidence,
    /// 数据性质（P1-3 扫描阶段默认填 [`DataNature::Unknown`]）。
    pub data_nature: DataNature,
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
    }
}
