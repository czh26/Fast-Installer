//! 核心数据模型定义。

use std::fmt;

use bitflags::bitflags;
use serde::{Deserialize, Serialize};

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
}
