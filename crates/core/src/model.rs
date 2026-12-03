use std::fmt;

/// 程序来自哪个注册表位置。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Scope {
    /// HKLM，64 位视图
    MachineX64,
    /// HKLM，32 位视图（WOW6432Node）
    MachineX86,
    /// HKCU，仅当前用户
    User,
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

/// 一个已安装程序。
#[derive(Debug, Clone, Default)]
pub struct InstalledApp {
    /// 注册表子键名（MSI 程序通常是 `{GUID}`）
    pub key_name: String,
    pub scope: Option<Scope>,
    pub name: String,
    pub publisher: String,
    pub version: String,
    /// `YYYY-MM-DD`，未知为空
    pub install_date: String,
    pub install_location: String,
    pub display_icon: String,
    /// 来自 `EstimatedSize`，单位 KB（不一定准，后续可以后台精确计算）
    pub size_kb: u64,
    pub uninstall_string: String,
    pub quiet_uninstall_string: String,
    pub is_msi: bool,
}

impl InstalledApp {
    /// 人类可读的大小，例如 `12.3 MB`。
    pub fn size_display(&self) -> String {
        format_size_kb(self.size_kb)
    }
}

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

    #[test]
    fn size_format() {
        assert_eq!(format_size_kb(0), "");
        assert_eq!(format_size_kb(512), "512 KB");
        assert_eq!(format_size_kb(2048), "2.0 MB");
        assert_eq!(format_size_kb(3 * 1024 * 1024), "3.00 GB");
    }
}
