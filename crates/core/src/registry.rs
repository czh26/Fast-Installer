//! 从注册表枚举已安装程序。
//!
//! 数据来源（与"控制面板 → 程序和功能"一致）：
//! - `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`（64 位视图）
//! - 同上路径的 32 位视图（即 WOW6432Node）
//! - `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
//!
//! 性能要点：
//! - 先快速列出所有子键名，再用 rayon **并行**打开每个子键读取值；
//! - 绝不使用 WMI `Win32_Product`（极慢，且会触发 MSI 自修复）。

use std::collections::HashSet;
use std::time::{Duration, Instant};

use rayon::prelude::*;
use windows_registry::{CURRENT_USER, Key, LOCAL_MACHINE, Result};

use crate::model::{InstalledApp, Scope};

const UNINSTALL_PATH: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

const ALL_SCOPES: [Scope; 3] = [Scope::MachineX64, Scope::MachineX86, Scope::User];

/// 扫描结果。
pub struct ScanResult {
    pub apps: Vec<InstalledApp>,
    pub elapsed: Duration,
}

/// 枚举所有已安装程序（已过滤系统组件、补丁，已去重，按名称排序）。
pub fn scan_installed_apps() -> ScanResult {
    let start = Instant::now();

    // 1) 列出所有 (scope, 子键名)。这一步很快，只是枚举键名。
    let entries: Vec<(Scope, String)> = ALL_SCOPES
        .iter()
        .flat_map(|&scope| {
            open_uninstall_root(scope)
                .and_then(|root| Ok(root.keys()?.collect::<Vec<_>>()))
                .unwrap_or_default()
                .into_iter()
                .map(move |name| (scope, name))
        })
        .collect();

    // 2) 并行读取每个子键的详细信息。
    //    注意：windows_registry::Key 不是 Sync，所以每个任务自己从根键（常量）重新打开，
    //    闭包里只捕获 String，天然线程安全。
    let mut apps: Vec<InstalledApp> = entries
        .into_par_iter()
        .filter_map(|(scope, key_name)| read_app(scope, key_name))
        .collect();

    // 3) 去重：同一程序可能同时出现在多个位置。
    let mut seen = HashSet::new();
    apps.retain(|a| seen.insert((a.name.to_lowercase(), a.version.clone())));

    apps.sort_unstable_by_key(|a| a.name.to_lowercase());

    ScanResult {
        apps,
        elapsed: start.elapsed(),
    }
}

fn open_uninstall_root(scope: Scope) -> Result<Key> {
    open_in_scope(scope, UNINSTALL_PATH)
}

fn open_in_scope(scope: Scope, path: &str) -> Result<Key> {
    match scope {
        Scope::MachineX64 => LOCAL_MACHINE.options().read().wow64_64().open(path),
        Scope::MachineX86 => LOCAL_MACHINE.options().read().wow64_32().open(path),
        Scope::User => CURRENT_USER.options().read().open(path),
    }
}

fn read_app(scope: Scope, key_name: String) -> Option<InstalledApp> {
    let key = open_in_scope(scope, &format!(r"{UNINSTALL_PATH}\{key_name}")).ok()?;

    let s = |name: &str| key.get_string(name).map(|v| v.trim().to_owned()).unwrap_or_default();
    let n = |name: &str| key.get_u32(name).ok();

    let name = s("DisplayName");
    if name.is_empty() {
        return None;
    }
    // 过滤：系统组件 / 补丁 / 子组件（与"程序和功能"的行为一致）
    if n("SystemComponent") == Some(1) {
        return None;
    }
    if !s("ParentKeyName").is_empty() {
        return None;
    }
    let release_type = s("ReleaseType");
    if matches!(
        release_type.as_str(),
        "Update" | "Hotfix" | "Security Update" | "Update Rollup"
    ) {
        return None;
    }

    let uninstall_string = s("UninstallString");
    let quiet_uninstall_string = s("QuietUninstallString");
    if uninstall_string.is_empty() && quiet_uninstall_string.is_empty() {
        return None;
    }

    Some(InstalledApp {
        is_msi: n("WindowsInstaller") == Some(1),
        scope: Some(scope),
        name,
        publisher: s("Publisher"),
        version: s("DisplayVersion"),
        install_date: format_install_date(&s("InstallDate")),
        install_location: s("InstallLocation"),
        display_icon: s("DisplayIcon"),
        size_kb: n("EstimatedSize").unwrap_or(0) as u64,
        uninstall_string,
        quiet_uninstall_string,
        key_name,
    })
}

/// 注册表里的 InstallDate 通常是 `YYYYMMDD`，转成 `YYYY-MM-DD`。
fn format_install_date(raw: &str) -> String {
    if raw.len() == 8 && raw.bytes().all(|b| b.is_ascii_digit()) {
        format!("{}-{}-{}", &raw[0..4], &raw[4..6], &raw[6..8])
    } else {
        String::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn date_format() {
        assert_eq!(format_install_date("20240115"), "2024-01-15");
        assert_eq!(format_install_date("2024/1/15"), "");
        assert_eq!(format_install_date(""), "");
    }

    #[test]
    fn scan_runs() {
        let r = scan_installed_apps();
        println!("扫描到 {} 个程序，用时 {:?}", r.apps.len(), r.elapsed);
        assert!(!r.apps.is_empty(), "这台机器上至少应该有一个已安装程序");
    }
}
