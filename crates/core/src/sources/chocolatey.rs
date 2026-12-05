//! Chocolatey 包管理器数据源（只读扫描 `%ChocolateyInstall%\lib\*` 中的 `.nuspec` 清单）。

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, UNIX_EPOCH};

use windows::Win32::Foundation::FILETIME;

use crate::model::{InstalledApp, Scope, SourceKind};
use crate::registry::filetime_to_local_date;

/// Chocolatey 扫描结果。
#[derive(Debug, Clone)]
pub struct ChocolateyScanResult {
    /// 扫描到的 Chocolatey 包条目列表。
    pub apps: Vec<InstalledApp>,
    /// 扫描耗时。
    pub elapsed: Duration,
}

/// 解析 Chocolatey `lib` 根目录路径（优先 `%ChocolateyInstall%\lib`，默认 `C:\ProgramData\chocolatey\lib`）。
pub fn default_chocolatey_lib_dir() -> PathBuf {
    if let Some(root) = std::env::var_os("ChocolateyInstall").filter(|v| !v.is_empty()) {
        return PathBuf::from(root).join("lib");
    }
    PathBuf::from(r"C:\ProgramData\chocolatey\lib")
}

/// 扫描当前主机默认 Chocolatey `lib` 目录下的所有安装包。
pub fn scan_chocolatey_apps() -> ChocolateyScanResult {
    let lib_dir = default_chocolatey_lib_dir();
    scan_chocolatey_apps_in_dir(&lib_dir)
}

/// 扫描指定 Chocolatey `lib` 目录下的 `.nuspec` 包清单（便于单元测试隔离）。
pub fn scan_chocolatey_apps_in_dir(lib_dir: &Path) -> ChocolateyScanResult {
    let start = Instant::now();
    let mut apps = Vec::new();
    let mut seen = HashSet::new();

    if !lib_dir.is_dir() {
        return ChocolateyScanResult {
            apps,
            elapsed: start.elapsed(),
        };
    }

    let Ok(entries) = fs::read_dir(lib_dir) else {
        return ChocolateyScanResult {
            apps,
            elapsed: start.elapsed(),
        };
    };

    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_dir() {
            continue;
        }
        let pkg_dir = entry.path();
        let Some(dir_name) = pkg_dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if dir_name.starts_with('.') || dir_name.eq_ignore_ascii_case("chocolatey") {
            continue;
        }

        let Some(nuspec_path) = find_nuspec_in_dir(&pkg_dir, dir_name) else {
            continue;
        };
        let Ok(xml) = fs::read_to_string(&nuspec_path) else {
            continue;
        };
        let Some(mut app) = parse_nuspec_xml(&xml, &pkg_dir) else {
            continue;
        };

        if app.install_date.is_empty()
            && let Some(inferred) = infer_file_mtime_date(&nuspec_path)
        {
            app.install_date = inferred;
            app.install_date_inferred = true;
        }

        if seen.insert(app.package_id.to_lowercase()) {
            apps.push(app);
        }
    }

    apps.sort_unstable_by_key(|a| a.display_name().to_lowercase());
    ChocolateyScanResult {
        apps,
        elapsed: start.elapsed(),
    }
}

fn find_nuspec_in_dir(pkg_dir: &Path, dir_name: &str) -> Option<PathBuf> {
    let direct = pkg_dir.join(format!("{dir_name}.nuspec"));
    if direct.is_file() {
        return Some(direct);
    }
    let entries = fs::read_dir(pkg_dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("nuspec"))
        {
            return Some(path);
        }
    }
    None
}

/// 严格校验 Chocolatey 包 ID 字符集（仅允许 `[A-Za-z0-9][A-Za-z0-9._+-]*`），彻底阻断命令注入。
pub fn is_valid_chocolatey_package_id(id: &str) -> bool {
    let trimmed = id.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return false;
    }
    let mut chars = trimmed.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
}

fn resolve_choco_exe() -> String {
    if let Some(choco_root) = std::env::var_os("ChocolateyInstall") {
        let candidate = PathBuf::from(choco_root).join("bin").join("choco.exe");
        if candidate.is_file() {
            return format!("\"{}\"", candidate.display());
        }
    }
    "choco.exe".to_owned()
}

/// 解析 Chocolatey `.nuspec` XML 文本为 [`InstalledApp`]。
pub fn parse_nuspec_xml(xml: &str, pkg_dir: &Path) -> Option<InstalledApp> {
    let doc = roxmltree::Document::parse(xml).ok()?;
    let metadata = doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "metadata")?;

    let mut id = String::new();
    let mut version = String::new();
    let mut title = String::new();
    let mut authors = String::new();
    let mut description = String::new();
    let mut project_url = String::new();

    for child in metadata.children().filter(|c| c.is_element()) {
        let text = child.text().map(str::trim).unwrap_or_default();
        if text.is_empty() {
            continue;
        }
        match child.tag_name().name() {
            "id" => id = text.to_owned(),
            "version" => version = text.to_owned(),
            "title" => title = text.to_owned(),
            "authors" => authors = text.to_owned(),
            "description" => description = text.to_owned(),
            "projectUrl" => project_url = text.to_owned(),
            _ => {}
        }
    }

    if !is_valid_chocolatey_package_id(&id) {
        return None;
    }

    let display_name = if title.is_empty() { id.clone() } else { title };
    let tools_dir = pkg_dir.join("tools");
    let install_location = if tools_dir.is_dir() {
        tools_dir
    } else {
        pkg_dir.to_path_buf()
    };
    let choco_exe = resolve_choco_exe();

    Some(InstalledApp {
        key_name: format!("choco:{id}"),
        scope: Some(Scope::MachineX64),
        registry_path: String::new(),
        name: display_name,
        publisher: authors,
        version,
        install_location: install_location.display().to_string(),
        uninstall_string: format!("{choco_exe} uninstall {id} -y"),
        url_info_about: project_url,
        comments: description,
        source_kind: SourceKind::Chocolatey,
        source_badges: vec!["choco".to_owned()],
        package_id: id,
        ..Default::default()
    })
}

fn infer_file_mtime_date(path: &Path) -> Option<String> {
    let secs = fs::metadata(path)
        .ok()?
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_secs();
    let ticks = (secs + 11_644_473_600) * 10_000_000;
    let ft = FILETIME {
        dwLowDateTime: (ticks & 0xFFFF_FFFF) as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    filetime_to_local_date(ft).ok()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;
    use crate::model::AppCategory;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let unique = format!(
                "fu_p2_4_choco_{tag}_{}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0),
                TEST_SEQ.fetch_add(1, Ordering::Relaxed)
            );
            let path = std::env::temp_dir().join(unique);
            fs::create_dir_all(&path).expect("创建 Chocolatey 测试目录失败");
            Self { path }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn parse_nuspec_and_scan_temp_lib_dir() {
        let dir = TempDirGuard::new("nuspec");
        let pkg_dir = dir.path.join("7zip.portable");
        let tools_dir = pkg_dir.join("tools");
        fs::create_dir_all(&tools_dir).unwrap();

        let nuspec = r#"<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2015/06/nuspec.xsd">
  <metadata>
    <id>7zip.portable</id>
    <version>24.8.0</version>
    <title>7-Zip (Portable)</title>
    <authors>Igor Pavlov</authors>
    <projectUrl>https://www.7-zip.org/</projectUrl>
    <description>A file archiver with a high compression ratio.</description>
  </metadata>
</package>"#;
        fs::write(pkg_dir.join("7zip.portable.nuspec"), nuspec).unwrap();

        // chocolatey 自身包应当被忽略
        let self_dir = dir.path.join("chocolatey");
        fs::create_dir_all(&self_dir).unwrap();
        fs::write(
            self_dir.join("chocolatey.nuspec"),
            "<package><metadata><id>chocolatey</id><version>2.3.0</version></metadata></package>",
        )
        .unwrap();

        let res = scan_chocolatey_apps_in_dir(&dir.path);
        assert_eq!(res.apps.len(), 1);
        let app = &res.apps[0];
        assert_eq!(app.package_id, "7zip.portable");
        assert_eq!(app.name, "7-Zip (Portable)");
        assert_eq!(app.publisher, "Igor Pavlov");
        assert_eq!(app.version, "24.8.0");
        assert_eq!(app.install_location, tools_dir.display().to_string());
        assert_eq!(app.source_kind, SourceKind::Chocolatey);
        assert_eq!(app.source_badges, vec!["choco".to_owned()]);
        assert_eq!(app.category(), AppCategory::Portable);
        assert!(app.install_date_inferred);
    }
}
