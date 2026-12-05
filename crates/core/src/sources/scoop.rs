//! Scoop 包管理器数据源（只读扫描 `apps\*` 下的 `current\manifest.json`）。
//!
//! 扫描目录优先级（按存在性去重扫描）：
//! - `%USERPROFILE%\scoop\apps`
//! - `%SCOOP%\apps`
//! - `%SCOOP_GLOBAL%\apps`

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, UNIX_EPOCH};

use serde::Deserialize;

use crate::cache::normalize_cache_path_key;
use crate::model::{InstalledApp, Scope, SourceKind};
use crate::registry::filetime_to_local_date;

/// Scoop 应用扫描结果。
#[derive(Debug, Clone)]
pub struct ScoopScanResult {
    /// 已发现的 Scoop 应用列表。
    pub apps: Vec<InstalledApp>,
    /// 实际扫描到的根目录数量。
    pub scanned_roots: usize,
    /// 本次扫描耗时。
    pub elapsed: Duration,
}

#[derive(Debug, Deserialize)]
struct ScoopManifestJson {
    #[serde(default)]
    version: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    homepage: String,
    #[serde(default)]
    bin: Option<serde_json::Value>,
}

/// 描述一个 Scoop 根目录及其作用域（用户级或全局）。
#[derive(Debug, Clone)]
pub struct ScoopRoot {
    /// `apps` 目录路径。
    pub apps_dir: PathBuf,
    /// 对应作用域（`Scope::User` 或 `Scope::MachineX64`）。
    pub scope: Scope,
}

/// 枚举当前环境配置的所有存在的 Scoop `apps` 根目录（自动去重）。
pub fn discover_scoop_roots() -> Vec<ScoopRoot> {
    let mut candidates = Vec::new();
    if let Some(profile) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
        candidates.push(ScoopRoot {
            apps_dir: PathBuf::from(profile).join("scoop").join("apps"),
            scope: Scope::User,
        });
    }
    if let Some(scoop) = std::env::var_os("SCOOP").filter(|v| !v.is_empty()) {
        candidates.push(ScoopRoot {
            apps_dir: PathBuf::from(scoop).join("apps"),
            scope: Scope::User,
        });
    }
    if let Some(scoop_global) = std::env::var_os("SCOOP_GLOBAL").filter(|v| !v.is_empty()) {
        candidates.push(ScoopRoot {
            apps_dir: PathBuf::from(scoop_global).join("apps"),
            scope: Scope::MachineX64,
        });
    }

    let mut seen = HashSet::new();
    let mut roots = Vec::new();
    for root in candidates {
        if !root.apps_dir.is_dir() {
            continue;
        }
        let key = normalize_cache_path_key(&root.apps_dir);
        if seen.insert(key) {
            roots.push(root);
        }
    }
    roots
}

/// 检测本机是否安装并可执行 `scoop`。
pub fn is_scoop_available() -> bool {
    if let Some(profile) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
        let shims = PathBuf::from(profile).join("scoop").join("shims");
        if shims.join("scoop.cmd").is_file() || shims.join("scoop.ps1").is_file() {
            return true;
        }
    }
    if let Some(scoop) = std::env::var_os("SCOOP").filter(|v| !v.is_empty()) {
        let shims = PathBuf::from(scoop).join("shims");
        if shims.join("scoop.cmd").is_file() || shims.join("scoop.ps1").is_file() {
            return true;
        }
    }
    if let Some(path_env) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_env) {
            if dir.join("scoop.cmd").is_file()
                || dir.join("scoop.ps1").is_file()
                || dir.join("scoop.exe").is_file()
            {
                return true;
            }
        }
    }
    false
}

/// 扫描当前环境下的所有 Scoop 应用。
pub fn scan_scoop_apps() -> ScoopScanResult {
    let roots = discover_scoop_roots();
    scan_scoop_apps_in_roots(&roots)
}

/// 在指定的 Scoop `apps` 根目录列表中扫描应用（便于单元测试隔离）。
pub fn scan_scoop_apps_in_roots(roots: &[ScoopRoot]) -> ScoopScanResult {
    let start = Instant::now();
    let mut apps = Vec::new();
    let mut seen_ids = HashSet::new();

    for root in roots {
        let Ok(entries) = fs::read_dir(&root.apps_dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_dir() {
                continue;
            }
            let app_dir = entry.path();
            let Some(app_name) = app_dir.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if app_name.eq_ignore_ascii_case("scoop") || !is_valid_scoop_package_name(app_name) {
                continue;
            }

            let current_dir = app_dir.join("current");
            let manifest_path = current_dir.join("manifest.json");
            if !manifest_path.is_file() {
                continue;
            }

            let Ok(content) = fs::read_to_string(&manifest_path) else {
                continue;
            };
            let Ok(mut app) = parse_scoop_manifest(&content, app_name, &current_dir, root.scope)
            else {
                continue;
            };

            if app.install_date.is_empty()
                && let Some(inferred) = infer_file_mtime_date(&manifest_path)
            {
                app.install_date = inferred;
                app.install_date_inferred = true;
            }

            let dedup_key = format!("{}|{}", root.scope as u8, app.package_id.to_lowercase());
            if seen_ids.insert(dedup_key) {
                apps.push(app);
            }
        }
    }

    apps.sort_unstable_by_key(|a| a.display_name().to_lowercase());
    ScoopScanResult {
        apps,
        scanned_roots: roots.len(),
        elapsed: start.elapsed(),
    }
}

/// 严格校验 Scoop 包名字符集（仅允许 `[A-Za-z0-9][A-Za-z0-9._+-]*`），彻底阻断 PowerShell 命令注入。
pub fn is_valid_scoop_package_name(name: &str) -> bool {
    let trimmed = name.trim();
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

fn resolve_powershell_exe() -> String {
    if let Some(sys_root) = std::env::var_os("SystemRoot").or_else(|| std::env::var_os("windir")) {
        let candidate = PathBuf::from(sys_root)
            .join("System32")
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe");
        if candidate.is_file() {
            return format!("\"{}\"", candidate.display());
        }
    }
    "powershell.exe".to_owned()
}

/// 解析单个 Scoop `current\manifest.json` 为 [`InstalledApp`]。
pub fn parse_scoop_manifest(
    json_text: &str,
    app_name: &str,
    install_dir: &Path,
    scope: Scope,
) -> Result<InstalledApp, serde_json::Error> {
    let trimmed_name = app_name.trim();
    if !is_valid_scoop_package_name(trimmed_name) {
        return Err(serde::de::Error::custom(format!(
            "非法的 Scoop 包名（拒绝潜在命令注入字符）：{trimmed_name}"
        )));
    }
    let manifest: ScoopManifestJson = serde_json::from_str(json_text)?;
    let install_loc = fs::canonicalize(install_dir)
        .map(strip_extended_prefix)
        .unwrap_or_else(|_| install_dir.to_path_buf());
    let display_icon = pick_scoop_bin_icon(&manifest.bin, &install_loc)
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    let ps_exe = resolve_powershell_exe();

    Ok(InstalledApp {
        key_name: format!("scoop:{trimmed_name}"),
        scope: Some(scope),
        registry_path: String::new(),
        name: trimmed_name.to_owned(),
        publisher: String::new(),
        version: manifest.version.trim().to_owned(),
        install_location: install_loc.display().to_string(),
        display_icon,
        uninstall_string: format!(
            r#"{ps_exe} -NoProfile -Command "& scoop uninstall -- '{trimmed_name}'""#
        ),
        url_info_about: manifest.homepage.trim().to_owned(),
        comments: manifest.description.trim().to_owned(),
        source_kind: SourceKind::Scoop,
        source_badges: vec!["scoop".to_owned()],
        package_id: trimmed_name.to_owned(),
        ..Default::default()
    })
}

fn strip_extended_prefix(path: PathBuf) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{unc}"))
    } else if let Some(local) = raw.strip_prefix(r"\\?\") {
        PathBuf::from(local)
    } else {
        path
    }
}

fn pick_scoop_bin_icon(bin: &Option<serde_json::Value>, install_dir: &Path) -> Option<PathBuf> {
    let value = bin.as_ref()?;
    let mut candidates = Vec::new();
    collect_bin_strings(value, &mut candidates);
    for rel in candidates {
        let p = install_dir.join(rel.replace('/', "\\"));
        if p.is_file()
            && p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
        {
            return Some(p);
        }
    }
    None
}

fn collect_bin_strings<'a>(val: &'a serde_json::Value, out: &mut Vec<&'a str>) {
    match val {
        serde_json::Value::String(s) => out.push(s.as_str()),
        serde_json::Value::Array(arr) => {
            for item in arr {
                match item {
                    serde_json::Value::String(s) => out.push(s.as_str()),
                    serde_json::Value::Array(inner) => {
                        if let Some(serde_json::Value::String(first)) = inner.first() {
                            out.push(first.as_str());
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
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
    let ft = windows::Win32::Foundation::FILETIME {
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
                "fu_p2_4_scoop_{tag}_{}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0),
                TEST_SEQ.fetch_add(1, Ordering::Relaxed)
            );
            let path = std::env::temp_dir().join(unique);
            fs::create_dir_all(&path).expect("创建 Scoop 测试目录失败");
            Self { path }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn parse_scoop_manifest_extracts_fields_and_command() {
        let dir = TempDirGuard::new("manifest");
        let current = dir.path.join("ripgrep").join("current");
        fs::create_dir_all(&current).unwrap();
        let rg_exe = current.join("rg.exe");
        fs::write(&rg_exe, b"MZ").unwrap();

        let json = r#"{
            "version": "14.1.1",
            "description": "Recursively searches directories for a regex pattern",
            "homepage": "https://github.com/BurntSushi/ripgrep",
            "bin": "rg.exe",
            "license": "MIT"
        }"#;
        let manifest_path = current.join("manifest.json");
        fs::write(&manifest_path, json).unwrap();

        let app = parse_scoop_manifest(json, "ripgrep", &current, Scope::User).unwrap();
        assert_eq!(app.name, "ripgrep");
        assert_eq!(app.package_id, "ripgrep");
        assert_eq!(app.version, "14.1.1");
        assert_eq!(
            app.comments,
            "Recursively searches directories for a regex pattern"
        );
        assert_eq!(app.url_info_about, "https://github.com/BurntSushi/ripgrep");
        assert!(
            app.uninstall_string
                .contains(r#"-NoProfile -Command "& scoop uninstall -- 'ripgrep'""#),
            "卸载命令应锚定 PowerShell 并单引号包裹合法包名：{}",
            app.uninstall_string
        );
        assert_eq!(app.source_kind, SourceKind::Scoop);
        assert_eq!(app.source_badges, vec!["scoop".to_owned()]);
        assert_eq!(app.category(), AppCategory::Portable);
        assert!(!app.display_icon.is_empty());

        // 通过目录扫描验证自动跳过 scoop 本体并读取其他包
        fs::create_dir_all(dir.path.join("scoop").join("current")).unwrap();
        let res = scan_scoop_apps_in_roots(&[ScoopRoot {
            apps_dir: dir.path.clone(),
            scope: Scope::User,
        }]);
        assert_eq!(res.apps.len(), 1);
        assert_eq!(res.apps[0].package_id, "ripgrep");
        assert!(res.apps[0].install_date_inferred);
    }
}
