//! Windows 应用商店 / UWP / MSIX 应用数据源（基于 `Windows.Management.Deployment.PackageManager`）。
//!
//! - 调用 `PackageManager::FindPackagesForUser("")` 枚举当前用户已安装的 UWP/MSIX 包；
//! - 自动过滤 `IsFramework` 与 `IsResourcePackage` 依赖包；
//! - 将 `PackageSignatureKind::System` 标记为 `AppFlags::SYSTEM_COMPONENT`（归入「系统组件」），
//!   其余用户应用保留 `SourceKind::Uwp`（归入「Windows 商店」）；
//! - 解析 `Package::Logo()` 及 `AppxManifest.xml` 清单图标并适配 MRT `.scale-*`/`.targetsize-*` 路径；
//! - 提供 `uninstall_uwp_package(package_full_name, dry_run)` 包装 `RemovePackageAsync`（支持 dry-run 与进度回传）。

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use windows::ApplicationModel::{Package, PackageSignatureKind};
use windows::Management::Deployment::{DeploymentProgress, PackageManager};
use windows::Win32::Foundation::{FILETIME, RPC_E_CHANGED_MODE};
use windows::Win32::System::WinRT::{RO_INIT_MULTITHREADED, RoInitialize, RoUninitialize};
use windows::core::HSTRING;
use windows_future::AsyncOperationProgressHandler;
use windows_registry::LOCAL_MACHINE;

use crate::enrich::resolve_msix_logo_path;
use crate::model::{AppFlags, InstalledApp, Scope, SourceKind};
use crate::registry::filetime_to_local_date;

use super::SourceError;

/// 受保护的 Windows 关键系统 UWP / MSIX 包名前缀（全小写）。
const CRITICAL_SYSTEM_UWP_PREFIXES: &[&str] = &[
    "microsoft.windowsstore",
    "microsoft.storepurchaseapp",
    "microsoft.sechealthui",
    "microsoft.desktopappinstaller",
    "microsoft.ui.xaml",
    "microsoft.vclibs",
    "microsoft.windowsappruntime",
    "microsoftwindows.client.",
    "microsoft.windows.shellexperiencehost",
    "microsoft.windows.startmenuexperiencehost",
    "microsoft.windows.search",
    "microsoft.windows.cloudexperiencehost",
    "microsoft.windows.oobenetworkcaptiveportal",
    "microsoft.windows.oobenetworkconnectionflow",
    "microsoft.windows.peopleexperiencehost",
    "microsoft.windows.sechealthui",
    "microsoft.windows.assignedaccesslockapp",
    "microsoft.windows.contentdeliverymanager",
    "microsoft.windows.capturepicker",
    "microsoft.windows.pinningconfirmationdialog",
    "microsoft.aad.brokerplugin",
    "microsoft.accountscontrol",
    "microsoft.creddialoghost",
    "microsoft.lockapp",
    "microsoft.bioenrollment",
    "microsoft.ecapp",
    "microsoft.win32webviewhost",
    "windows.immersivecontrolpanel",
];

/// 判断 UWP `PackageFullName` / `PackageFamilyName` 是否属于关键受保护系统包。
pub fn is_protected_uwp_package_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    let pkg_base = lower.split('_').next().unwrap_or(&lower);
    CRITICAL_SYSTEM_UWP_PREFIXES.iter().any(|prefix| {
        if prefix.ends_with('.') {
            pkg_base.starts_with(prefix)
        } else {
            pkg_base == *prefix || pkg_base.starts_with(&format!("{prefix}."))
        }
    })
}

fn collect_inbox_appx_package_names() -> HashSet<String> {
    let mut set = HashSet::new();
    let Ok(key) = LOCAL_MACHINE
        .options()
        .read()
        .open(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\InboxApplications")
    else {
        return set;
    };
    let Ok(subkeys) = key.keys() else {
        return set;
    };
    for sub in subkeys.take(512) {
        let lower = sub.trim().to_ascii_lowercase();
        if !lower.is_empty() {
            if let Some(base) = lower.split('_').next()
                && !base.is_empty()
            {
                set.insert(base.to_owned());
            }
            set.insert(lower);
        }
    }
    set
}

fn is_inbox_appx_package(full_name: &str, inbox: &HashSet<String>) -> bool {
    let lower = full_name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    if inbox.contains(&lower) {
        return true;
    }
    let base = lower.split('_').next().unwrap_or(&lower);
    inbox.contains(base)
}

/// UWP / MSIX 包扫描结果。
#[derive(Debug, Clone)]
pub struct UwpScanResult {
    /// 扫描到的非框架、非资源 UWP/MSIX 应用列表。
    pub apps: Vec<InstalledApp>,
    /// 本次扫描耗时。
    pub elapsed: Duration,
}

/// UWP 卸载（或 `dry_run` 演练）结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UwpUninstallReport {
    /// 目标包的 `PackageFullName`。
    pub package_full_name: String,
    /// 是否为演练模式（`true` 时未真实调用移除）。
    pub dry_run: bool,
    /// 是否已实际完成移除。
    pub removed: bool,
    /// 简体中文执行结果说明。
    pub message: String,
}

/// 当前线程 WinRT 多线程单元 RAII 守卫。
struct RoInitGuard {
    should_uninit: bool,
}

impl RoInitGuard {
    fn new() -> Result<Self, SourceError> {
        // SAFETY: 在当前线程初始化 WinRT MTA；成功时由 `Drop` 成对调用 `RoUninitialize`，
        // 若线程此前已初始化为 STA（`RPC_E_CHANGED_MODE`）则直接复用且不重复释放。
        let res = unsafe { RoInitialize(RO_INIT_MULTITHREADED) };
        match res {
            Ok(()) => Ok(Self {
                should_uninit: true,
            }),
            Err(err) if err.code() == RPC_E_CHANGED_MODE => Ok(Self {
                should_uninit: false,
            }),
            Err(err) => Err(SourceError::WinRt {
                context: "RoInitialize(RO_INIT_MULTITHREADED)",
                message: err.to_string(),
            }),
        }
    }
}

impl Drop for RoInitGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            // SAFETY: 与 `RoInitGuard::new` 中成功的 `RoInitialize` 成对调用。
            unsafe {
                RoUninitialize();
            }
        }
    }
}

/// 枚举当前用户的 UWP / MSIX 应用（自动过滤 Framework 与 Resource 包）。
pub fn scan_uwp_apps() -> Result<UwpScanResult, SourceError> {
    let start = Instant::now();
    let _ro = RoInitGuard::new()?;

    let pm = PackageManager::new().map_err(|e| SourceError::WinRt {
        context: "PackageManager::new",
        message: e.to_string(),
    })?;
    let user_sid = HSTRING::new();
    let packages = pm
        .FindPackagesByUserSecurityId(&user_sid)
        .map_err(|e| SourceError::WinRt {
            context: "PackageManager::FindPackagesByUserSecurityId",
            message: e.to_string(),
        })?;

    let inbox_pkgs = collect_inbox_appx_package_names();
    let mut apps = Vec::new();
    for pkg in packages {
        if let Some(app) = read_uwp_package(&pkg, &inbox_pkgs) {
            apps.push(app);
        }
    }
    apps.sort_unstable_by_key(|a| a.display_name().to_lowercase());

    Ok(UwpScanResult {
        apps,
        elapsed: start.elapsed(),
    })
}

fn read_uwp_package(pkg: &Package, inbox_pkgs: &HashSet<String>) -> Option<InstalledApp> {
    // Fail-closed：属性读取失败时默认按 Framework/Resource 跳过，防止错误放行系统运行时依赖包
    if pkg.IsFramework().unwrap_or(true) || pkg.IsResourcePackage().unwrap_or(true) {
        return None;
    }

    let id = pkg.Id().ok()?;
    let full_name = id.FullName().ok()?.to_string_lossy();
    if full_name.trim().is_empty() {
        return None;
    }
    let family_name = id
        .FamilyName()
        .map(|s| s.to_string_lossy())
        .unwrap_or_default();
    let raw_pkg_name = id.Name().map(|s| s.to_string_lossy()).unwrap_or_default();
    let version = id
        .Version()
        .map(|v| format!("{}.{}.{}.{}", v.Major, v.Minor, v.Build, v.Revision))
        .unwrap_or_default();

    // Fail-closed：无法读取 SignatureKind 时按 System 系统签名处理，禁止误卸系统组件
    let sig_kind = pkg.SignatureKind().unwrap_or(PackageSignatureKind::System);
    let is_bundle = pkg.IsBundle().unwrap_or(false);
    let is_system = sig_kind == PackageSignatureKind::System
        || is_protected_uwp_package_name(&full_name)
        || is_protected_uwp_package_name(&family_name)
        || is_inbox_appx_package(&full_name, inbox_pkgs);

    let install_location = pkg
        .InstalledPath()
        .map(|s| s.to_string_lossy())
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            pkg.InstalledLocation()
                .and_then(|folder| folder.Path())
                .map(|s| s.to_string_lossy())
                .ok()
        })
        .unwrap_or_default();

    let manifest_meta = if !install_location.trim().is_empty() {
        read_appx_manifest_meta(Path::new(install_location.trim()))
    } else {
        AppxManifestMeta::default()
    };

    let mut display_name = pkg
        .DisplayName()
        .map(|s| s.to_string_lossy())
        .unwrap_or_default()
        .trim()
        .to_owned();
    if display_name.is_empty() || display_name.starts_with("ms-resource:") {
        if !manifest_meta.display_name.is_empty() {
            display_name = manifest_meta.display_name.clone();
        } else if !raw_pkg_name.is_empty() {
            display_name = raw_pkg_name;
        } else {
            display_name = full_name.clone();
        }
    }

    let mut publisher = pkg
        .PublisherDisplayName()
        .map(|s| s.to_string_lossy())
        .unwrap_or_default()
        .trim()
        .to_owned();
    if publisher.is_empty() || publisher.starts_with("ms-resource:") {
        if !manifest_meta.publisher_display_name.is_empty() {
            publisher = manifest_meta.publisher_display_name.clone();
        } else if let Ok(pub_id) = id.Publisher() {
            publisher = pub_id.to_string_lossy();
        }
    }

    let install_date = pkg
        .InstalledDate()
        .ok()
        .and_then(|dt| {
            let ticks = u64::try_from(dt.universal_time).ok()?;
            if ticks == 0 {
                return None;
            }
            let ft = FILETIME {
                dwLowDateTime: (ticks & 0xFFFF_FFFF) as u32,
                dwHighDateTime: (ticks >> 32) as u32,
            };
            filetime_to_local_date(ft).ok()
        })
        .unwrap_or_default();

    let display_icon = resolve_uwp_logo(pkg, install_location.trim(), &manifest_meta)
        .map(|p| p.display().to_string())
        .unwrap_or_default();

    let mut flags = AppFlags::empty();
    if is_system {
        flags |= AppFlags::SYSTEM_COMPONENT | AppFlags::NO_REMOVE;
    }

    let sig_desc = signature_kind_label(sig_kind);
    let comments = if is_bundle {
        format!("UWP/MSIX Bundle · 签名类型: {sig_desc}")
    } else {
        format!("UWP/MSIX 包 · 签名类型: {sig_desc}")
    };

    let source_badges = if is_system {
        vec!["UWP".to_owned()]
    } else {
        vec!["商店".to_owned()]
    };

    Some(InstalledApp {
        key_name: full_name.clone(),
        scope: Some(Scope::User),
        registry_path: String::new(),
        name: display_name,
        publisher,
        version,
        install_date,
        install_date_inferred: false,
        install_location,
        display_icon,
        install_source: family_name,
        comments,
        flags,
        source_kind: SourceKind::Uwp,
        source_badges,
        package_id: full_name,
        ..Default::default()
    })
}

fn signature_kind_label(kind: PackageSignatureKind) -> &'static str {
    match kind {
        PackageSignatureKind::Store => "Store (Microsoft Store)",
        PackageSignatureKind::System => "System (Windows 系统签名)",
        PackageSignatureKind::Enterprise => "Enterprise (企业签名)",
        PackageSignatureKind::Developer => "Developer (开发者签名)",
        PackageSignatureKind::None => "None (无签名)",
        _ => "Unknown",
    }
}

#[derive(Debug, Default)]
pub(crate) struct AppxManifestMeta {
    display_name: String,
    publisher_display_name: String,
    logo_candidates: Vec<String>,
}

fn read_appx_manifest_meta(install_dir: &Path) -> AppxManifestMeta {
    let manifest_path = install_dir.join("AppxManifest.xml");
    let Ok(xml) = fs::read_to_string(&manifest_path) else {
        return AppxManifestMeta::default();
    };
    parse_appx_manifest_xml(&xml)
}

pub(crate) fn parse_appx_manifest_xml(xml: &str) -> AppxManifestMeta {
    let Ok(doc) = roxmltree::Document::parse(xml) else {
        return AppxManifestMeta::default();
    };
    let mut meta = AppxManifestMeta::default();

    for node in doc.descendants().filter(|n| n.is_element()) {
        let tag = node.tag_name().name();
        if tag == "Properties" {
            for child in node.children().filter(|c| c.is_element()) {
                let text = child.text().map(str::trim).unwrap_or_default();
                if text.is_empty() {
                    continue;
                }
                match child.tag_name().name() {
                    "DisplayName" if !text.starts_with("ms-resource:") => {
                        if meta.display_name.is_empty() {
                            meta.display_name = text.to_owned();
                        }
                    }
                    "PublisherDisplayName" if !text.starts_with("ms-resource:") => {
                        if meta.publisher_display_name.is_empty() {
                            meta.publisher_display_name = text.to_owned();
                        }
                    }
                    "Logo" => {
                        meta.logo_candidates.push(text.to_owned());
                    }
                    _ => {}
                }
            }
        } else if tag == "VisualElements" {
            for attr_name in ["Square44x44Logo", "Square150x150Logo", "Logo"] {
                if let Some(val) = node.attribute(attr_name) {
                    let trimmed = val.trim();
                    if !trimmed.is_empty() {
                        meta.logo_candidates.push(trimmed.to_owned());
                    }
                }
            }
        }
    }

    meta
}

fn resolve_uwp_logo(
    pkg: &Package,
    install_location: &str,
    manifest_meta: &AppxManifestMeta,
) -> Option<PathBuf> {
    if let Ok(uri) = pkg.Logo() {
        for raw_candidate in [
            uri.RawUri().ok().map(|s| s.to_string_lossy()),
            uri.AbsoluteUri().ok().map(|s| s.to_string_lossy()),
            uri.Path().ok().map(|s| s.to_string_lossy()),
        ]
        .into_iter()
        .flatten()
        {
            if let Some(path) = decode_file_uri(&raw_candidate)
                && let Some(resolved) = resolve_msix_logo_path(&path)
            {
                return Some(resolved);
            }
        }
    }

    if !install_location.is_empty() {
        let base_dir = Path::new(install_location);
        for rel in &manifest_meta.logo_candidates {
            let candidate = base_dir.join(rel.replace('/', "\\"));
            if let Some(resolved) = resolve_msix_logo_path(&candidate) {
                return Some(resolved);
            }
        }
    }

    None
}

/// 将 `file:///C:/Program%20Files/...` 或本地路径字符串解码为 Windows [`PathBuf`]。
pub(crate) fn decode_file_uri(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let path_part = if let Some(rest) = strip_prefix_ascii_ci(trimmed, "file:///") {
        rest
    } else if let Some(rest) = strip_prefix_ascii_ci(trimmed, "file://") {
        // UNC: file://server/share -> \\server\share
        let decoded = percent_decode_utf8(rest);
        let win = decoded.replace('/', "\\");
        return if win.starts_with('\\') {
            Some(PathBuf::from(format!("\\{win}")))
        } else {
            Some(PathBuf::from(format!(r"\\{win}")))
        };
    } else {
        trimmed
    };

    let decoded = percent_decode_utf8(path_part);
    let clean = if decoded.starts_with('/')
        && decoded.as_bytes().get(2) == Some(&b':')
        && decoded
            .as_bytes()
            .get(1)
            .is_some_and(u8::is_ascii_alphabetic)
    {
        &decoded[1..]
    } else {
        decoded.as_str()
    };

    let normalized = clean.replace('/', "\\");
    if normalized.trim().is_empty() {
        None
    } else {
        Some(PathBuf::from(normalized))
    }
}

fn strip_prefix_ascii_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    s.get(..prefix.len())
        .filter(|h| h.eq_ignore_ascii_case(prefix))
        .map(|_| &s[prefix.len()..])
}

fn percent_decode_utf8(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[inline]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// 移除指定 `PackageFullName` 的当前用户 UWP / MSIX 应用（包装 `PackageManager::RemovePackageAsync`）。
///
/// 当 `dry_run == true` 时仅校验参数并返回演练报告，绝不实际卸载任何包。
pub fn uninstall_uwp_package(
    package_full_name: &str,
    dry_run: bool,
) -> Result<UwpUninstallReport, SourceError> {
    uninstall_uwp_package_with_progress::<fn(u32)>(package_full_name, dry_run, None)
}

/// 移除指定 `PackageFullName` 的当前用户 UWP / MSIX 应用，并通过可选回调实时汇报百分比进度（`0..=100`）。
pub fn uninstall_uwp_package_with_progress<F>(
    package_full_name: &str,
    dry_run: bool,
    on_progress: Option<F>,
) -> Result<UwpUninstallReport, SourceError>
where
    F: Fn(u32) + Send + Sync + 'static,
{
    let full_name = package_full_name.trim();
    if full_name.is_empty() {
        return Err(SourceError::InvalidArgument(
            "UWP PackageFullName 不能为空".to_owned(),
        ));
    }
    if is_protected_uwp_package_name(full_name) {
        return Err(SourceError::InvalidArgument(format!(
            "拒绝卸载受保护的 Windows 核心系统 UWP 组件：{full_name}"
        )));
    }

    if dry_run {
        if let Some(cb) = on_progress {
            cb(100);
        }
        return Ok(UwpUninstallReport {
            package_full_name: full_name.to_owned(),
            dry_run: true,
            removed: false,
            message: format!(
                "演练模式：将调用 PackageManager::RemovePackageAsync 移除 {full_name}"
            ),
        });
    }

    let _ro = RoInitGuard::new()?;
    let pm = PackageManager::new().map_err(|e| SourceError::WinRt {
        context: "PackageManager::new",
        message: e.to_string(),
    })?;

    // 真实移除前再次实时核验包签名与属性，防止通过 CLI/构造数据绕过前端拦截删除系统/框架/Inbox 组件
    let inbox_pkgs = collect_inbox_appx_package_names();
    if is_inbox_appx_package(full_name, &inbox_pkgs) {
        return Err(SourceError::InvalidArgument(format!(
            "拒绝卸载 Windows 内置系统预装应用（InboxApplications）：{full_name}"
        )));
    }
    if let Ok(pkg) =
        pm.FindPackageByUserSecurityIdPackageFullName(&HSTRING::new(), &HSTRING::from(full_name))
    {
        let is_fw = pkg.IsFramework().unwrap_or(true);
        let is_res = pkg.IsResourcePackage().unwrap_or(true);
        let sig = pkg.SignatureKind().unwrap_or(PackageSignatureKind::System);
        if is_fw || is_res || sig == PackageSignatureKind::System {
            return Err(SourceError::InvalidArgument(format!(
                "拒绝卸载系统签名/框架/资源类 UWP 包：{full_name}"
            )));
        }
    }

    let op = pm
        .RemovePackageAsync(&HSTRING::from(full_name))
        .map_err(|e| SourceError::WinRt {
            context: "PackageManager::RemovePackageAsync",
            message: e.to_string(),
        })?;

    if let Some(cb) = on_progress {
        let handler = AsyncOperationProgressHandler::new(move |_, progress: DeploymentProgress| {
            cb(progress.percentage);
            Ok(())
        });
        let _ = op.SetProgress(&handler);
    }

    let result = op.join().map_err(|e| SourceError::WinRt {
        context: "RemovePackageAsync::join",
        message: e.to_string(),
    })?;

    let ext_hr = result.ExtendedErrorCode().unwrap_or_default();
    if ext_hr.is_err() {
        let text = result
            .ErrorText()
            .map(|s| s.to_string_lossy())
            .unwrap_or_default();
        return Err(SourceError::UwpRemoveFailed {
            package_full_name: full_name.to_owned(),
            code: ext_hr.0 as u32,
            message: if text.is_empty() {
                ext_hr.message()
            } else {
                text
            },
        });
    }

    Ok(UwpUninstallReport {
        package_full_name: full_name.to_owned(),
        dry_run: false,
        removed: true,
        message: format!("已通过 Windows PackageManager 移除 UWP 应用 {full_name}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::AppCategory;

    #[test]
    fn decode_file_uri_handles_spaces_and_utf8() {
        let decoded = decode_file_uri(
            "file:///C:/Program%20Files/WindowsApps/DemoApp_1.0/Assets/%E5%9B%BE%E6%A0%87.png",
        )
        .unwrap();
        assert_eq!(
            decoded,
            PathBuf::from(r"C:\Program Files\WindowsApps\DemoApp_1.0\Assets\图标.png")
        );

        let unc = decode_file_uri("file://server/share/logo.png").unwrap();
        assert_eq!(unc, PathBuf::from(r"\\server\share\logo.png"));
        assert!(decode_file_uri("   ").is_none());
    }

    #[test]
    fn parse_appx_manifest_extracts_visual_logos() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"
         xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10">
  <Properties>
    <DisplayName>Demo UWP App</DisplayName>
    <PublisherDisplayName>Contoso Ltd.</PublisherDisplayName>
    <Logo>Assets\StoreLogo.png</Logo>
  </Properties>
  <Applications>
    <Application Id="App">
      <uap:VisualElements DisplayName="Demo UWP App"
                          Square150x150Logo="Assets\MedTile.png"
                          Square44x44Logo="Assets\AppList.png" />
    </Application>
  </Applications>
</Package>"#;

        let meta = parse_appx_manifest_xml(xml);
        assert_eq!(meta.display_name, "Demo UWP App");
        assert_eq!(meta.publisher_display_name, "Contoso Ltd.");
        assert_eq!(
            meta.logo_candidates,
            vec![
                r"Assets\StoreLogo.png".to_owned(),
                r"Assets\AppList.png".to_owned(),
                r"Assets\MedTile.png".to_owned(),
            ]
        );
    }

    #[test]
    fn uninstall_uwp_dry_run_validates_without_removing() {
        let err = uninstall_uwp_package("   ", true).unwrap_err();
        assert!(matches!(err, SourceError::InvalidArgument(_)));

        let report = uninstall_uwp_package("Contoso.Demo_1.0.0.0_x64__8wekyb3d8bbwe", true)
            .expect("dry-run 应成功返回演练报告");
        assert!(report.dry_run);
        assert!(!report.removed);
        assert!(report.message.contains("Contoso.Demo"));
    }

    #[test]
    fn scan_uwp_apps_runs_readonly_on_host() {
        let res = scan_uwp_apps().expect("读取本机当前用户 UWP/MSIX 应用不应失败");
        let store_count = res
            .apps
            .iter()
            .filter(|a| a.category() == AppCategory::Store)
            .count();
        let sys_uwp_count = res
            .apps
            .iter()
            .filter(|a| a.category() == AppCategory::SystemComponents)
            .count();

        println!(
            "[P2-4 UWP 只读扫描] 总数={} (商店应用={}, 系统UWP={})，用时={:?}",
            res.apps.len(),
            store_count,
            sys_uwp_count,
            res.elapsed
        );
        assert!(
            res.apps
                .iter()
                .all(|a| a.source_kind == SourceKind::Uwp && !a.package_id.is_empty())
        );
    }
}
