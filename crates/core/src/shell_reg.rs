//! Windows 11 原生一级右键菜单（Sparse Package 稀疏包）注册、清单渲染与经典菜单自动回退模块。
//!
//! # 设计要点
//! - 对应 `uninstaller_shell.dll`（`crates/shell`）暴露的 `IExplorerCommand` COM 组件：
//!   - 根命令 CLSID：`{9F4C6A2E-7D1B-4E92-A8C3-5B4A91E0F401}`
//!   - 子命令「解除占用」CLSID：`{9F4C6A2E-7D1B-4E92-A8C3-5B4A91E0F402}`
//!   - 子命令「使用 Fast Uninstaller 卸载」CLSID：`{9F4C6A2E-7D1B-4E92-A8C3-5B4A91E0F403}`
//! - 优先检测 Windows 11（Build 22000+）、`uninstaller_shell.dll`、已签名且受信任的稀疏包 `.msix`，
//!   通过 `PackageManager::AddPackageByUriAsync` + `AddPackageOptions::SetExternalLocationUri` 注册；
//! - 当处于 Windows 10 或更低版本、缺少已签名稀疏包、自签名证书未受信任、或系统部署失败时，
//!   自动通过 `enable_win11_context_menu_with_fallback` 无缝回退到 `P3-2` 的经典 HKCU 右键菜单
//!   （`crate::unlock::context_menu::register_explorer_context_menu_at`），并完整记录回退原因。

use std::fmt::Write as _;
use std::mem::size_of;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use windows::ApplicationModel::Package;
use windows::Foundation::Uri;
use windows::Management::Deployment::{AddPackageOptions, DeploymentProgress, PackageManager};
use windows::Win32::Foundation::RPC_E_CHANGED_MODE;
use windows::Win32::System::SystemInformation::OSVERSIONINFOW;
use windows::Win32::System::WinRT::{RO_INIT_MULTITHREADED, RoInitialize, RoUninitialize};
use windows::core::{GUID, HSTRING};
use windows_future::AsyncOperationProgressHandler;

use crate::enrich::verify_file_signature;
use crate::model::SignatureStatus;
use crate::unlock::context_menu::{
    ContextMenuStatus, DEFAULT_CLASSES_ROOT, query_explorer_context_menu_status_at,
    register_explorer_context_menu_at, unregister_explorer_context_menu_at,
};

/// 嵌入的 Windows 11 Sparse Package `AppxManifest.xml` 模板。
pub const APPX_MANIFEST_TEMPLATE: &str = include_str!("../../shell/assets/AppxManifest.xml");

/// 稀疏包默认包标识名（Identity Name）。
pub const SHELL_PACKAGE_NAME: &str = "FastUninstaller.ShellExtension";

/// 开发阶段自签名测试证书默认主体（Publisher DN）。
pub const DEFAULT_DEV_PUBLISHER: &str = "CN=FastUninstallerDev";

/// 稀疏包默认四段式版本号。
pub const DEFAULT_SHELL_PACKAGE_VERSION: &str = "0.1.0.0";

/// 默认外壳扩展 COM DLL 文件名。
pub const DEFAULT_SHELL_DLL_NAME: &str = "uninstaller_shell.dll";

/// 默认主程序文件名。
pub const DEFAULT_APP_EXE_NAME: &str = "uninstaller.exe";

/// 默认稀疏包 `.msix` 文件名。
pub const DEFAULT_SPARSE_MSIX_NAME: &str = "FastUninstaller.ShellExtension.msix";

/// Windows 11 原生一级右键菜单所需最低系统构建号（Windows 11 21H2 = 22000）。
pub const WIN11_MIN_BUILD: u32 = 22000;

/// 根菜单 `IExplorerCommand` CLSID（与 `crates/shell` 保持严格一致）。
pub const CLSID_FAST_UNINSTALLER_MENU: GUID =
    GUID::from_u128(0x9f4c6a2e_7d1b_4e92_a8c3_5b4a91e0f401);

/// 子命令 1（解除占用）CLSID（与 `crates/shell` 保持严格一致）。
pub const CLSID_UNLOCK_SUBCOMMAND: GUID = GUID::from_u128(0x9f4c6a2e_7d1b_4e92_a8c3_5b4a91e0f402);

/// 子命令 2（使用 Fast Uninstaller 卸载）CLSID（与 `crates/shell` 保持严格一致）。
pub const CLSID_LOCATE_SUBCOMMAND: GUID = GUID::from_u128(0x9f4c6a2e_7d1b_4e92_a8c3_5b4a91e0f403);

/// 根菜单 `IExplorerCommand` CLSID 字符串（无花括号格式，适用于 `AppxManifest.xml`）。
pub const CLSID_FAST_UNINSTALLER_MENU_STR: &str = "9F4C6A2E-7D1B-4E92-A8C3-5B4A91E0F401";

/// 子命令 1 CLSID 字符串（无花括号格式，适用于 `AppxManifest.xml`）。
pub const CLSID_UNLOCK_SUBCOMMAND_STR: &str = "9F4C6A2E-7D1B-4E92-A8C3-5B4A91E0F402";

/// 子命令 2 CLSID 字符串（无花括号格式，适用于 `AppxManifest.xml`）。
pub const CLSID_LOCATE_SUBCOMMAND_STR: &str = "9F4C6A2E-7D1B-4E92-A8C3-5B4A91E0F403";

// SAFETY: 声明静态链接 `ntdll.dll` 的内核版本只读查询 API `RtlGetVersion`，
// 调用方必须保证传入已将 `dwOSVersionInfoSize` 初始化为 `size_of::<OSVERSIONINFOW>()` 的有效可写指针。
#[link(name = "ntdll")]
unsafe extern "system" {
    fn RtlGetVersion(version_info: *mut OSVERSIONINFOW) -> i32;
}

/// Win11 稀疏包注册与右键菜单配置错误类型。
#[derive(Debug, Error)]
pub enum ShellRegError {
    /// 输入参数或清单字段不合法。
    #[error("Win11 右键菜单配置参数无效：{0}")]
    InvalidArgument(String),

    /// 文件读写错误。
    #[error("读写稀疏包文件或清单失败：{0}")]
    Io(#[from] std::io::Error),

    /// XML 清单解析或结构校验失败。
    #[error("AppxManifest.xml 解析或结构校验失败：{0}")]
    XmlParse(String),

    /// WinRT 初始化或 API 调用失败。
    #[error("WinRT 调用失败（{context}）：{message}")]
    WinRt {
        /// 触发错误的 WinRT 操作上下文
        context: &'static str,
        /// 详细错误信息
        message: String,
    },

    /// `PackageManager` 部署稀疏包失败。
    #[error("稀疏包部署失败（错误码 {code:#010x}）：{message}")]
    DeploymentFailed {
        /// 扩展 HRESULT 错误码
        code: u32,
        /// 系统返回的错误描述
        message: String,
    },

    /// 回退注册或移除经典 HKCU 右键菜单失败。
    #[error("经典 HKCU 右键菜单回退失败：{0}")]
    Unlock(#[from] crate::unlock::UnlockError),
}

/// 当前线程 WinRT 多线程单元 RAII 守卫。
struct RoInitGuard {
    should_uninit: bool,
}

impl RoInitGuard {
    fn new() -> Result<Self, ShellRegError> {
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
            Err(err) => Err(ShellRegError::WinRt {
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

/// Windows 操作系统版本信息。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsBuildInfo {
    /// 主版本号（Win10/Win11 为 10）
    pub major: u32,
    /// 次版本号
    pub minor: u32,
    /// 构建号（Windows 11 为 `>= 22000`）
    pub build: u32,
    /// 是否满足 Windows 11 原生右键菜单最低版本要求（`Build >= 22000`）
    pub is_win11_or_later: bool,
}

impl OsBuildInfo {
    /// 由指定版本号构造 [`OsBuildInfo`]（便于单元测试模拟 Win10 / Win11 环境）。
    pub fn from_versions(major: u32, minor: u32, build: u32) -> Self {
        Self {
            major,
            minor,
            build,
            is_win11_or_later: major > 10 || (major == 10 && build >= WIN11_MIN_BUILD),
        }
    }
}

/// 通过 `ntdll!RtlGetVersion` 准确探测当前 Windows 版本与 Build 号（不受兼容性清单伪装影响）。
pub fn detect_windows_build() -> OsBuildInfo {
    let mut info = OSVERSIONINFOW {
        dwOSVersionInfoSize: size_of::<OSVERSIONINFOW>() as u32,
        ..Default::default()
    };
    // SAFETY: `info` 已按 Win32/NT 规范将 `dwOSVersionInfoSize` 设为结构体大小并清零其余字段。
    let status = unsafe { RtlGetVersion(&mut info) };
    if status == 0 {
        OsBuildInfo::from_versions(info.dwMajorVersion, info.dwMinorVersion, info.dwBuildNumber)
    } else {
        OsBuildInfo::from_versions(0, 0, 0)
    }
}

/// 已定位的外壳扩展交付产物路径集合。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellArtifacts {
    /// 主程序 `uninstaller.exe` 候选路径
    pub exe_path: Option<PathBuf>,
    /// COM 外壳扩展 `uninstaller_shell.dll` 候选路径
    pub dll_path: Option<PathBuf>,
    /// 稀疏包 `FastUninstaller.ShellExtension.msix` 候选路径
    pub sparse_msix_path: Option<PathBuf>,
    /// 作为 `ExternalLocation` 注册的外部应用根目录
    pub external_location_dir: Option<PathBuf>,
}

impl ShellArtifacts {
    /// 检查 `uninstaller.exe` 是否实际存在于磁盘。
    pub fn exe_exists(&self) -> bool {
        self.exe_path.as_ref().is_some_and(|p| p.is_file())
    }

    /// 检查 `uninstaller_shell.dll` 是否实际存在于磁盘。
    pub fn dll_exists(&self) -> bool {
        self.dll_path.as_ref().is_some_and(|p| p.is_file())
    }

    /// 检查稀疏包 `.msix` 是否实际存在于磁盘。
    pub fn msix_exists(&self) -> bool {
        self.sparse_msix_path.as_ref().is_some_and(|p| p.is_file())
    }
}

/// 定位与主程序同目录（或指定覆盖目录）下的 `uninstaller.exe`、`uninstaller_shell.dll` 与稀疏包 `.msix`。
pub fn locate_shell_dll_and_exe(base_dir_override: Option<&Path>) -> ShellArtifacts {
    let base_dir = base_dir_override.map(PathBuf::from).or_else(|| {
        std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(Path::to_path_buf))
    });

    let Some(dir) = base_dir else {
        return ShellArtifacts {
            exe_path: None,
            dll_path: None,
            sparse_msix_path: None,
            external_location_dir: None,
        };
    };

    ShellArtifacts {
        exe_path: Some(dir.join(DEFAULT_APP_EXE_NAME)),
        dll_path: Some(dir.join(DEFAULT_SHELL_DLL_NAME)),
        sparse_msix_path: Some(dir.join(DEFAULT_SPARSE_MSIX_NAME)),
        external_location_dir: Some(dir),
    }
}

/// `AppxManifest.xml` 模板渲染配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestConfig {
    /// 包标识名（`<Identity Name="..." />`）
    pub package_name: String,
    /// 发布者 DN（须与签名证书 Subject 完全一致，如 `CN=FastUninstallerDev`）
    pub publisher: String,
    /// 四段式 MSIX 版本号（如 `0.1.0.0`）
    pub version: String,
    /// 目标架构（`x64` / `arm64` / `x86`）
    pub architecture: String,
    /// 包显示名称
    pub display_name: String,
    /// 发布者显示名称
    pub publisher_display_name: String,
    /// Store Logo 相对路径
    pub logo_path: String,
    /// 150x150 磁贴图标相对路径
    pub med_tile_logo: String,
    /// 44x44 应用列表图标相对路径
    pub app_list_logo: String,
    /// 外部目录中主程序相对路径
    pub executable: String,
    /// 外部目录中外壳扩展 DLL 相对路径
    pub shell_dll_path: String,
    /// 根菜单 CLSID（可含或不含花括号，渲染时自动规范为无花括号大写格式）
    pub clsid_menu: String,
    /// 子命令 1 CLSID
    pub clsid_unlock: String,
    /// 子命令 2 CLSID
    pub clsid_locate: String,
}

impl Default for ManifestConfig {
    fn default() -> Self {
        let arch = if cfg!(target_arch = "aarch64") {
            "arm64"
        } else if cfg!(target_arch = "x86") {
            "x86"
        } else {
            "x64"
        };
        Self {
            package_name: SHELL_PACKAGE_NAME.to_owned(),
            publisher: DEFAULT_DEV_PUBLISHER.to_owned(),
            version: DEFAULT_SHELL_PACKAGE_VERSION.to_owned(),
            architecture: arch.to_owned(),
            display_name: "Fast Uninstaller".to_owned(),
            publisher_display_name: "Fast Uninstaller".to_owned(),
            logo_path: r"Assets\StoreLogo.png".to_owned(),
            med_tile_logo: r"Assets\MedTile.png".to_owned(),
            app_list_logo: r"Assets\AppList.png".to_owned(),
            executable: DEFAULT_APP_EXE_NAME.to_owned(),
            shell_dll_path: DEFAULT_SHELL_DLL_NAME.to_owned(),
            clsid_menu: CLSID_FAST_UNINSTALLER_MENU_STR.to_owned(),
            clsid_unlock: CLSID_UNLOCK_SUBCOMMAND_STR.to_owned(),
            clsid_locate: CLSID_LOCATE_SUBCOMMAND_STR.to_owned(),
        }
    }
}

/// `AppxManifest.xml` 结构校验报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestValidationReport {
    /// 清单中的包标识名
    pub package_name: String,
    /// 清单中的发布者 DN
    pub publisher: String,
    /// 清单中的版本号
    pub version: String,
    /// 是否声明 `<uap10:AllowExternalContent>true</uap10:AllowExternalContent>`
    pub allow_external_content: bool,
    /// `com:SurrogateServer` 下注册的 CLSID 列表
    pub registered_com_clsids: Vec<String>,
    /// `windows.fileExplorerContextMenus` 绑定的 `(ItemType, VerbId, Clsid)` 三元组列表
    pub context_menu_bindings: Vec<(String, String, String)>,
}

/// 渲染 `AppxManifest.xml` 并执行完整 XML 解析与语义校验。
pub fn render_appx_manifest(cfg: &ManifestConfig) -> Result<String, ShellRegError> {
    validate_non_empty("package_name", &cfg.package_name)?;
    validate_non_empty("publisher", &cfg.publisher)?;
    validate_four_part_version(&cfg.version)?;
    validate_non_empty("architecture", &cfg.architecture)?;
    validate_non_empty("display_name", &cfg.display_name)?;
    validate_non_empty("publisher_display_name", &cfg.publisher_display_name)?;
    validate_non_empty("logo_path", &cfg.logo_path)?;
    validate_non_empty("med_tile_logo", &cfg.med_tile_logo)?;
    validate_non_empty("app_list_logo", &cfg.app_list_logo)?;
    validate_non_empty("executable", &cfg.executable)?;
    validate_non_empty("shell_dll_path", &cfg.shell_dll_path)?;

    let clsid_menu = normalize_bare_guid(&cfg.clsid_menu)?;
    let clsid_unlock = normalize_bare_guid(&cfg.clsid_unlock)?;
    let clsid_locate = normalize_bare_guid(&cfg.clsid_locate)?;

    let rendered = APPX_MANIFEST_TEMPLATE
        .replace("__PACKAGE_NAME__", &escape_xml_value(&cfg.package_name))
        .replace("__PUBLISHER__", &escape_xml_value(&cfg.publisher))
        .replace("__VERSION__", &escape_xml_value(&cfg.version))
        .replace("__ARCH__", &escape_xml_value(&cfg.architecture))
        .replace("__DISPLAY_NAME__", &escape_xml_value(&cfg.display_name))
        .replace(
            "__PUBLISHER_DISPLAY_NAME__",
            &escape_xml_value(&cfg.publisher_display_name),
        )
        .replace("__LOGO_PATH__", &escape_xml_value(&cfg.logo_path))
        .replace("__MED_TILE_LOGO__", &escape_xml_value(&cfg.med_tile_logo))
        .replace("__APP_LIST_LOGO__", &escape_xml_value(&cfg.app_list_logo))
        .replace("__EXECUTABLE__", &escape_xml_value(&cfg.executable))
        .replace("__SHELL_DLL_PATH__", &escape_xml_value(&cfg.shell_dll_path))
        .replace("__CLSID_MENU__", &clsid_menu)
        .replace("__CLSID_UNLOCK__", &clsid_unlock)
        .replace("__CLSID_LOCATE__", &clsid_locate);

    let _ = validate_appx_manifest_xml(&rendered)?;
    Ok(rendered)
}

/// 使用 `roxmltree` 校验 `AppxManifest.xml` 是否包含稀疏包与 Win11 右键菜单全部必需节点。
pub fn validate_appx_manifest_xml(xml: &str) -> Result<ManifestValidationReport, ShellRegError> {
    let doc = roxmltree::Document::parse(xml)
        .map_err(|e| ShellRegError::XmlParse(format!("XML 语法解析错误：{e}")))?;

    let mut package_name = String::new();
    let mut publisher = String::new();
    let mut version = String::new();
    let mut allow_external_content = false;
    let mut has_com_server = false;
    let mut has_surrogate_server = false;
    let mut registered_com_clsids = Vec::new();
    let mut has_context_menu_ext = false;
    let mut context_menu_bindings = Vec::new();

    for node in doc.descendants().filter(|n| n.is_element()) {
        match node.tag_name().name() {
            "Identity" => {
                package_name = node.attribute("Name").unwrap_or_default().trim().to_owned();
                publisher = node
                    .attribute("Publisher")
                    .unwrap_or_default()
                    .trim()
                    .to_owned();
                version = node
                    .attribute("Version")
                    .unwrap_or_default()
                    .trim()
                    .to_owned();
            }
            "AllowExternalContent" => {
                let txt = node.text().map(str::trim).unwrap_or_default();
                allow_external_content = txt.eq_ignore_ascii_case("true");
            }
            "Extension" => {
                let category = node.attribute("Category").unwrap_or_default().trim();
                if category == "windows.comServer" {
                    has_com_server = true;
                    for sub in node.descendants().filter(|n| n.is_element()) {
                        match sub.tag_name().name() {
                            "SurrogateServer" => has_surrogate_server = true,
                            "Class" => {
                                let id = sub.attribute("Id").unwrap_or_default().trim();
                                let path = sub.attribute("Path").unwrap_or_default().trim();
                                if !id.is_empty() && !path.is_empty() {
                                    registered_com_clsids.push(id.to_owned());
                                }
                            }
                            _ => {}
                        }
                    }
                } else if category == "windows.fileExplorerContextMenus" {
                    has_context_menu_ext = true;
                    for item_type in node
                        .descendants()
                        .filter(|n| n.is_element() && n.tag_name().name() == "ItemType")
                    {
                        let ty = item_type.attribute("Type").unwrap_or_default().trim();
                        for verb in item_type
                            .children()
                            .filter(|c| c.is_element() && c.tag_name().name() == "Verb")
                        {
                            let verb_id = verb.attribute("Id").unwrap_or_default().trim();
                            let clsid = verb.attribute("Clsid").unwrap_or_default().trim();
                            if !ty.is_empty() && !verb_id.is_empty() && !clsid.is_empty() {
                                context_menu_bindings.push((
                                    ty.to_owned(),
                                    verb_id.to_owned(),
                                    clsid.to_owned(),
                                ));
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    if package_name.is_empty() || publisher.is_empty() || version.is_empty() {
        return Err(ShellRegError::XmlParse(
            "缺少有效的 <Identity Name/Publisher/Version> 属性".to_owned(),
        ));
    }
    if !allow_external_content {
        return Err(ShellRegError::XmlParse(
            "稀疏包清单必须包含 <uap10:AllowExternalContent>true</uap10:AllowExternalContent>"
                .to_owned(),
        ));
    }
    if !has_com_server || !has_surrogate_server || registered_com_clsids.is_empty() {
        return Err(ShellRegError::XmlParse(
            "缺少有效的 windows.comServer / com:SurrogateServer / com:Class 注册节点".to_owned(),
        ));
    }
    if !has_context_menu_ext {
        return Err(ShellRegError::XmlParse(
            "缺少 windows.fileExplorerContextMenus 扩展节点".to_owned(),
        ));
    }

    for required_type in ["*", "Directory"] {
        if !context_menu_bindings
            .iter()
            .any(|(t, _, _)| t == required_type)
        {
            return Err(ShellRegError::XmlParse(format!(
                "windows.fileExplorerContextMenus 缺少对 `{required_type}` 的 Verb 绑定"
            )));
        }
    }

    for (ty, _, clsid) in &context_menu_bindings {
        if !is_valid_context_menu_item_type(ty) {
            return Err(ShellRegError::XmlParse(format!(
                "windows.fileExplorerContextMenus 的 ItemType Type=`{ty}` 不符合 MSIX 清单规范（仅允许 `*`、`Directory`、`Directory\\Background` 或 `.ext`）"
            )));
        }
        if !clsid.starts_with("__")
            && !registered_com_clsids
                .iter()
                .any(|c| c.eq_ignore_ascii_case(clsid))
        {
            return Err(ShellRegError::XmlParse(format!(
                "右键菜单 Verb 引用的 CLSID `{clsid}` 未在 com:SurrogateServer 中注册"
            )));
        }
    }

    Ok(ManifestValidationReport {
        package_name,
        publisher,
        version,
        allow_external_content,
        registered_com_clsids,
        context_menu_bindings,
    })
}

/// 开发环境自签名稀疏包构建与证书部署指南配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevCertPackageScriptConfig {
    /// 证书主体 Distinguished Name（须与 `AppxManifest.xml` 中 `Publisher` 完全一致）
    pub publisher_subject: String,
    /// 打包源目录（需包含渲染后的 `AppxManifest.xml` 与 `Assets\` 图标占位）
    pub manifest_staging_dir: PathBuf,
    /// 输出的 `.msix` 稀疏包文件路径
    pub output_msix_path: PathBuf,
    /// 输出的开发自签名 `.cer` 公钥证书路径
    pub output_cer_path: PathBuf,
    /// 外部应用二进制所在目录（含 `uninstaller.exe` 与 `uninstaller_shell.dll`）
    pub external_location_dir: PathBuf,
}

/// 开发阶段稀疏包打包、签名与受信任证书导入 PowerShell 脚本生成结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevCertAndPackageGuide {
    /// 完整可执行的 PowerShell 参考脚本（不自动执行，供开发/打包阶段手动运行）
    pub powershell_script: String,
    /// 按步骤拆分的简体中文说明与对应命令
    pub steps: Vec<String>,
}

/// 生成开发/测试环境创建自签名代码签名证书、打包 Sparse `.msix` 并注册的 PowerShell 命令指南。
///
/// 注意：本函数仅构建命令行字符串，绝不在运行期自动修改 `Cert:\CurrentUser\Root` 或系统证书存储。
pub fn build_dev_sparse_package_commands(
    cfg: &DevCertPackageScriptConfig,
) -> Result<DevCertAndPackageGuide, ShellRegError> {
    validate_non_empty("publisher_subject", &cfg.publisher_subject)?;
    let staging = cfg.manifest_staging_dir.to_string_lossy();
    let msix = cfg.output_msix_path.to_string_lossy();
    let cer = cfg.output_cer_path.to_string_lossy();
    let ext = cfg.external_location_dir.to_string_lossy();
    if staging.trim().is_empty()
        || msix.trim().is_empty()
        || cer.trim().is_empty()
        || ext.trim().is_empty()
    {
        return Err(ShellRegError::InvalidArgument(
            "打包与证书生成路径不能为空".to_owned(),
        ));
    }

    let subject_q = ps_single_quote(&cfg.publisher_subject);
    let staging_q = ps_single_quote(&staging);
    let msix_q = ps_single_quote(&msix);
    let cer_q = ps_single_quote(&cer);
    let ext_q = ps_single_quote(&ext);

    let step1 = format!(
        "$cert = New-SelfSignedCertificate -Type Custom -Subject {subject_q} -KeyUsage DigitalSignature -FriendlyName 'Fast Uninstaller Dev Shell' -CertStoreLocation 'Cert:\\CurrentUser\\My' -TextExtension @('2.5.29.37={{text}}1.3.6.1.5.5.7.3.3', '2.5.29.19={{text}}')"
    );
    let step2 = format!("Export-Certificate -Cert $cert -FilePath {cer_q} -Force");
    let step3 = format!(
        "Import-Certificate -FilePath {cer_q} -CertStoreLocation 'Cert:\\CurrentUser\\Root'"
    );
    let step4 = format!("MakeAppx.exe pack /d {staging_q} /p {msix_q} /nv");
    let step5_clean = format!("SignTool.exe sign /fd SHA256 /sha1 $cert.Thumbprint {msix_q}");
    let step6 = format!("Add-AppxPackage -Path {msix_q} -ExternalLocation {ext_q}");

    let powershell_script = format!(
        "# Fast Uninstaller Win11 Sparse Package 开发打包与本地测试证书指南\n\
         # 前置准备：将渲染后的 AppxManifest.xml 及 Assets\\(StoreLogo|MedTile|AppList).png 放入 {staging_q}\n\
         # 1) 创建自签名代码签名证书（主体须与 AppxManifest.xml Publisher 一致）\n\
         {step1}\n\n\
         # 2) 导出公钥 .cer 并信任到当前用户受信任根证书颁发机构（仅手工开发调试时运行）\n\
         {step2}\n\
         {step3}\n\n\
         # 3) 使用 Windows SDK MakeAppx 与 SignTool 打包并签名稀疏包（/nv 跳过外部可执行文件存在性校验）\n\
         {step4}\n\
         {step5_clean}\n\n\
         # 4) 以当前用户注册稀疏包并绑定外部程序目录\n\
         {step6}\n\n\
         # 5) 如需卸载开发稀疏包：Get-AppxPackage FastUninstaller.ShellExtension | Remove-AppxPackage\n"
    );

    Ok(DevCertAndPackageGuide {
        powershell_script,
        steps: vec![
            format!("1. 生成开发自签名证书：{step1}"),
            format!("2. 导出公钥证书：{step2}"),
            format!("3. 导入到 CurrentUser\\Root：{step3}"),
            format!("4. 打包 Sparse MSIX：{step4}"),
            format!("5. SHA256 签名：{step5_clean}"),
            format!("6. 注册稀疏包与 ExternalLocation：{step6}"),
        ],
    })
}

/// 将本地磁盘或 UNC 路径转换为标准 `file://` URI（供 `Windows.Foundation.Uri` 与 `PackageManager` 使用）。
pub fn path_to_file_uri(path: &Path) -> Result<String, ShellRegError> {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ShellRegError::InvalidArgument(
            "待转换为 file:// URI 的路径不能为空".to_owned(),
        ));
    }

    let normalized = if let Some(rest) = strip_prefix_ci(trimmed, r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = strip_prefix_ci(trimmed, r"\\?\") {
        rest.to_owned()
    } else {
        trimmed.to_owned()
    };

    let slash_path = normalized.replace('\\', "/");
    if let Some(unc_tail) = slash_path.strip_prefix("//") {
        if unc_tail.trim().is_empty() {
            return Err(ShellRegError::InvalidArgument(format!(
                "无效的 UNC 路径：{trimmed}"
            )));
        }
        return Ok(format!("file://{}", percent_encode_uri_path(unc_tail)));
    }

    let with_leading_slash = if slash_path.starts_with('/') {
        slash_path
    } else {
        format!("/{slash_path}")
    };
    Ok(format!(
        "file://{}",
        percent_encode_uri_path(&with_leading_slash)
    ))
}

/// Win11 稀疏包直接注册参数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SparseRegisterOptions {
    /// 稀疏包 `.msix` 文件路径
    pub msix_path: PathBuf,
    /// 外部应用目录（包含 `uninstaller.exe` 与 `uninstaller_shell.dll`）
    pub external_location_dir: PathBuf,
    /// 演练模式：`true` 时只做前置校验与 URI 构造，绝不实际调用 `PackageManager`
    pub dry_run: bool,
    /// 可选：操作系统版本覆盖（单元测试模拟 Win10/Win11 用）
    pub os_build_override: Option<OsBuildInfo>,
}

/// 稀疏包部署或演练执行结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SparsePackageDeployResult {
    /// 目标包的 `file:///` URI
    pub package_uri: String,
    /// `ExternalLocationUri` 对应的 `file:///` URI
    pub external_location_uri: String,
    /// 是否为演练模式
    pub dry_run: bool,
    /// 是否已真实完成注册
    pub registered: bool,
    /// 若已安装或可识别到的 `PackageFullName`
    pub package_full_name: Option<String>,
    /// 简体中文结果说明
    pub message: String,
}

/// 稀疏包卸载或演练结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SparsePackageRemoveResult {
    /// 请求匹配的包名或 `PackageFullName`
    pub query: String,
    /// 匹配到的已安装包 `PackageFullName` 列表
    pub matched_full_names: Vec<String>,
    /// 是否为演练模式
    pub dry_run: bool,
    /// 是否已真实移除
    pub removed: bool,
    /// 简体中文结果说明
    pub message: String,
}

/// 使用 `PackageManager::AddPackageByUriAsync` + `AddPackageOptions::SetExternalLocationUri` 注册 Win11 稀疏包。
pub fn register_win11_sparse_package(
    options: &SparseRegisterOptions,
) -> Result<SparsePackageDeployResult, ShellRegError> {
    register_win11_sparse_package_with_progress::<fn(u32)>(options, None)
}

/// 带进度回调（`0..=100`）注册 Win11 稀疏包，支持 `dry_run` 模式。
pub fn register_win11_sparse_package_with_progress<F>(
    options: &SparseRegisterOptions,
    on_progress: Option<F>,
) -> Result<SparsePackageDeployResult, ShellRegError>
where
    F: Fn(u32) + Send + Sync + 'static,
{
    let os = options
        .os_build_override
        .unwrap_or_else(detect_windows_build);
    if !os.is_win11_or_later {
        return Err(ShellRegError::DeploymentFailed {
            code: 0x8007_0032,
            message: format!(
                "当前系统版本 {}.{}.{} 低于 Windows 11（Build 22000+），不支持 Sparse Package 原生右键菜单",
                os.major, os.minor, os.build
            ),
        });
    }

    if !options.external_location_dir.is_dir() {
        return Err(ShellRegError::InvalidArgument(format!(
            "ExternalLocation 目录不存在：{}",
            options.external_location_dir.display()
        )));
    }

    let dll_candidate = options.external_location_dir.join(DEFAULT_SHELL_DLL_NAME);
    if !dll_candidate.is_file() {
        return Err(ShellRegError::InvalidArgument(format!(
            "未在 ExternalLocation 目录找到外壳扩展 DLL：{}",
            dll_candidate.display()
        )));
    }

    if !options.msix_path.is_file() {
        return Err(ShellRegError::InvalidArgument(format!(
            "稀疏包文件不存在：{}",
            options.msix_path.display()
        )));
    }

    let abs_msix =
        std::path::absolute(&options.msix_path).unwrap_or_else(|_| options.msix_path.clone());
    let abs_ext = std::path::absolute(&options.external_location_dir)
        .unwrap_or_else(|_| options.external_location_dir.clone());
    let package_uri = path_to_file_uri(&abs_msix)?;
    let external_location_uri = path_to_file_uri(&abs_ext)?;

    if options.dry_run {
        if let Some(cb) = on_progress {
            cb(100);
        }
        return Ok(SparsePackageDeployResult {
            package_uri: package_uri.clone(),
            external_location_uri: external_location_uri.clone(),
            dry_run: true,
            registered: false,
            package_full_name: None,
            message: format!(
                "[演练模式] 将调用 PackageManager::AddPackageByUriAsync({package_uri}, ExternalLocation={external_location_uri})"
            ),
        });
    }

    let sig = verify_file_signature(&options.msix_path);
    match sig {
        Ok(res) if res.status == SignatureStatus::Valid => {}
        Ok(res) => {
            return Err(ShellRegError::DeploymentFailed {
                code: 0x800B_0109,
                message: format!(
                    "稀疏包签名状态为 {:?}（需先信任签名证书到当前用户受信任根存储）",
                    res.status
                ),
            });
        }
        Err(err) => {
            return Err(ShellRegError::DeploymentFailed {
                code: 0x800B_0100,
                message: format!("校验稀疏包数字签名失败：{err}"),
            });
        }
    }

    let _ro = RoInitGuard::new()?;
    let pm = PackageManager::new().map_err(|e| ShellRegError::WinRt {
        context: "PackageManager::new",
        message: e.to_string(),
    })?;

    let pkg_winrt_uri =
        Uri::CreateUri(&HSTRING::from(&package_uri)).map_err(|e| ShellRegError::WinRt {
            context: "Uri::CreateUri(package_uri)",
            message: e.to_string(),
        })?;
    let ext_winrt_uri = Uri::CreateUri(&HSTRING::from(&external_location_uri)).map_err(|e| {
        ShellRegError::WinRt {
            context: "Uri::CreateUri(external_location_uri)",
            message: e.to_string(),
        }
    })?;

    let add_opts = AddPackageOptions::new().map_err(|e| ShellRegError::WinRt {
        context: "AddPackageOptions::new",
        message: e.to_string(),
    })?;
    add_opts
        .SetExternalLocationUri(&ext_winrt_uri)
        .map_err(|e| ShellRegError::WinRt {
            context: "AddPackageOptions::SetExternalLocationUri",
            message: e.to_string(),
        })?;
    let _ = add_opts.SetForceUpdateFromAnyVersion(true);

    let op = pm
        .AddPackageByUriAsync(&pkg_winrt_uri, &add_opts)
        .map_err(|e| ShellRegError::WinRt {
            context: "PackageManager::AddPackageByUriAsync",
            message: e.to_string(),
        })?;

    if let Some(cb) = on_progress {
        let handler = AsyncOperationProgressHandler::new(move |_, progress: DeploymentProgress| {
            cb(progress.percentage);
            Ok(())
        });
        let _ = op.SetProgress(&handler);
    }

    let deploy_result = op.join().map_err(|e| ShellRegError::WinRt {
        context: "AddPackageByUriAsync::join",
        message: e.to_string(),
    })?;

    let ext_hr = deploy_result.ExtendedErrorCode().unwrap_or_default();
    if ext_hr.is_err() {
        let text = deploy_result
            .ErrorText()
            .map(|s| s.to_string_lossy())
            .unwrap_or_default();
        return Err(ShellRegError::DeploymentFailed {
            code: ext_hr.0 as u32,
            message: if text.is_empty() {
                ext_hr.message()
            } else {
                text
            },
        });
    }

    let installed_full = find_installed_package_full_name_with_pm(&pm, SHELL_PACKAGE_NAME);
    Ok(SparsePackageDeployResult {
        package_uri,
        external_location_uri,
        dry_run: false,
        registered: true,
        package_full_name: installed_full,
        message: "已成功注册 Win11 原生一级右键菜单稀疏包".to_owned(),
    })
}

/// 卸载指定包标识名（或完整 `PackageFullName`）的 Win11 稀疏包，支持 `dry_run` 模式。
pub fn unregister_win11_sparse_package(
    package_name_or_full_name: &str,
    dry_run: bool,
) -> Result<SparsePackageRemoveResult, ShellRegError> {
    let query = package_name_or_full_name.trim();
    if query.is_empty() {
        return Err(ShellRegError::InvalidArgument(
            "待卸载的稀疏包名称不能为空".to_owned(),
        ));
    }

    let _ro = RoInitGuard::new()?;
    let pm = PackageManager::new().map_err(|e| ShellRegError::WinRt {
        context: "PackageManager::new",
        message: e.to_string(),
    })?;
    let matched = find_matching_package_full_names(&pm, query)?;

    if matched.is_empty() {
        return Ok(SparsePackageRemoveResult {
            query: query.to_owned(),
            matched_full_names: Vec::new(),
            dry_run,
            removed: false,
            message: format!("当前用户未安装匹配的稀疏包 `{query}`，无需卸载"),
        });
    }

    if dry_run {
        return Ok(SparsePackageRemoveResult {
            query: query.to_owned(),
            matched_full_names: matched.clone(),
            dry_run: true,
            removed: false,
            message: format!(
                "[演练模式] 将调用 PackageManager::RemovePackageAsync 卸载：{}",
                matched.join(", ")
            ),
        });
    }

    for full_name in &matched {
        let op = pm
            .RemovePackageAsync(&HSTRING::from(full_name))
            .map_err(|e| ShellRegError::WinRt {
                context: "PackageManager::RemovePackageAsync",
                message: e.to_string(),
            })?;
        let res = op.join().map_err(|e| ShellRegError::WinRt {
            context: "RemovePackageAsync::join",
            message: e.to_string(),
        })?;
        let ext_hr = res.ExtendedErrorCode().unwrap_or_default();
        if ext_hr.is_err() {
            let text = res
                .ErrorText()
                .map(|s| s.to_string_lossy())
                .unwrap_or_default();
            return Err(ShellRegError::DeploymentFailed {
                code: ext_hr.0 as u32,
                message: if text.is_empty() {
                    ext_hr.message()
                } else {
                    text
                },
            });
        }
    }

    Ok(SparsePackageRemoveResult {
        query: query.to_owned(),
        matched_full_names: matched.clone(),
        dry_run: false,
        removed: true,
        message: format!("已卸载 Win11 稀疏包：{}", matched.join(", ")),
    })
}

/// Win11 原生右键菜单开关与回退统一参数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Win11ContextMenuOptions {
    /// 主程序 `uninstaller.exe` 路径
    pub exe_path: PathBuf,
    /// 可选：COM 外壳扩展 DLL 路径（未指定时默认使用 `exe_path` 同目录 `uninstaller_shell.dll`）
    pub dll_path: Option<PathBuf>,
    /// 可选：稀疏包 `.msix` 路径（未指定时默认使用 `exe_path` 同目录 `FastUninstaller.ShellExtension.msix`）
    pub msix_path: Option<PathBuf>,
    /// 可选：稀疏包 `ExternalLocation` 目录（未指定时默认使用 `exe_path` 所在目录）
    pub external_location_dir: Option<PathBuf>,
    /// 稀疏包标识名（默认 [`SHELL_PACKAGE_NAME`]）
    pub package_name: String,
    /// 经典 HKCU 回退根路径（生产环境为 `Software\Classes`，测试请使用 `Software\FastUninstallerTest\<id>\Classes`）
    pub hkcu_classes_root: String,
    /// 修改注册表后是否调用 `SHChangeNotify(SHCNE_ASSOCCHANGED)`（单元测试应为 `false`）
    pub notify_shell: bool,
    /// 演练模式：`true` 时既不修改 `PackageManager` 也不写入注册表
    pub dry_run: bool,
    /// 当稀疏包不可用或部署失败时是否自动回退到 P3-2 经典 HKCU 菜单（默认 `true`）
    pub fallback_on_sparse_failure: bool,
    /// 可选：操作系统版本覆盖（单元测试用）
    pub os_build_override: Option<OsBuildInfo>,
}

impl Win11ContextMenuOptions {
    /// 根据主程序路径构造生产环境默认配置。
    pub fn for_exe(exe_path: PathBuf) -> Self {
        let dir = exe_path.parent().map(Path::to_path_buf);
        Self {
            dll_path: dir.as_ref().map(|d| d.join(DEFAULT_SHELL_DLL_NAME)),
            msix_path: dir.as_ref().map(|d| d.join(DEFAULT_SPARSE_MSIX_NAME)),
            external_location_dir: dir,
            exe_path,
            package_name: SHELL_PACKAGE_NAME.to_owned(),
            hkcu_classes_root: DEFAULT_CLASSES_ROOT.to_owned(),
            notify_shell: true,
            dry_run: false,
            fallback_on_sparse_failure: true,
            os_build_override: None,
        }
    }

    fn resolved_dll_path(&self) -> PathBuf {
        self.dll_path
            .clone()
            .unwrap_or_else(|| self.resolved_external_dir().join(DEFAULT_SHELL_DLL_NAME))
    }

    fn resolved_msix_path(&self) -> PathBuf {
        self.msix_path
            .clone()
            .unwrap_or_else(|| self.resolved_external_dir().join(DEFAULT_SPARSE_MSIX_NAME))
    }

    fn resolved_external_dir(&self) -> PathBuf {
        self.external_location_dir.clone().unwrap_or_else(|| {
            self.exe_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_default()
        })
    }
}

/// Win11 原生一级右键菜单前置条件检测报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Win11ShellPrerequisites {
    /// 探测到的 Windows 版本信息
    pub os_build: OsBuildInfo,
    /// 是否满足 Windows 11 Build 22000+
    pub is_win11: bool,
    /// `uninstaller.exe` 是否存在
    pub app_exe_present: bool,
    /// `uninstaller_shell.dll` 是否存在
    pub shell_dll_present: bool,
    /// 稀疏包 `.msix` 是否存在
    pub sparse_msix_present: bool,
    /// 稀疏包 `.msix` 数字签名是否已被当前机器/用户受信任根接收
    pub msix_signature_trusted: bool,
    /// 稀疏包签名具体状态（若存在 `.msix`）
    pub msix_signature_status: Option<SignatureStatus>,
    /// 当前用户已安装的稀疏包 `PackageFullName`（若已安装）
    pub installed_package_full_name: Option<String>,
    /// 当前经典 HKCU 右键菜单注册状态
    pub classic_fallback_status: ContextMenuStatus,
}

impl Win11ShellPrerequisites {
    /// 当所有系统、产物与信任签名条件均满足时返回 `true`。
    pub fn ready_for_sparse_package(&self) -> bool {
        self.is_win11
            && self.app_exe_present
            && self.shell_dll_present
            && self.sparse_msix_present
            && self.msix_signature_trusted
    }

    /// 返回当前阻碍 Win11 稀疏包注册的全部中文原因列表。
    pub fn blocking_reasons(&self) -> Vec<String> {
        let mut reasons = Vec::new();
        if !self.is_win11 {
            reasons.push(format!(
                "当前系统 {}.{}.{} 不满足 Windows 11（Build 22000+）要求",
                self.os_build.major, self.os_build.minor, self.os_build.build
            ));
        }
        if !self.app_exe_present {
            reasons.push("未找到主程序 uninstaller.exe".to_owned());
        }
        if !self.shell_dll_present {
            reasons.push("未找到 COM 外壳扩展 uninstaller_shell.dll".to_owned());
        }
        if !self.sparse_msix_present {
            reasons.push("未找到已打包的稀疏包 FastUninstaller.ShellExtension.msix".to_owned());
        } else if !self.msix_signature_trusted {
            let status_desc = self
                .msix_signature_status
                .map_or_else(|| "未知".to_owned(), |s| format!("{s:?}"));
            reasons.push(format!(
                "稀疏包 .msix 签名未受信任（状态：{status_desc}），需先签名并导入开发测试证书"
            ));
        }
        reasons
    }
}

/// 检测 Win11 稀疏包所需的系统版本、二进制产物、签名信任链与现有注册状态（只读操作）。
pub fn detect_win11_shell_prerequisites(
    options: &Win11ContextMenuOptions,
) -> Win11ShellPrerequisites {
    let os_build = options
        .os_build_override
        .unwrap_or_else(detect_windows_build);
    let app_exe_present = options.exe_path.is_file();
    let dll_path = options.resolved_dll_path();
    let shell_dll_present = dll_path.is_file();
    let msix_path = options.resolved_msix_path();
    let sparse_msix_present = msix_path.is_file();

    let (msix_signature_trusted, msix_signature_status) = if sparse_msix_present {
        match verify_file_signature(&msix_path) {
            Ok(res) => (res.status == SignatureStatus::Valid, Some(res.status)),
            Err(_) => (false, Some(SignatureStatus::Unknown)),
        }
    } else {
        (false, None)
    };

    let installed_package_full_name = query_installed_package_full_name(&options.package_name);
    let classic_fallback_status = query_explorer_context_menu_status_at(&options.hkcu_classes_root);

    Win11ShellPrerequisites {
        os_build,
        is_win11: os_build.is_win11_or_later,
        app_exe_present,
        shell_dll_present,
        sparse_msix_present,
        msix_signature_trusted,
        msix_signature_status,
        installed_package_full_name,
        classic_fallback_status,
    }
}

/// 右键菜单启用后的实际生效模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellMenuActiveMode {
    /// Win11 Sparse Package 原生一级右键菜单已生效
    Win11SparsePackage,
    /// 已回退启用 P3-2 经典 HKCU 静态右键菜单
    ClassicHkcuFallback,
    /// 演练模式下计划执行 Win11 稀疏包注册
    DryRunPlannedSparse,
    /// 已全部禁用或卸载
    Disabled,
}

/// 启用或禁用 Win11 右键菜单后的统一结果报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellMenuRegistrationOutcome {
    /// 当前实际生效模式
    pub mode: ShellMenuActiveMode,
    /// 是否为演练模式
    pub dry_run: bool,
    /// Win11 稀疏包是否已注册
    pub sparse_registered: bool,
    /// 经典 HKCU 菜单回退是否已注册
    pub classic_fallback_registered: bool,
    /// 已注册的稀疏包 `PackageFullName`（若有）
    pub package_full_name: Option<String>,
    /// 若触发了回退，记录具体的简体中文回退原因
    pub fallback_reason: Option<String>,
    /// 经典 HKCU 注册表菜单当前状态
    pub classic_status: Option<ContextMenuStatus>,
    /// 面向界面与日志的简体中文总结信息
    pub summary_message: String,
}

/// 当前 Win11 与经典右键菜单整体状态快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Win11MenuStatus {
    /// 稀疏包是否已安装
    pub sparse_installed: bool,
    /// 已安装的稀疏包 `PackageFullName`
    pub package_full_name: Option<String>,
    /// 经典 HKCU 菜单状态
    pub classic_status: ContextMenuStatus,
    /// 前置条件诊断详情
    pub prerequisites: Win11ShellPrerequisites,
}

impl Win11MenuStatus {
    /// 当 Win11 稀疏包已注册，或经典 HKCU 回退菜单已完整注册时返回 `true`。
    pub fn is_any_menu_enabled(&self) -> bool {
        self.sparse_installed || self.classic_status.is_fully_registered()
    }

    /// 返回当前实际生效的右键菜单模式。
    pub fn active_mode(&self) -> ShellMenuActiveMode {
        if self.sparse_installed {
            ShellMenuActiveMode::Win11SparsePackage
        } else if self.classic_status.is_fully_registered() {
            ShellMenuActiveMode::ClassicHkcuFallback
        } else {
            ShellMenuActiveMode::Disabled
        }
    }
}

/// 查询当前 Win11 稀疏包与经典 HKCU 右键菜单综合状态。
pub fn query_win11_context_menu_status(options: &Win11ContextMenuOptions) -> Win11MenuStatus {
    let prerequisites = detect_win11_shell_prerequisites(options);
    Win11MenuStatus {
        sparse_installed: prerequisites.installed_package_full_name.is_some(),
        package_full_name: prerequisites.installed_package_full_name.clone(),
        classic_status: prerequisites.classic_fallback_status.clone(),
        prerequisites,
    }
}

/// 启用 Win11 原生一级右键菜单；当系统版本不满足、缺少已签名稀疏包或部署失败时，
/// 自动回退到 P3-2 经典 HKCU 右键菜单（`HKCU\Software\Classes`）并完整记录回退原因。
pub fn enable_win11_context_menu_with_fallback(
    options: &Win11ContextMenuOptions,
) -> Result<ShellMenuRegistrationOutcome, ShellRegError> {
    let prereq = detect_win11_shell_prerequisites(options);
    let dll_path = options.resolved_dll_path();
    let msix_path = options.resolved_msix_path();
    let ext_dir = options.resolved_external_dir();

    if prereq.ready_for_sparse_package() {
        let sparse_opts = SparseRegisterOptions {
            msix_path,
            external_location_dir: ext_dir,
            dry_run: options.dry_run,
            os_build_override: options.os_build_override,
        };
        match register_win11_sparse_package(&sparse_opts) {
            Ok(deploy) => {
                if options.dry_run {
                    return Ok(ShellMenuRegistrationOutcome {
                        mode: ShellMenuActiveMode::DryRunPlannedSparse,
                        dry_run: true,
                        sparse_registered: false,
                        classic_fallback_registered: prereq
                            .classic_fallback_status
                            .is_fully_registered(),
                        package_full_name: prereq.installed_package_full_name,
                        fallback_reason: None,
                        classic_status: Some(prereq.classic_fallback_status),
                        summary_message: deploy.message,
                    });
                }
                let classic_after = if prereq.classic_fallback_status.file_entry_registered
                    || prereq.classic_fallback_status.directory_entry_registered
                {
                    let _ = unregister_explorer_context_menu_at(
                        &options.hkcu_classes_root,
                        options.notify_shell,
                    );
                    query_explorer_context_menu_status_at(&options.hkcu_classes_root)
                } else {
                    prereq.classic_fallback_status
                };
                return Ok(ShellMenuRegistrationOutcome {
                    mode: ShellMenuActiveMode::Win11SparsePackage,
                    dry_run: false,
                    sparse_registered: true,
                    classic_fallback_registered: classic_after.is_fully_registered(),
                    package_full_name: deploy.package_full_name,
                    fallback_reason: None,
                    classic_status: Some(classic_after),
                    summary_message: format!(
                        "已启用 Win11 原生一级右键菜单（COM DLL: {}）",
                        dll_path.display()
                    ),
                });
            }
            Err(err) => {
                if !options.fallback_on_sparse_failure {
                    return Err(err);
                }
                let reason = format!("Win11 稀疏包注册失败，已自动回退到经典 HKCU 菜单：{err}");
                return apply_classic_fallback(options, reason, prereq.classic_fallback_status);
            }
        }
    }

    let reasons = prereq.blocking_reasons();
    let combined_reason = if reasons.is_empty() {
        "未满足 Win11 稀疏包启用条件".to_owned()
    } else {
        reasons.join("；")
    };

    if !options.fallback_on_sparse_failure {
        return Err(ShellRegError::DeploymentFailed {
            code: 0x8000_4005,
            message: combined_reason,
        });
    }

    apply_classic_fallback(options, combined_reason, prereq.classic_fallback_status)
}

/// 关闭并清理 Win11 稀疏包及经典 HKCU 右键菜单（均支持幂等与 `dry_run`）。
pub fn disable_win11_context_menu(
    options: &Win11ContextMenuOptions,
) -> Result<ShellMenuRegistrationOutcome, ShellRegError> {
    if options.dry_run {
        let remove_res = unregister_win11_sparse_package(&options.package_name, true)?;
        let classic = query_explorer_context_menu_status_at(&options.hkcu_classes_root);
        return Ok(ShellMenuRegistrationOutcome {
            mode: ShellMenuActiveMode::Disabled,
            dry_run: true,
            sparse_registered: !remove_res.matched_full_names.is_empty(),
            classic_fallback_registered: classic.is_fully_registered(),
            package_full_name: remove_res.matched_full_names.into_iter().next(),
            fallback_reason: None,
            classic_status: Some(classic.clone()),
            summary_message: format!(
                "[演练模式] {}；并移除经典 HKCU 菜单（当前注册状态：{}）",
                remove_res.message,
                classic.is_fully_registered()
            ),
        });
    }

    let sparse_res = unregister_win11_sparse_package(&options.package_name, false);
    let hkcu_res =
        unregister_explorer_context_menu_at(&options.hkcu_classes_root, options.notify_shell);
    let _ = sparse_res?;
    hkcu_res?;

    let classic_after = query_explorer_context_menu_status_at(&options.hkcu_classes_root);
    Ok(ShellMenuRegistrationOutcome {
        mode: ShellMenuActiveMode::Disabled,
        dry_run: false,
        sparse_registered: false,
        classic_fallback_registered: classic_after.is_fully_registered(),
        package_full_name: None,
        fallback_reason: None,
        classic_status: Some(classic_after),
        summary_message: "已停用 Win11 原生右键菜单及经典 HKCU 回退菜单".to_owned(),
    })
}

fn apply_classic_fallback(
    options: &Win11ContextMenuOptions,
    reason: String,
    current_classic: ContextMenuStatus,
) -> Result<ShellMenuRegistrationOutcome, ShellRegError> {
    if options.dry_run {
        return Ok(ShellMenuRegistrationOutcome {
            mode: ShellMenuActiveMode::ClassicHkcuFallback,
            dry_run: true,
            sparse_registered: false,
            classic_fallback_registered: current_classic.is_fully_registered(),
            package_full_name: None,
            fallback_reason: Some(reason.clone()),
            classic_status: Some(current_classic),
            summary_message: format!("[演练模式] 将回退注册经典 HKCU 右键菜单（原因：{reason}）"),
        });
    }

    let status = register_explorer_context_menu_at(
        &options.hkcu_classes_root,
        &options.exe_path,
        options.notify_shell,
    )?;
    Ok(ShellMenuRegistrationOutcome {
        mode: ShellMenuActiveMode::ClassicHkcuFallback,
        dry_run: false,
        sparse_registered: false,
        classic_fallback_registered: status.is_fully_registered(),
        package_full_name: None,
        fallback_reason: Some(reason.clone()),
        classic_status: Some(status),
        summary_message: format!("已自动回退启用经典 HKCU 右键菜单（原因：{reason}）"),
    })
}

fn query_installed_package_full_name(package_name: &str) -> Option<String> {
    let clean = package_name.trim();
    if clean.is_empty() {
        return None;
    }
    let _ro = RoInitGuard::new().ok()?;
    let pm = PackageManager::new().ok()?;
    find_installed_package_full_name_with_pm(&pm, clean)
}

fn find_installed_package_full_name_with_pm(
    pm: &PackageManager,
    package_name: &str,
) -> Option<String> {
    find_matching_package_full_names(pm, package_name)
        .ok()
        .and_then(|list| list.into_iter().next())
}

fn find_matching_package_full_names(
    pm: &PackageManager,
    query: &str,
) -> Result<Vec<String>, ShellRegError> {
    let packages = pm
        .FindPackagesByUserSecurityId(&HSTRING::new())
        .map_err(|e| ShellRegError::WinRt {
            context: "PackageManager::FindPackagesByUserSecurityId",
            message: e.to_string(),
        })?;

    let mut matched = Vec::new();
    for pkg in packages {
        if package_matches_query(&pkg, query)
            && let Ok(id) = pkg.Id()
            && let Ok(full_name) = id.FullName()
        {
            let full_str = full_name.to_string_lossy();
            if !full_str.is_empty() {
                matched.push(full_str);
            }
        }
    }
    Ok(matched)
}

fn package_matches_query(pkg: &Package, query: &str) -> bool {
    let Ok(id) = pkg.Id() else {
        return false;
    };
    let name = id.Name().map(|s| s.to_string_lossy()).unwrap_or_default();
    let full = id
        .FullName()
        .map(|s| s.to_string_lossy())
        .unwrap_or_default();
    name.eq_ignore_ascii_case(query) || full.eq_ignore_ascii_case(query)
}

fn is_valid_context_menu_item_type(ty: &str) -> bool {
    if ty == "*" || ty == "Directory" || ty == r"Directory\Background" {
        return true;
    }
    if let Some(ext) = ty.strip_prefix('.') {
        return !ext.is_empty() && !ext.contains('.') && !ext.contains('\\');
    }
    false
}

fn validate_non_empty(field: &str, value: &str) -> Result<(), ShellRegError> {
    if value.trim().is_empty() {
        return Err(ShellRegError::InvalidArgument(format!(
            "字段 `{field}` 不能为空"
        )));
    }
    Ok(())
}

fn validate_four_part_version(version: &str) -> Result<(), ShellRegError> {
    let trimmed = version.trim();
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() != 4 || parts.iter().any(|p| p.parse::<u16>().is_err()) {
        return Err(ShellRegError::InvalidArgument(format!(
            "MSIX 版本号须为四段式 u16 格式（如 0.1.0.0），实际为：{version}"
        )));
    }
    Ok(())
}

fn normalize_bare_guid(raw: &str) -> Result<String, ShellRegError> {
    let trimmed = raw
        .trim()
        .trim_start_matches('{')
        .trim_end_matches('}')
        .trim();
    let parts: Vec<&str> = trimmed.split('-').collect();
    let expected_lens = [8usize, 4, 4, 4, 12];
    if parts.len() != 5
        || parts
            .iter()
            .zip(expected_lens.iter())
            .any(|(part, &len)| part.len() != len || !part.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(ShellRegError::InvalidArgument(format!(
            "非法 CLSID 格式：{raw}"
        )));
    }
    Ok(trimmed.to_ascii_uppercase())
}

fn escape_xml_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn ps_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "''"))
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    s.get(..prefix.len())
        .filter(|head| head.eq_ignore_ascii_case(prefix))
        .map(|_| &s[prefix.len()..])
}

fn percent_encode_uri_path(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.as_bytes() {
        let keep =
            byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b':' | b'-' | b'_' | b'.' | b'~');
        if keep {
            out.push(*byte as char);
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use windows_registry::CURRENT_USER;

    use super::*;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let unique = format!(
                "fu_shell_reg_{tag}_{}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos()),
                TEST_SEQ.fetch_add(1, Ordering::Relaxed)
            );
            let path = std::env::temp_dir().join(unique);
            fs::create_dir_all(&path).expect("创建 shell_reg 测试临时目录失败");
            Self { path }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    struct IsolatedHkcuGuard {
        root_rel: String,
    }

    impl IsolatedHkcuGuard {
        fn new(tag: &str) -> Self {
            let unique = format!(
                "p3_4c_shell_reg_{tag}_{}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos()),
                TEST_SEQ.fetch_add(1, Ordering::Relaxed)
            );
            let root_rel = format!(r"Software\FastUninstallerTest\{unique}");
            let _ = CURRENT_USER
                .create(&root_rel)
                .expect("创建隔离测试注册表根失败");
            Self { root_rel }
        }

        fn classes_root(&self) -> String {
            format!(r"{}\Classes", self.root_rel)
        }
    }

    impl Drop for IsolatedHkcuGuard {
        fn drop(&mut self) {
            if let Ok(parent) = CURRENT_USER
                .options()
                .read()
                .write()
                .open(r"Software\FastUninstallerTest")
                && let Some(leaf) = self.root_rel.rsplit('\\').next()
            {
                let _ = parent.remove_tree(leaf);
            }
        }
    }

    #[test]
    fn appx_manifest_template_and_rendered_xml_validate_with_roxmltree() {
        // 1) 原模板本身应为合法 XML 并包含核心节点
        let raw_report = validate_appx_manifest_xml(APPX_MANIFEST_TEMPLATE)
            .expect("AppxManifest.xml 原模板应能通过 roxmltree 校验");
        assert!(raw_report.allow_external_content);
        assert_eq!(raw_report.registered_com_clsids.len(), 3);
        assert_eq!(raw_report.context_menu_bindings.len(), 2);

        // 2) 渲染后不允许遗留占位符，且 CLSID 与动词绑定完全一致
        let cfg = ManifestConfig::default();
        let rendered = render_appx_manifest(&cfg).expect("渲染 AppxManifest.xml 不应失败");
        assert!(!rendered.contains("__PACKAGE_NAME__"));
        assert!(!rendered.contains("__CLSID_MENU__"));

        let report = validate_appx_manifest_xml(&rendered).expect("渲染结果应通过结构校验");
        assert_eq!(report.package_name, SHELL_PACKAGE_NAME);
        assert_eq!(report.publisher, DEFAULT_DEV_PUBLISHER);
        assert_eq!(report.version, DEFAULT_SHELL_PACKAGE_VERSION);
        assert!(report.allow_external_content);
        assert!(
            report
                .registered_com_clsids
                .contains(&CLSID_FAST_UNINSTALLER_MENU_STR.to_owned())
        );
        assert!(
            report
                .registered_com_clsids
                .contains(&CLSID_UNLOCK_SUBCOMMAND_STR.to_owned())
        );
        assert!(
            report
                .registered_com_clsids
                .contains(&CLSID_LOCATE_SUBCOMMAND_STR.to_owned())
        );
        assert_eq!(
            report.context_menu_bindings,
            vec![
                (
                    "*".to_owned(),
                    "FastUninstallerMenu".to_owned(),
                    CLSID_FAST_UNINSTALLER_MENU_STR.to_owned()
                ),
                (
                    "Directory".to_owned(),
                    "FastUninstallerMenu".to_owned(),
                    CLSID_FAST_UNINSTALLER_MENU_STR.to_owned()
                ),
            ]
        );

        // 3) 非法版本号 / 非法 ItemType 必须被拦截
        let mut bad_cfg = cfg.clone();
        bad_cfg.version = "1.0".to_owned();
        assert!(matches!(
            render_appx_manifest(&bad_cfg),
            Err(ShellRegError::InvalidArgument(_))
        ));

        let invalid_item_type_xml = rendered.replace(
            r#"<desktop5:ItemType Type="Directory">"#,
            r#"<desktop5:ItemType Type="Folder">"#,
        );
        assert!(matches!(
            validate_appx_manifest_xml(&invalid_item_type_xml),
            Err(ShellRegError::XmlParse(_))
        ));
    }

    #[test]
    fn path_to_file_uri_and_dev_powershell_script_builder_work_cleanly() {
        let uri = path_to_file_uri(Path::new(
            r"\\?\C:\Program Files\Fast Uninstaller\测试.msix",
        ))
        .expect("路径转 URI 失败");
        assert_eq!(
            uri,
            "file:///C:/Program%20Files/Fast%20Uninstaller/%E6%B5%8B%E8%AF%95.msix"
        );

        let unc_uri = path_to_file_uri(Path::new(r"\\fileserver\share\pkg.msix")).unwrap();
        assert_eq!(unc_uri, "file://fileserver/share/pkg.msix");

        let guide = build_dev_sparse_package_commands(&DevCertPackageScriptConfig {
            publisher_subject: DEFAULT_DEV_PUBLISHER.to_owned(),
            manifest_staging_dir: PathBuf::from(r"C:\dev\FastUninstaller\sparse_pkg"),
            output_msix_path: PathBuf::from(
                r"C:\dev\FastUninstaller\FastUninstaller.ShellExtension.msix",
            ),
            output_cer_path: PathBuf::from(r"C:\dev\FastUninstaller\dev_cert.cer"),
            external_location_dir: PathBuf::from(r"C:\dev\FastUninstaller\bin"),
        })
        .expect("生成开发证书打包脚本失败");

        assert!(
            guide
                .powershell_script
                .contains("New-SelfSignedCertificate")
        );
        assert!(guide.powershell_script.contains("Cert:\\CurrentUser\\Root"));
        assert!(guide.powershell_script.contains("MakeAppx.exe pack"));
        assert!(guide.powershell_script.contains("SignTool.exe sign"));
        assert!(guide.powershell_script.contains("Add-AppxPackage"));
        assert_eq!(guide.steps.len(), 6);
    }

    #[test]
    fn sparse_package_dry_run_and_automatic_hkcu_fallback_in_isolated_test_key() {
        let temp = TempDirGuard::new("fallback");
        let reg_guard = IsolatedHkcuGuard::new("fallback");
        let classes_root = reg_guard.classes_root();

        let exe_path = temp.path.join(DEFAULT_APP_EXE_NAME);
        let dll_path = temp.path.join(DEFAULT_SHELL_DLL_NAME);
        let msix_path = temp.path.join(DEFAULT_SPARSE_MSIX_NAME);
        fs::write(&exe_path, b"dummy exe").unwrap();
        fs::write(&dll_path, b"dummy dll").unwrap();
        fs::write(&msix_path, b"unsigned dummy msix").unwrap();

        let artifacts = locate_shell_dll_and_exe(Some(&temp.path));
        assert!(artifacts.exe_exists());
        assert!(artifacts.dll_exists());
        assert!(artifacts.msix_exists());

        // 1) dry_run 稀疏包直接调用应校验 Win11 与产物并返回计划 URI（不真实调用 PackageManager）
        let dry_deploy = register_win11_sparse_package(&SparseRegisterOptions {
            msix_path: msix_path.clone(),
            external_location_dir: temp.path.clone(),
            dry_run: true,
            os_build_override: Some(OsBuildInfo::from_versions(10, 0, 22631)),
        })
        .expect("dry_run 注册稀疏包应成功返回演练结果");
        assert!(dry_deploy.dry_run);
        assert!(!dry_deploy.registered);
        assert!(dry_deploy.package_uri.starts_with("file:///"));
        assert!(dry_deploy.external_location_uri.starts_with("file:///"));

        // 2) Win10 环境下启用应直接触发自动回退到 HKCU\Software\FastUninstallerTest
        let test_pkg_name = format!("FastUninstaller.TestOnly.{}", std::process::id());
        let win10_opts = Win11ContextMenuOptions {
            exe_path: exe_path.clone(),
            dll_path: Some(dll_path.clone()),
            msix_path: Some(msix_path.clone()),
            external_location_dir: Some(temp.path.clone()),
            package_name: test_pkg_name,
            hkcu_classes_root: classes_root.clone(),
            notify_shell: false,
            dry_run: false,
            fallback_on_sparse_failure: true,
            os_build_override: Some(OsBuildInfo::from_versions(10, 0, 19045)),
        };
        let win10_outcome = enable_win11_context_menu_with_fallback(&win10_opts)
            .expect("Win10 下回退经典 HKCU 菜单应成功");
        assert_eq!(win10_outcome.mode, ShellMenuActiveMode::ClassicHkcuFallback);
        assert!(!win10_outcome.sparse_registered);
        assert!(win10_outcome.classic_fallback_registered);
        let win10_reason = win10_outcome.fallback_reason.as_deref().unwrap_or("");
        assert!(win10_reason.contains("Windows 11"));

        // 验证注册表已真实写入隔离测试键
        let status_after_win10 = query_win11_context_menu_status(&win10_opts);
        assert!(status_after_win10.classic_status.is_fully_registered());
        assert!(status_after_win10.is_any_menu_enabled());
        assert_eq!(
            status_after_win10.active_mode(),
            ShellMenuActiveMode::ClassicHkcuFallback
        );

        // 禁止自动回退时，不满足条件必须直接返回 Err 且不写入经典菜单
        let mut no_fallback_opts = win10_opts.clone();
        no_fallback_opts.fallback_on_sparse_failure = false;

        // 清理后测试 Win11 + 未签名 .msix 也应安全自动回退
        let disabled = disable_win11_context_menu(&win10_opts).expect("禁用应幂等成功");
        assert_eq!(disabled.mode, ShellMenuActiveMode::Disabled);
        assert!(!disabled.classic_fallback_registered);

        let no_fallback_err = enable_win11_context_menu_with_fallback(&no_fallback_opts)
            .expect_err("关闭自动回退后应返回失败");
        assert!(matches!(
            no_fallback_err,
            ShellRegError::DeploymentFailed { .. }
        ));
        let status_disabled = query_win11_context_menu_status(&no_fallback_opts);
        assert!(!status_disabled.is_any_menu_enabled());
        assert_eq!(status_disabled.active_mode(), ShellMenuActiveMode::Disabled);

        let win11_unsigned_opts = Win11ContextMenuOptions {
            os_build_override: Some(OsBuildInfo::from_versions(10, 0, 26100)),
            ..win10_opts
        };
        let unsigned_outcome = enable_win11_context_menu_with_fallback(&win11_unsigned_opts)
            .expect("Win11 未签名稀疏包应自动回退到经典 HKCU 菜单");
        assert_eq!(
            unsigned_outcome.mode,
            ShellMenuActiveMode::ClassicHkcuFallback
        );
        assert!(unsigned_outcome.classic_fallback_registered);
        assert!(
            unsigned_outcome
                .fallback_reason
                .as_deref()
                .unwrap_or("")
                .contains("签名")
        );

        let disabled2 = disable_win11_context_menu(&win11_unsigned_opts).unwrap();
        assert!(!disabled2.classic_fallback_registered);
    }

    #[test]
    fn clsid_constants_match_shell_crate_values() {
        assert_eq!(
            CLSID_FAST_UNINSTALLER_MENU,
            GUID::from_u128(0x9f4c6a2e_7d1b_4e92_a8c3_5b4a91e0f401)
        );
        assert_eq!(
            CLSID_UNLOCK_SUBCOMMAND,
            GUID::from_u128(0x9f4c6a2e_7d1b_4e92_a8c3_5b4a91e0f402)
        );
        assert_eq!(
            CLSID_LOCATE_SUBCOMMAND,
            GUID::from_u128(0x9f4c6a2e_7d1b_4e92_a8c3_5b4a91e0f403)
        );
    }
}
