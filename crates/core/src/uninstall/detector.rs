//! 安装器类型指纹识别与静默卸载命令行构造模块（P2-1）。
//!
//! # 分层识别原则（按可靠性从高到低）
//! 1. **Windows Installer（MSI）权威标志**：`WindowsInstaller == 1`、`msiexec` 命令或无冲突的 `{GUID}` 键名；
//! 2. **安装目录 / 卸载器同目录特征文件**：如 `unins000.dat` / `unins*.msg`（Inno Setup）、`Update.exe` + `app-*` 子目录（Electron Squirrel）；
//! 3. **受限边界的 PE 资源与节区检查（基于纯 Rust `pelite`）**：读取受严格大小上限约束的 PE 头、节表（如 `.wixburn`）、
//!    内嵌 XML Manifest `<assemblyIdentity name="...">`（如 `Nullsoft.NSIS.exehead`、`JR.Inno.Setup`）及 `VersionInfo`
//!    （`Comments`、`CompanyName`、`FileDescription`、`ProductName`）；
//! 4. **卸载命令行与注册表特征**：如 `Package Cache` + `/uninstall`（WiX Burn）、`Update.exe --uninstall`（Squirrel）、
//!    `InstallShield Installation Information`、`unins000.exe` / `_is1`（Inno）、`_?=`（NSIS）。
//!
//! 无法明确确认类型的安装器（如 DuiLib、Qt 或国产自绘卸载器）一律返回 [`InstallerKind::Unknown`]，
//! [`silent_command`] 对 `Unknown`（无 `QuietUninstallString` 时）严格返回 `None`，严禁盲传 `/S`。

use std::collections::HashSet;
use std::fmt;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use pelite::image::IMAGE_DIRECTORY_ENTRY_RESOURCE;
use pelite::pe64::headers::SectionHeader;
use pelite::resources::version_info::{VersionInfo, Visit};
use pelite::resources::{FindError, Name, Resources};
use pelite::{PeFile, Wrap};
use serde::{Deserialize, Serialize};

use crate::model::{AppFlags, InstalledApp, SourceKind};
use crate::uninstall::runner::CommandSpec;
use crate::uninstall::{expand_env, split_command};

/// PE 头部与节表最大读取字节数（256 KiB）。
const MAX_PE_HEADERS_BYTES: usize = 256 * 1024;
/// `.rsrc` 资源节单次最大直接读取字节数（4 MiB）。
const MAX_RSRC_SECTION_BYTES: usize = 4 * 1024 * 1024;
/// `.rsrc` 超出 4 MiB 时用于遍历资源目录树的头部前缀读取上限（256 KiB）。
const MAX_RSRC_DIR_PREFIX_BYTES: usize = 256 * 1024;
/// 单个 `RT_MANIFEST` 或 `RT_VERSION` 资源条目的最大读取字节数（256 KiB）。
const MAX_SINGLE_RESOURCE_BYTES: usize = 256 * 1024;
/// 纯内存字节解析入口的最大输入字节数（8 MiB）。
const MAX_IN_MEMORY_PE_BYTES: usize = 8 * 1024 * 1024;
/// 探测 PE Overlay 中 NSIS 签名魔数时读取的最大尾部前缀字节数。
const MAX_OVERLAY_PROBE_BYTES: usize = 512;
/// 扫描同目录特征文件时最多检查的目录项数，防止巨型共享目录卡顿。
const MAX_DIR_SCAN_ENTRIES: usize = 512;

/// NSIS Overlay 魔数头（`0xEFBEADDE` 即小端 `0xDEADBEEF` 后紧随 `"NullsoftInst"`）。
const NSIS_OVERLAY_MAGIC: &[u8] = b"\xEF\xBE\xAD\xDENullsoftInst";

/// 系统通用宿主可执行文件名（小写），不做安装器 PE 资源特征探测。
const SYSTEM_HOST_EXES: &[&str] = &[
    "msiexec.exe",
    "msiexec",
    "rundll32.exe",
    "rundll32",
    "cmd.exe",
    "cmd",
    "powershell.exe",
    "powershell",
    "pwsh.exe",
    "pwsh",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "regsvr32.exe",
    "sdbinst.exe",
    "explorer.exe",
];

/// 安装器 / 卸载器指纹分类。
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default, Serialize, Deserialize,
)]
pub enum InstallerKind {
    /// Microsoft Windows Installer（`.msi` / `msiexec.exe`）
    Msi,
    /// Nullsoft Scriptable Install System（NSIS）
    Nsis,
    /// Inno Setup
    Inno,
    /// WiX Toolset Burn 引导安装器（`WixBundle`）
    WixBurn,
    /// InstallShield
    InstallShield,
    /// Electron Squirrel（`Update.exe`）
    Squirrel,
    /// 未知安装器或国产自绘卸载器（DuiLib / Qt / 自定义 EXE）
    #[default]
    Unknown,
}

impl InstallerKind {
    /// 返回面向界面展示的简体中文完整类型名称。
    pub fn label(self) -> &'static str {
        match self {
            InstallerKind::Msi => "Windows Installer (MSI)",
            InstallerKind::Nsis => "NSIS (Nullsoft)",
            InstallerKind::Inno => "Inno Setup",
            InstallerKind::WixBurn => "WiX Burn",
            InstallerKind::InstallShield => "InstallShield",
            InstallerKind::Squirrel => "Electron Squirrel",
            InstallerKind::Unknown => "未知 / 自定义",
        }
    }

    /// 返回用于表格角标与队列列表的简短中文标识。
    pub fn short_label(self) -> &'static str {
        match self {
            InstallerKind::Msi => "MSI",
            InstallerKind::Nsis => "NSIS",
            InstallerKind::Inno => "Inno Setup",
            InstallerKind::WixBurn => "WiX Burn",
            InstallerKind::InstallShield => "InstallShield",
            InstallerKind::Squirrel => "Squirrel",
            InstallerKind::Unknown => "未知",
        }
    }

    /// 枚举全部已知变体（按常见展示/统计顺序）。
    pub const fn all() -> [InstallerKind; 7] {
        [
            InstallerKind::Msi,
            InstallerKind::Nsis,
            InstallerKind::Inno,
            InstallerKind::WixBurn,
            InstallerKind::InstallShield,
            InstallerKind::Squirrel,
            InstallerKind::Unknown,
        ]
    }
}

impl fmt::Display for InstallerKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// 从 PE 头与 `.rsrc` 资源段提取出的结构化指纹信息（便于纯函数判定与单测）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeFingerprint {
    /// PE 节区名称列表（例如 `.wixburn`、`.rsrc`）。
    pub section_names: Vec<String>,
    /// 内嵌 XML Manifest 中的 `<assemblyIdentity name="...">` 属性值列表。
    pub manifest_assembly_names: Vec<String>,
    /// 内嵌 XML Manifest 中的 `<description>` 文本。
    pub manifest_description: Option<String>,
    /// VersionInfo 中的 `Comments`。
    pub comments: Option<String>,
    /// VersionInfo 中的 `CompanyName`。
    pub company_name: Option<String>,
    /// VersionInfo 中的 `FileDescription`。
    pub file_description: Option<String>,
    /// VersionInfo 中的 `ProductName`。
    pub product_name: Option<String>,
    /// VersionInfo 中的 `InternalName`。
    pub internal_name: Option<String>,
    /// VersionInfo 中的 `OriginalFilename`。
    pub original_filename: Option<String>,
    /// VersionInfo 中的 `FileVersion`。
    pub file_version: Option<String>,
    /// VersionInfo 中的 `ProductVersion`。
    pub product_version: Option<String>,
    /// PE Overlay 起始区域是否命中 NSIS 魔数 `0xDEADBEEF + NullsoftInst`。
    pub has_nsis_overlay_magic: bool,
}

impl PeFingerprint {
    /// 判断 PE 资源特征是否暗示 InstallShield MSI 包装器（而非纯 InstallScript）。
    fn indicates_installshield_msi_wrapper(&self) -> bool {
        let fields = [
            self.comments.as_deref(),
            self.file_description.as_deref(),
            self.product_name.as_deref(),
            self.internal_name.as_deref(),
            self.original_filename.as_deref(),
            self.manifest_description.as_deref(),
        ];
        fields.into_iter().flatten().any(|text| {
            let lower = text.to_ascii_lowercase();
            lower.contains("basic msi")
                || lower.contains("windows installer")
                || contains_word_ascii(&lower, "msi")
                || lower.contains("issetup")
        })
    }
}

/// 安装目录或卸载器所在目录的特征文件/子目录指纹。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirSignatures {
    /// 是否存在 `unins000.dat` 或 `unins*.dat` / `unins*.msg`（Inno Setup 特征）。
    pub has_inno_files: bool,
    /// 是否存在 `Update.exe` 且同目录存在 `app-*` 子目录（Electron Squirrel 特征）。
    pub has_squirrel_layout: bool,
    /// 是否存在 InstallShield 同目录特征文件或 `InstallShield Installation Information` 路径特征。
    pub has_installshield_files: bool,
}

/// 保证 4 字节对齐的字节缓冲区（满足 `pelite` 对 PE 头与 `VersionInfo` 的对齐要求）。
struct AlignedBuf {
    words: Vec<u32>,
    byte_len: usize,
}

impl AlignedBuf {
    fn from_bytes(src: &[u8]) -> Self {
        let word_len = src.len().div_ceil(4);
        let mut words = vec![0u32; word_len];
        // SAFETY: `words` 长度为 `src.len().div_ceil(4)`，目标字节切片长度严格不超过 `words.len() * 4`，
        // `u32` 对齐为 4 且无未初始化字节，按 `src.len()` 拷贝构造 `&mut [u8]` 完全合法。
        unsafe {
            let dst = std::slice::from_raw_parts_mut(words.as_mut_ptr().cast::<u8>(), src.len());
            dst.copy_from_slice(src);
        }
        Self {
            words,
            byte_len: src.len(),
        }
    }

    fn with_zeroed_bytes(byte_len: usize) -> Self {
        let word_len = byte_len.div_ceil(4);
        Self {
            words: vec![0u32; word_len],
            byte_len,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        // SAFETY: `byte_len <= words.len() * 4`，且所有 `words` 均已初始化。
        unsafe { std::slice::from_raw_parts(self.words.as_ptr().cast::<u8>(), self.byte_len) }
    }

    fn as_bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: `byte_len <= words.len() * 4`，返回对独占 `&mut self` 的字节可变切片。
        unsafe {
            std::slice::from_raw_parts_mut(self.words.as_mut_ptr().cast::<u8>(), self.byte_len)
        }
    }
}

/// 识别给定已安装软件的安装器类型（严格按可靠性分层，内部永不崩溃）。
pub fn detect(app: &InstalledApp) -> InstallerKind {
    // 第 1 层前导：UWP / MSIX 应用与权威 MSI 标志直接短路，避免不必要的磁盘 I/O。
    if app.source_kind == SourceKind::Uwp {
        return InstallerKind::Unknown;
    }
    if let Some(msi_kind) = detect_msi_early(app) {
        return msi_kind;
    }

    let uninstaller_exe = resolve_uninstaller_exe_path(app);
    let dir_sigs = collect_dir_signatures_for_app(app, uninstaller_exe.as_deref());

    // 若目录特征已命中高可靠度 Inno / Squirrel，直接按分层优先级返回。
    if dir_sigs.has_inno_files {
        return InstallerKind::Inno;
    }
    if dir_sigs.has_squirrel_layout {
        return InstallerKind::Squirrel;
    }

    let pe = uninstaller_exe
        .as_deref()
        .filter(|p| !is_system_host_path(p) && p.is_file())
        .and_then(extract_pe_fingerprint);

    detect_from_signals(app, &dir_sigs, pe.as_ref())
}

/// 基于结构化输入的纯函数安装器识别入口（供单元测试与无磁盘模拟验证复用）。
///
/// 分层优先级（由高到低）：
/// 1. `WindowsInstaller == 1`、`msiexec` 命令、或无冲突非 MSI 可执行文件的 `{GUID}` 键名 → [`InstallerKind::Msi`]；
/// 2. 目录特征文件（`unins000.dat`/`unins*.msg` → `Inno`；`Update.exe` + `app-*` → `Squirrel`）；
/// 3. PE 资源/节区/Manifest/VersionInfo（`Nullsoft.NSIS.exehead`、`JR.Inno.Setup`、`.wixburn`、`InstallShield` 等）；
/// 4. 卸载命令行与键名特征（`Package Cache` + `/uninstall` → `WixBurn`、`Update.exe --uninstall` → `Squirrel`、
///    `InstallShield Installation Information` → `InstallShield`、`unins000.exe` / `_is1` → `Inno`、`_?=` → `Nsis`）；
/// 5. 无法确认一律返回 [`InstallerKind::Unknown`]。
pub fn detect_from_signals(
    app: &InstalledApp,
    dir_sigs: &DirSignatures,
    pe: Option<&PeFingerprint>,
) -> InstallerKind {
    if app.source_kind == SourceKind::Uwp {
        return InstallerKind::Unknown;
    }

    // 第 1 层：MSI 权威特征
    if let Some(msi) = detect_msi_early(app) {
        return msi;
    }

    // 第 2 层：安装目录 / 卸载器同目录特征文件
    if dir_sigs.has_inno_files {
        return InstallerKind::Inno;
    }
    if dir_sigs.has_squirrel_layout {
        return InstallerKind::Squirrel;
    }

    // 第 3 层：PE 资源 / XML Manifest / VersionInfo / 节表特征
    if let Some(pe_fp) = pe
        && let Some(kind) = detect_from_pe_fingerprint(pe_fp)
    {
        return kind;
    }

    // 第 4 层：卸载命令行特征与注册表键名特征
    if let Some(cmd_kind) = detect_from_command_and_key(app, dir_sigs) {
        return cmd_kind;
    }

    InstallerKind::Unknown
}

/// 根据识别到的安装器类型构造静默卸载命令行（[`CommandSpec`]）。
///
/// # 工程铁律
/// - 优先使用注册表 `QuietUninstallString`；
/// - `Msi` → `msiexec.exe /x {GUID} /qn /norestart`；
/// - `Nsis` → `<uninst.exe> /S _?=<安装目录>`，其中 `_?=<安装目录>` **严格位于命令行末尾**，
///   且**安装目录路径绝不加引号**（即使包含空格）；同时通过 [`CommandSpec::residual_uninstaller`]
///   标明须在后续残留扫描中将 `uninst.exe` 本体纳入清理候选；
/// - `Inno` → `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART`；
/// - `WixBurn` → `/uninstall /quiet /norestart`；
/// - `InstallShield` → `/s`（检测到 MSI 包装器特征时附带 `/v"/qn"`；若为 `rundll32`/`IsUninst.exe` 等无法判断项返回 `None`）；
/// - `Squirrel` → `--uninstall -s`；
/// - `Unknown` → **必须返回 `None`**（严禁对未知安装器盲传 `/S`）。
pub fn silent_command(app: &InstalledApp, kind: InstallerKind) -> Option<CommandSpec> {
    silent_command_with_pe(app, kind, None)
}

/// 附带可选 PE 指纹上下文构造静默卸载命令行（便于单元测试直接验证 InstallShield MSI 包装器识别）。
pub fn silent_command_with_pe(
    app: &InstalledApp,
    kind: InstallerKind,
    pe_hint: Option<&PeFingerprint>,
) -> Option<CommandSpec> {
    if app.source_kind == SourceKind::Uwp {
        return None;
    }

    let working_dir = normalize_opt_dir(&app.install_location);
    let uninstall_registry_path = build_uninstall_reg_path(app);
    let install_location = working_dir.clone();

    // 1) 优先使用注册表显式提供的 QuietUninstallString
    let quiet_raw = app.quiet_uninstall_string.trim();
    if !quiet_raw.is_empty() {
        let expanded = expand_env(quiet_raw);
        let (file_raw, params) = split_command(&expanded);
        let file = file_raw.trim().trim_matches('"').to_owned();
        if !file.is_empty() {
            let residual_uninstaller =
                if kind == InstallerKind::Nsis && params.to_ascii_lowercase().contains("_?=") {
                    Some(PathBuf::from(&file))
                } else {
                    None
                };
            return Some(CommandSpec {
                file,
                params,
                working_dir,
                uninstall_registry_path,
                uninstall_scope: app.scope,
                install_location,
                residual_uninstaller,
            });
        }
    }

    // 2) Unknown 严禁猜测静默参数
    if kind == InstallerKind::Unknown {
        return None;
    }

    // 3) MSI：优先使用 {GUID} 构造 msiexec.exe /x {GUID} /qn /norestart
    if kind == InstallerKind::Msi {
        let guid = extract_msi_product_code(app)?;
        return Some(CommandSpec {
            file: "msiexec.exe".to_owned(),
            params: format!("/x {guid} /qn /norestart"),
            working_dir,
            uninstall_registry_path,
            uninstall_scope: app.scope,
            install_location,
            residual_uninstaller: None,
        });
    }

    // 其余安装器均依赖 UninstallString 拆分出可执行文件路径
    let raw_uninstall = app.uninstall_string.trim();
    if raw_uninstall.is_empty() {
        return None;
    }
    let expanded = expand_env(raw_uninstall);
    let (exe_raw, raw_params) = split_command(&expanded);
    let exe = exe_raw.trim().trim_matches('"').to_owned();
    if exe.is_empty() {
        return None;
    }

    match kind {
        InstallerKind::Nsis => {
            if is_system_host_exe_name(&exe) {
                return None;
            }
            let nsis_dir = resolve_nsis_install_dir(app, &exe)?;
            // 铁律：_?=<安装目录> 必须在最后，且路径绝不能带引号
            let params = format!("/S _?={nsis_dir}");
            Some(CommandSpec {
                file: exe.clone(),
                params,
                working_dir: working_dir.or(Some(nsis_dir)),
                uninstall_registry_path,
                uninstall_scope: app.scope,
                install_location,
                residual_uninstaller: Some(PathBuf::from(exe)),
            })
        }
        InstallerKind::Inno => {
            if is_system_host_exe_name(&exe) {
                return None;
            }
            Some(CommandSpec {
                file: exe,
                params: "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART".to_owned(),
                working_dir,
                uninstall_registry_path,
                uninstall_scope: app.scope,
                install_location,
                residual_uninstaller: None,
            })
        }
        InstallerKind::WixBurn => {
            if is_system_host_exe_name(&exe) {
                return None;
            }
            Some(CommandSpec {
                file: exe,
                params: "/uninstall /quiet /norestart".to_owned(),
                working_dir,
                uninstall_registry_path,
                uninstall_scope: app.scope,
                install_location,
                residual_uninstaller: None,
            })
        }
        InstallerKind::InstallShield => build_installshield_silent_spec(
            app,
            &exe,
            &raw_params,
            pe_hint,
            working_dir,
            uninstall_registry_path,
            install_location,
        ),
        InstallerKind::Squirrel => {
            if is_system_host_exe_name(&exe) {
                return None;
            }
            Some(CommandSpec {
                file: exe,
                params: "--uninstall -s".to_owned(),
                working_dir,
                uninstall_registry_path,
                uninstall_scope: app.scope,
                install_location,
                residual_uninstaller: None,
            })
        }
        InstallerKind::Msi | InstallerKind::Unknown => None,
    }
}

fn build_installshield_silent_spec(
    app: &InstalledApp,
    exe: &str,
    raw_params: &str,
    pe_hint: Option<&PeFingerprint>,
    working_dir: Option<String>,
    uninstall_registry_path: Option<String>,
    install_location: Option<String>,
) -> Option<CommandSpec> {
    let exe_name = file_name_lower(exe);
    // 传统 rundll32（ctor.dll / ikernel）或 IsUninst.exe 不适用 /s，无法判断则退回交互卸载
    if is_system_host_exe_name(exe) || exe_name == "isuninst.exe" || exe_name == "isuninst" {
        return None;
    }

    let is_msi_wrapper = is_installshield_msi_wrapper(app, exe, raw_params, pe_hint);
    let preserved = filter_installshield_preserved_args(raw_params);

    let silent_flags = if is_msi_wrapper {
        r#"/s /v"/qn""#
    } else {
        "/s"
    };

    let params = if preserved.is_empty() {
        silent_flags.to_owned()
    } else {
        format!("{preserved} {silent_flags}")
    };

    Some(CommandSpec {
        file: exe.to_owned(),
        params,
        working_dir,
        uninstall_registry_path,
        uninstall_scope: app.scope,
        install_location,
        residual_uninstaller: None,
    })
}

fn is_installshield_msi_wrapper(
    app: &InstalledApp,
    exe: &str,
    raw_params: &str,
    pe_hint: Option<&PeFingerprint>,
) -> bool {
    if app.is_msi || app.flags.contains(AppFlags::WINDOWS_INSTALLER) {
        return true;
    }
    let params_lower = raw_params.to_ascii_lowercase();
    if params_lower.contains("/v")
        || params_lower.contains("-v")
        || params_lower.contains("msiexec")
        || contains_word_ascii(&params_lower, "msi")
    {
        return true;
    }
    let src_lower = app.install_source.trim().to_ascii_lowercase();
    if src_lower.ends_with(".msi") || src_lower.contains(".msi\"") {
        return true;
    }
    let comments_lower = app.comments.to_ascii_lowercase();
    if comments_lower.contains("windows installer") || contains_word_ascii(&comments_lower, "msi") {
        return true;
    }
    if let Some(pe) = pe_hint {
        return pe.indicates_installshield_msi_wrapper();
    }
    let exe_path = Path::new(exe);
    if exe_path.is_file()
        && let Some(pe) = extract_pe_fingerprint(exe_path)
    {
        return pe.indicates_installshield_msi_wrapper();
    }
    false
}

fn filter_installshield_preserved_args(raw_params: &str) -> String {
    let mut kept = Vec::new();
    for tok in raw_params.split_whitespace() {
        let lower = tok.to_ascii_lowercase();
        if lower == "/s"
            || lower == "-s"
            || lower.starts_with("/v")
            || lower.starts_with("-v")
            || lower == "/qn"
            || lower == "/quiet"
        {
            continue;
        }
        kept.push(tok);
    }
    kept.join(" ")
}

fn detect_msi_early(app: &InstalledApp) -> Option<InstallerKind> {
    if app.is_msi || app.flags.contains(AppFlags::WINDOWS_INSTALLER) {
        return Some(InstallerKind::Msi);
    }
    if is_msiexec_command(&app.uninstall_string) || is_msiexec_command(&app.quiet_uninstall_string)
    {
        return Some(InstallerKind::Msi);
    }
    // 重要细节：WiX Burn 与 InstallShield 也常使用 `{GUID}` 作为子键名，
    // 但其 UninstallString 指向 Package Cache 或 setup.exe（非 msiexec）。
    // 仅当键名为合法 ProductCode GUID 且没有指向非 msiexec 的卸载可执行程序时才判为 MSI。
    if is_product_code_guid(app.key_name.trim()) {
        let has_non_msiexec_cmd = has_concrete_non_msi_command(&app.uninstall_string)
            || has_concrete_non_msi_command(&app.quiet_uninstall_string);
        if !has_non_msiexec_cmd {
            return Some(InstallerKind::Msi);
        }
    }
    None
}

fn has_concrete_non_msi_command(raw_cmd: &str) -> bool {
    let trimmed = raw_cmd.trim();
    if trimmed.is_empty() {
        return false;
    }
    let (exe_raw, _) = split_command(trimmed);
    let exe = exe_raw.trim().trim_matches('"');
    !exe.is_empty() && !is_msiexec_exe_name(exe)
}

fn is_msiexec_command(raw_cmd: &str) -> bool {
    let trimmed = raw_cmd.trim();
    if trimmed.is_empty() {
        return false;
    }
    let expanded = expand_env(trimmed);
    let (exe_raw, _) = split_command(&expanded);
    is_msiexec_exe_name(exe_raw.trim().trim_matches('"'))
}

fn is_msiexec_exe_name(exe: &str) -> bool {
    let name = file_name_lower(exe);
    name == "msiexec.exe" || name == "msiexec"
}

fn is_system_host_path(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    SYSTEM_HOST_EXES.contains(&name.as_str())
}

fn is_system_host_exe_name(exe: &str) -> bool {
    let name = file_name_lower(exe);
    SYSTEM_HOST_EXES.contains(&name.as_str())
}

fn file_name_lower(path_str: &str) -> String {
    let cleaned = path_str.trim().trim_matches('"');
    cleaned
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(cleaned)
        .to_ascii_lowercase()
}

/// 严格校验标准 `{8-4-4-4-12}` 十六进制 MSI ProductCode GUID。
pub fn is_product_code_guid(s: &str) -> bool {
    let b = s.trim().as_bytes();
    if b.len() != 38 || b[0] != b'{' || b[37] != b'}' {
        return false;
    }
    for (idx, &ch) in b[1..37].iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn extract_msi_product_code(app: &InstalledApp) -> Option<String> {
    let key = app.key_name.trim();
    if is_product_code_guid(key) {
        return Some(key.to_owned());
    }
    extract_guid_from_text(&app.uninstall_string)
        .or_else(|| extract_guid_from_text(&app.quiet_uninstall_string))
}

fn extract_guid_from_text(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    if bytes.len() < 38 {
        return None;
    }
    for (i, &ch) in bytes.iter().enumerate().take(bytes.len() - 37) {
        if ch == b'{'
            && let Some(candidate) = text.get(i..i + 38)
            && is_product_code_guid(candidate)
        {
            return Some(candidate.to_owned());
        }
    }
    None
}

fn resolve_uninstaller_exe_path(app: &InstalledApp) -> Option<PathBuf> {
    for raw in [&app.uninstall_string, &app.quiet_uninstall_string] {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let expanded = expand_env(trimmed);
        let (exe_raw, _) = split_command(&expanded);
        let exe = exe_raw.trim().trim_matches('"');
        if exe.is_empty() {
            continue;
        }
        let p = Path::new(exe);
        if p.is_absolute() {
            return Some(p.to_path_buf());
        }
        if let Some(loc) = normalize_opt_dir(&app.install_location) {
            let joined = Path::new(&loc).join(p);
            if joined.is_file() {
                return Some(joined);
            }
        }
    }
    None
}

fn collect_dir_signatures_for_app(
    app: &InstalledApp,
    uninstaller_exe: Option<&Path>,
) -> DirSignatures {
    let mut dirs = Vec::new();
    let mut seen = HashSet::new();

    if let Some(loc) = normalize_opt_dir(&app.install_location) {
        let p = PathBuf::from(loc);
        let k = p.to_string_lossy().to_ascii_lowercase();
        if seen.insert(k) {
            dirs.push(p);
        }
    }
    if let Some(exe) = uninstaller_exe
        && !is_system_host_path(exe)
        && let Some(parent) = exe.parent()
    {
        let k = parent.to_string_lossy().to_ascii_lowercase();
        if !k.is_empty() && seen.insert(k) {
            dirs.push(parent.to_path_buf());
        }
    }

    inspect_dir_signatures(&dirs)
}

/// 检查指定目录列表中的安装器特征文件（只读浅层枚举，受条目数上限约束）。
pub fn inspect_dir_signatures(dirs: &[PathBuf]) -> DirSignatures {
    let mut sigs = DirSignatures::default();

    for dir in dirs {
        let dir_lower = dir.to_string_lossy().to_ascii_lowercase();
        if dir_lower.contains("installshield installation information") {
            sigs.has_installshield_files = true;
        }
        if !dir.is_dir() || is_shared_root_dir(&dir_lower) {
            continue;
        }

        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };

        let mut has_update_exe = false;
        let mut has_app_version_dir = false;

        for entry in entries.flatten().take(MAX_DIR_SCAN_ENTRIES) {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_file() {
                if is_inno_signature_file(&name) {
                    sigs.has_inno_files = true;
                }
                if name == "update.exe" {
                    has_update_exe = true;
                }
                if name == "setup.isn" || name == "isuninst.exe" {
                    sigs.has_installshield_files = true;
                }
            } else if ft.is_dir() && is_squirrel_app_subdir(&name) {
                has_app_version_dir = true;
            }
        }

        if has_update_exe && has_app_version_dir {
            sigs.has_squirrel_layout = true;
        }
    }

    sigs
}

fn is_shared_root_dir(dir_lower: &str) -> bool {
    let trimmed = dir_lower.trim_end_matches(['\\', '/']);
    if trimmed.len() <= 2 && trimmed.ends_with(':') {
        return true;
    }
    matches!(
        trimmed,
        r"c:\windows"
            | r"c:\windows\system32"
            | r"c:\windows\syswow64"
            | r"c:\program files"
            | r"c:\program files (x86)"
            | r"c:\programdata"
    )
}

fn is_inno_signature_file(file_name_lower: &str) -> bool {
    if file_name_lower == "unins000.dat" || file_name_lower == "unins000.msg" {
        return true;
    }
    if let Some(stem) = file_name_lower
        .strip_suffix(".dat")
        .or_else(|| file_name_lower.strip_suffix(".msg"))
        && let Some(digits) = stem.strip_prefix("unins")
    {
        return !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

fn is_squirrel_app_subdir(dir_name_lower: &str) -> bool {
    let Some(rest) = dir_name_lower.strip_prefix("app-") else {
        return false;
    };
    rest.chars().next().is_some_and(|c| c.is_ascii_digit())
}

fn detect_from_pe_fingerprint(pe: &PeFingerprint) -> Option<InstallerKind> {
    // 3.1) 嵌入式 XML Manifest <assemblyIdentity name="..."> 优先级最高
    for name in &pe.manifest_assembly_names {
        let lower = name.to_ascii_lowercase();
        if lower.contains("nullsoft.nsis") || contains_word_ascii(&lower, "nsis") {
            return Some(InstallerKind::Nsis);
        }
        if lower.contains("jr.inno.setup") || lower.contains("inno.setup") {
            return Some(InstallerKind::Inno);
        }
        if lower.contains("wixbundle") || lower.contains("wixburn") || lower.contains("wix.burn") {
            return Some(InstallerKind::WixBurn);
        }
        if lower.contains("installshield") {
            return Some(InstallerKind::InstallShield);
        }
        if lower.contains("squirrel.windows") || lower.contains("com.squirrel.") {
            return Some(InstallerKind::Squirrel);
        }
    }

    if let Some(desc) = &pe.manifest_description {
        let lower = desc.to_ascii_lowercase();
        if lower.contains("nullsoft install system") || contains_word_ascii(&lower, "nsis") {
            return Some(InstallerKind::Nsis);
        }
        if lower.contains("inno setup") {
            return Some(InstallerKind::Inno);
        }
        if lower.contains("wix burn") || lower.contains("wixbundle") {
            return Some(InstallerKind::WixBurn);
        }
        if lower.contains("installshield") {
            return Some(InstallerKind::InstallShield);
        }
    }

    // 3.2) PE 节区特征（例如 WiX Burn 专用 `.wixburn` 节）
    for sec in &pe.section_names {
        let lower = sec.trim_matches('\0').to_ascii_lowercase();
        if lower == ".wixburn" || lower == "wixburn" {
            return Some(InstallerKind::WixBurn);
        }
        if lower == ".nsis" {
            return Some(InstallerKind::Nsis);
        }
    }

    // 3.3) VersionInfo 字符串表特征（Comments / CompanyName / FileDescription / ProductName 等）
    let version_texts: [Option<&str>; 6] = [
        pe.comments.as_deref(),
        pe.company_name.as_deref(),
        pe.file_description.as_deref(),
        pe.product_name.as_deref(),
        pe.internal_name.as_deref(),
        pe.original_filename.as_deref(),
    ];

    for text in version_texts.into_iter().flatten() {
        let lower = text.to_ascii_lowercase();
        if lower.contains("inno setup")
            || lower.contains("jr.inno.setup")
            || (lower.contains("jordan russell") && lower.contains("inno"))
        {
            return Some(InstallerKind::Inno);
        }
        if lower.contains("nullsoft") || contains_word_ascii(&lower, "nsis") {
            return Some(InstallerKind::Nsis);
        }
        if lower.contains("wixburn")
            || lower.contains("wix bundle")
            || lower.contains("wixbundle")
            || lower.contains("wix toolset")
        {
            return Some(InstallerKind::WixBurn);
        }
        if lower.contains("installshield") {
            return Some(InstallerKind::InstallShield);
        }
    }

    // InstallShield 历史发行商（Macrovision / Flexera / Revenera）仅在同时出现安装器语义时才认定
    let company_lc = pe
        .company_name
        .as_deref()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if company_lc.contains("macrovision")
        || company_lc.contains("flexera")
        || company_lc.contains("revenera")
    {
        let has_setup_desc = [
            pe.file_description.as_deref(),
            pe.product_name.as_deref(),
            pe.internal_name.as_deref(),
            pe.original_filename.as_deref(),
        ]
        .into_iter()
        .flatten()
        .any(|s| {
            let l = s.to_ascii_lowercase();
            l.contains("setup") || l.contains("installshield") || l.contains("installer")
        });
        if has_setup_desc {
            return Some(InstallerKind::InstallShield);
        }
    }

    // Squirrel Update.exe VersionInfo 特征
    let is_update_orig = pe
        .original_filename
        .as_deref()
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("update.exe"));
    let has_squirrel_text = [
        pe.comments.as_deref(),
        pe.file_description.as_deref(),
        pe.product_name.as_deref(),
        pe.internal_name.as_deref(),
        pe.company_name.as_deref(),
    ]
    .into_iter()
    .flatten()
    .any(|s| {
        let l = s.to_ascii_lowercase();
        l.contains("squirrel.windows")
            || l.contains("clowd.squirrel")
            || (is_update_orig && contains_word_ascii(&l, "squirrel"))
    });
    if has_squirrel_text {
        return Some(InstallerKind::Squirrel);
    }

    // 3.4) PE Overlay NSIS 魔数兜底
    if pe.has_nsis_overlay_magic {
        return Some(InstallerKind::Nsis);
    }

    None
}

fn detect_from_command_and_key(
    app: &InstalledApp,
    dir_sigs: &DirSignatures,
) -> Option<InstallerKind> {
    let cmds = [
        app.uninstall_string.trim(),
        app.quiet_uninstall_string.trim(),
    ];

    for raw in cmds {
        if raw.is_empty() {
            continue;
        }
        let expanded = expand_env(raw);
        let lower = expanded.to_ascii_lowercase();
        let (exe_raw, params_raw) = split_command(&expanded);
        let exe_name = file_name_lower(&exe_raw);
        let params_lower = params_raw.to_ascii_lowercase();

        // WiX Burn：Package Cache + /uninstall（或 -uninstall）
        if lower.contains("package cache")
            && (contains_flag(&params_lower, "/uninstall")
                || contains_flag(&params_lower, "-uninstall"))
        {
            return Some(InstallerKind::WixBurn);
        }

        // Squirrel：Update.exe --uninstall
        if exe_name == "update.exe" && contains_flag(&params_lower, "--uninstall") {
            return Some(InstallerKind::Squirrel);
        }

        // InstallShield 特征路径或专用命令参数
        if lower.contains("installshield installation information")
            || exe_name == "isuninst.exe"
            || (lower.contains("installshield") && lower.contains("setup.exe"))
            || (params_lower.contains("-runfromtemp") && params_lower.contains("-removeonly"))
        {
            return Some(InstallerKind::InstallShield);
        }

        // Inno Setup：unins000.exe 等标准卸载文件名
        if is_inno_uninstaller_exe_name(&exe_name) {
            return Some(InstallerKind::Inno);
        }

        // NSIS 独有的 _?= 命令行后缀
        if params_lower.contains("_?=") {
            return Some(InstallerKind::Nsis);
        }
    }

    if dir_sigs.has_installshield_files
        || app
            .key_name
            .trim()
            .to_ascii_lowercase()
            .starts_with("installshield_{")
    {
        return Some(InstallerKind::InstallShield);
    }

    if app.key_name.trim().to_ascii_lowercase().ends_with("_is1") {
        return Some(InstallerKind::Inno);
    }

    None
}

fn is_inno_uninstaller_exe_name(file_name_lower: &str) -> bool {
    let Some(stem) = file_name_lower.strip_suffix(".exe") else {
        return false;
    };
    let Some(digits) = stem.strip_prefix("unins") else {
        return false;
    };
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

fn contains_flag(params_lower: &str, flag_lower: &str) -> bool {
    params_lower
        .split_whitespace()
        .any(|tok| tok == flag_lower || tok.starts_with(&format!("{flag_lower}=")))
}

fn contains_word_ascii(haystack_lower: &str, word_lower: &str) -> bool {
    haystack_lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| tok == word_lower)
}

/// 从磁盘 PE 文件有界读取头部与 `.rsrc` 资源段并提取指纹信息（绝不读取整个大文件，绝不崩溃）。
pub fn extract_pe_fingerprint(path: &Path) -> Option<PeFingerprint> {
    let mut file = File::open(path).ok()?;
    let file_len = file.metadata().ok()?.len();
    if file_len < 64 {
        return None;
    }

    let hdr_len = usize::try_from(file_len)
        .unwrap_or(usize::MAX)
        .min(MAX_PE_HEADERS_BYTES);
    let mut hdr_buf = AlignedBuf::with_zeroed_bytes(hdr_len);
    file.read_exact(hdr_buf.as_bytes_mut()).ok()?;

    let pe = PeFile::from_bytes(hdr_buf.as_bytes()).ok()?;
    let sections = pe.section_headers().as_slice().to_vec();

    let mut fp = PeFingerprint {
        section_names: collect_section_names(&sections),
        ..Default::default()
    };

    // 检查 Overlay 起始区域是否含 NSIS 魔数（受 512 字节上限约束）
    if let Some(pe_end) = compute_pe_sections_end(&sections)
        && file_len > u64::from(pe_end)
    {
        let probe_len = usize::try_from(file_len - u64::from(pe_end))
            .unwrap_or(MAX_OVERLAY_PROBE_BYTES)
            .min(MAX_OVERLAY_PROBE_BYTES);
        if probe_len >= NSIS_OVERLAY_MAGIC.len()
            && file.seek(SeekFrom::Start(u64::from(pe_end))).is_ok()
        {
            let mut overlay_buf = vec![0u8; probe_len];
            if file.read_exact(&mut overlay_buf).is_ok()
                && bytes_contains(&overlay_buf, NSIS_OVERLAY_MAGIC)
            {
                fp.has_nsis_overlay_magic = true;
            }
        }
    }

    let rsrc_dir = pe
        .data_directory()
        .get(IMAGE_DIRECTORY_ENTRY_RESOURCE)
        .copied()?;
    if rsrc_dir.VirtualAddress == 0 || rsrc_dir.Size == 0 {
        return Some(fp);
    }

    let rsrc_sec = find_section_for_rva(&sections, rsrc_dir.VirtualAddress)?;
    let offset_in_sec = rsrc_dir
        .VirtualAddress
        .checked_sub(rsrc_sec.VirtualAddress)?;
    let rsrc_file_offset = u64::from(rsrc_sec.PointerToRawData) + u64::from(offset_in_sec);
    if rsrc_file_offset >= file_len {
        return Some(fp);
    }
    let avail_in_sec = u64::from(rsrc_sec.SizeOfRawData.saturating_sub(offset_in_sec));
    let avail_in_file = file_len - rsrc_file_offset;
    let total_rsrc_avail = avail_in_sec.min(avail_in_file);
    if total_rsrc_avail == 0 {
        return Some(fp);
    }

    let read_len = usize::try_from(total_rsrc_avail)
        .unwrap_or(MAX_RSRC_SECTION_BYTES)
        .min(MAX_RSRC_SECTION_BYTES);
    if file.seek(SeekFrom::Start(rsrc_file_offset)).is_err() {
        return Some(fp);
    }
    let mut rsrc_buf = AlignedBuf::with_zeroed_bytes(read_len);
    if file.read_exact(rsrc_buf.as_bytes_mut()).is_err() {
        return Some(fp);
    }

    let resources = Resources::new(rsrc_buf.as_bytes(), &rsrc_dir);
    let need_targeted_fallback = extract_manifest_and_version_from_resources(&resources, &mut fp);

    // 若 `.rsrc` 本身超大（> 4 MiB）且清单/版本资源位于 4 MiB 之外，仅按 RVA 单独读取目标数据项（上限 256 KiB）
    if need_targeted_fallback && total_rsrc_avail > MAX_RSRC_SECTION_BYTES as u64 {
        let dir_prefix_len = read_len.min(MAX_RSRC_DIR_PREFIX_BYTES);
        let dir_res = Resources::new(&rsrc_buf.as_bytes()[..dir_prefix_len], &rsrc_dir);
        if fp.manifest_assembly_names.is_empty()
            && fp.manifest_description.is_none()
            && let Some((rva, size)) = find_manifest_rva_and_size(&dir_res)
            && let Some(raw) = read_rva_slice_from_file(
                &mut file,
                file_len,
                &sections,
                rva,
                size,
                MAX_SINGLE_RESOURCE_BYTES,
            )
        {
            parse_manifest_bytes(raw.as_bytes(), &mut fp);
        }
        if fp.company_name.is_none()
            && fp.comments.is_none()
            && fp.file_description.is_none()
            && fp.product_name.is_none()
            && let Some((rva, size)) = find_version_rva_and_size(&dir_res)
            && let Some(raw) = read_rva_slice_from_file(
                &mut file,
                file_len,
                &sections,
                rva,
                size,
                MAX_SINGLE_RESOURCE_BYTES,
            )
        {
            parse_version_info_bytes(raw.as_bytes(), &mut fp);
        }
    }

    Some(fp)
}

/// 从内存字节切片安全解析 PE 指纹（仅供单测与受限内存块解析使用，超出大小限制返回 `None`）。
pub fn extract_pe_fingerprint_from_bytes(bytes: &[u8]) -> Option<PeFingerprint> {
    if bytes.len() < 64 || bytes.len() > MAX_IN_MEMORY_PE_BYTES {
        return None;
    }
    let aligned = AlignedBuf::from_bytes(bytes);
    let pe = PeFile::from_bytes(aligned.as_bytes()).ok()?;
    let sections = pe.section_headers().as_slice();

    let mut fp = PeFingerprint {
        section_names: collect_section_names(sections),
        ..Default::default()
    };

    if let Some(pe_end) = compute_pe_sections_end(sections)
        && let Some(overlay) = aligned.as_bytes().get(pe_end as usize..)
    {
        let probe_len = overlay.len().min(MAX_OVERLAY_PROBE_BYTES);
        if bytes_contains(&overlay[..probe_len], NSIS_OVERLAY_MAGIC) {
            fp.has_nsis_overlay_magic = true;
        }
    }

    let resources = match &pe {
        Wrap::T64(p64) => pelite::pe64::Pe::resources(*p64).ok(),
        Wrap::T32(p32) => pelite::pe32::Pe::resources(*p32).ok(),
    };
    if let Some(res) = resources {
        let _ = extract_manifest_and_version_from_resources(&res, &mut fp);
    }

    Some(fp)
}

fn collect_section_names(sections: &[SectionHeader]) -> Vec<String> {
    sections
        .iter()
        .take(96)
        .filter_map(|sec| sec.name().ok())
        .map(|s| s.trim_matches('\0').to_owned())
        .filter(|s| !s.is_empty())
        .collect()
}

fn compute_pe_sections_end(sections: &[SectionHeader]) -> Option<u32> {
    sections
        .iter()
        .filter(|s| s.SizeOfRawData > 0)
        .filter_map(|s| s.PointerToRawData.checked_add(s.SizeOfRawData))
        .max()
}

fn find_section_for_rva(sections: &[SectionHeader], rva: u32) -> Option<&SectionHeader> {
    sections.iter().find(|sec| {
        let span = sec.VirtualSize.max(sec.SizeOfRawData);
        let end = sec.VirtualAddress.saturating_add(span);
        sec.VirtualAddress <= rva && rva < end
    })
}

fn read_rva_slice_from_file(
    file: &mut File,
    file_len: u64,
    sections: &[SectionHeader],
    rva: u32,
    size: u32,
    max_bytes: usize,
) -> Option<AlignedBuf> {
    if size == 0 {
        return None;
    }
    let sec = find_section_for_rva(sections, rva)?;
    let delta = rva.checked_sub(sec.VirtualAddress)?;
    if delta >= sec.SizeOfRawData {
        return None;
    }
    let file_offset = u64::from(sec.PointerToRawData) + u64::from(delta);
    if file_offset >= file_len {
        return None;
    }
    let avail_sec = u64::from(sec.SizeOfRawData - delta);
    let avail_file = file_len - file_offset;
    let capped = usize::try_from(u64::from(size).min(avail_sec).min(avail_file))
        .ok()?
        .min(max_bytes);
    if capped == 0 {
        return None;
    }
    file.seek(SeekFrom::Start(file_offset)).ok()?;
    let mut buf = AlignedBuf::with_zeroed_bytes(capped);
    file.read_exact(buf.as_bytes_mut()).ok()?;
    Some(buf)
}

/// 返回 `true` 表示因资源节边界越界可能需要对大 `.rsrc` 做定向 RVA 读取。
fn extract_manifest_and_version_from_resources(
    resources: &Resources<'_>,
    fp: &mut PeFingerprint,
) -> bool {
    let mut need_fallback = false;

    match find_manifest_entry(resources) {
        Ok(bytes) => parse_manifest_bytes(bytes, fp),
        Err(FindError::Pe(pelite::Error::Bounds)) => need_fallback = true,
        Err(_) => {}
    }

    match find_version_entry(resources) {
        Ok(bytes) => parse_version_info_bytes(bytes, fp),
        Err(FindError::Pe(pelite::Error::Bounds)) => need_fallback = true,
        Err(_) => {}
    }

    need_fallback
}

fn find_manifest_entry<'a>(resources: &Resources<'a>) -> Result<&'a [u8], FindError> {
    if let Ok(manifest_str) = resources.manifest() {
        return Ok(manifest_str.as_bytes());
    }
    let bytes = resources
        .root()?
        .get_dir(Name::MANIFEST)?
        .first_dir()?
        .first_data()?
        .bytes()?;
    Ok(bytes)
}

fn find_manifest_rva_and_size(resources: &Resources<'_>) -> Option<(u32, u32)> {
    let data = resources
        .root()
        .ok()?
        .get_dir(Name::MANIFEST)
        .ok()?
        .first_dir()
        .ok()?
        .first_data()
        .ok()?;
    let img = data.image();
    Some((img.OffsetToData, img.Size))
}

fn find_version_entry<'a>(resources: &Resources<'a>) -> Result<&'a [u8], FindError> {
    if let Ok(bytes) = resources.find_resource(&[Name::VERSION, Name::Id(1)]) {
        return Ok(bytes);
    }
    let bytes = resources
        .root()?
        .get_dir(Name::VERSION)?
        .first_dir()?
        .first_data()?
        .bytes()?;
    Ok(bytes)
}

fn find_version_rva_and_size(resources: &Resources<'_>) -> Option<(u32, u32)> {
    let data = resources
        .root()
        .ok()?
        .get_dir(Name::VERSION)
        .ok()?
        .first_dir()
        .ok()?
        .first_data()
        .ok()?;
    let img = data.image();
    Some((img.OffsetToData, img.Size))
}

fn parse_manifest_bytes(raw: &[u8], fp: &mut PeFingerprint) {
    if raw.is_empty() || raw.len() > MAX_SINGLE_RESOURCE_BYTES {
        return;
    }
    let xml_owned = decode_manifest_xml(raw);
    let cleaned =
        xml_owned.trim_matches(|c: char| c == '\u{feff}' || c == '\0' || c.is_whitespace());
    if cleaned.is_empty() {
        return;
    }
    let Ok(doc) = roxmltree::Document::parse(cleaned) else {
        return;
    };

    for node in doc.descendants() {
        if !node.is_element() {
            continue;
        }
        let tag = node.tag_name().name();
        if tag.eq_ignore_ascii_case("assemblyIdentity")
            && let Some(name) = node.attribute("name")
        {
            let trimmed = name.trim();
            if !trimmed.is_empty()
                && !fp
                    .manifest_assembly_names
                    .iter()
                    .any(|n| n.eq_ignore_ascii_case(trimmed))
            {
                fp.manifest_assembly_names.push(trimmed.to_owned());
            }
        } else if tag.eq_ignore_ascii_case("description")
            && fp.manifest_description.is_none()
            && let Some(text) = node.text()
        {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                fp.manifest_description = Some(trimmed.to_owned());
            }
        }
    }
}

fn decode_manifest_xml(raw: &[u8]) -> String {
    if raw.starts_with(&[0xFF, 0xFE]) && raw.len() >= 2 {
        let u16s: Vec<u16> = raw[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    if raw.starts_with(&[0xFE, 0xFF]) && raw.len() >= 2 {
        let u16s: Vec<u16> = raw[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect();
        return String::from_utf16_lossy(&u16s);
    }
    String::from_utf8_lossy(raw).into_owned()
}

fn parse_version_info_bytes(raw: &[u8], fp: &mut PeFingerprint) {
    if raw.len() < 16 || raw.len() > MAX_SINGLE_RESOURCE_BYTES {
        return;
    }
    // 拷贝至 4 字节对齐缓冲区并预先校验 TLV 结构，彻底杜绝畸形资源的未对齐或越界切片崩溃
    let aligned = AlignedBuf::from_bytes(raw);
    let words_u16: Vec<u16> = aligned
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    if !validate_version_info_root(&words_u16) {
        return;
    }

    let Ok(vi) = VersionInfo::try_from(aligned.as_bytes()) else {
        return;
    };
    let mut visitor = PeVersionVisitor { fp };
    vi.visit(&mut visitor);

    if fp.file_version.is_none()
        && let Some(fixed) = vi.fixed()
    {
        let v = fixed.dwFileVersion;
        if (v.Major | v.Minor | v.Patch | v.Build) != 0 {
            fp.file_version = Some(format!("{}.{}.{}.{}", v.Major, v.Minor, v.Patch, v.Build));
        }
    }
    if fp.product_version.is_none()
        && let Some(fixed) = vi.fixed()
    {
        let v = fixed.dwProductVersion;
        if (v.Major | v.Minor | v.Patch | v.Build) != 0 {
            fp.product_version = Some(format!("{}.{}.{}.{}", v.Major, v.Minor, v.Patch, v.Build));
        }
    }
}

struct PeVersionVisitor<'a> {
    fp: &'a mut PeFingerprint,
}

impl<'a> Visit<'_> for PeVersionVisitor<'a> {
    fn string(&mut self, key: &[u16], value: &[u16]) {
        let key_str = String::from_utf16_lossy(key);
        let val_str = String::from_utf16_lossy(value)
            .trim_matches('\0')
            .trim()
            .to_owned();
        if val_str.is_empty() {
            return;
        }
        match key_str.trim() {
            "Comments" if self.fp.comments.is_none() => self.fp.comments = Some(val_str),
            "CompanyName" if self.fp.company_name.is_none() => self.fp.company_name = Some(val_str),
            "FileDescription" if self.fp.file_description.is_none() => {
                self.fp.file_description = Some(val_str)
            }
            "ProductName" if self.fp.product_name.is_none() => self.fp.product_name = Some(val_str),
            "InternalName" if self.fp.internal_name.is_none() => {
                self.fp.internal_name = Some(val_str)
            }
            "OriginalFilename" if self.fp.original_filename.is_none() => {
                self.fp.original_filename = Some(val_str)
            }
            "FileVersion" if self.fp.file_version.is_none() => self.fp.file_version = Some(val_str),
            "ProductVersion" if self.fp.product_version.is_none() => {
                self.fp.product_version = Some(val_str)
            }
            _ => {}
        }
    }
}

#[derive(Copy, Clone)]
enum TlvValueKind {
    Zero,
    Bytes,
    Words,
}

/// 在调用 `pelite::VersionInfo::visit` 前先严格校验每个 TLV 节点与对齐偏移，
/// 防止畸形 `VS_VERSIONINFO` 在 `pelite` 内部 `key.len().align_to(2) + 4` 处触发越界 panic。
fn validate_version_info_root(words: &[u16]) -> bool {
    validate_tlv_list(words, TlvValueKind::Bytes, 0)
}

fn validate_tlv_list(mut words: &[u16], kind: TlvValueKind, depth: usize) -> bool {
    if depth > 4 {
        return false;
    }
    let mut iterations = 0usize;
    while !words.is_empty() {
        iterations += 1;
        if iterations > 256 || words.len() < 4 {
            return false;
        }
        let w_len_words = (words[0] as usize / 2).max(4);
        if w_len_words > words.len() {
            return false;
        }
        let value_words = match kind {
            TlvValueKind::Zero => {
                if words[1] != 0 {
                    return false;
                }
                0
            }
            TlvValueKind::Bytes => words[1] as usize / 2,
            TlvValueKind::Words => words[1] as usize,
        };

        let node = &words[..w_len_words];
        let after_header = &node[3..];
        let Some(nul_pos) = after_header.iter().position(|&w| w == 0) else {
            return false;
        };
        let key_words_aligned = (nul_pos + 1) & !1;
        let value_start = match key_words_aligned.checked_add(4) {
            Some(v) if v <= node.len() => v,
            _ => return false,
        };
        let body = &node[value_start..];
        if value_words > body.len() {
            return false;
        }
        let children_start = ((value_words + 1) & !1).min(body.len());
        let children = &body[children_start..];

        let key_str = String::from_utf16_lossy(&after_header[..nul_pos]);
        match depth {
            0 => {
                if !validate_tlv_list(children, TlvValueKind::Zero, depth + 1) {
                    return false;
                }
                return true;
            }
            1 if key_str == "StringFileInfo" => {
                if !validate_tlv_list(children, TlvValueKind::Zero, depth + 1) {
                    return false;
                }
            }
            1 if key_str == "VarFileInfo" => {
                if !validate_tlv_list(children, TlvValueKind::Bytes, depth + 1) {
                    return false;
                }
            }
            2 if !validate_tlv_list(children, TlvValueKind::Words, depth + 1) => {
                return false;
            }
            _ => {}
        }

        let next_start = ((w_len_words + 1) & !1).min(words.len());
        words = &words[next_start..];
    }
    true
}

fn bytes_contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn normalize_opt_dir(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches('"').trim();
    if trimmed.is_empty() {
        return None;
    }
    let expanded = expand_env(trimmed);
    let final_dir = expanded.trim().trim_matches('"').trim();
    if final_dir.is_empty() {
        return None;
    }
    Some(final_dir.to_owned())
}

fn build_uninstall_reg_path(app: &InstalledApp) -> Option<String> {
    if !app.registry_path.trim().is_empty() {
        Some(app.registry_path.trim().to_owned())
    } else if !app.key_name.trim().is_empty() {
        Some(format!(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{}",
            app.key_name.trim()
        ))
    } else {
        None
    }
}

fn resolve_nsis_install_dir(app: &InstalledApp, uninst_exe: &str) -> Option<String> {
    if let Some(from_reg) = normalize_opt_dir(&app.install_location) {
        let cleaned = strip_non_root_trailing_sep(&from_reg);
        if !cleaned.is_empty() && !is_shared_root_dir(&cleaned.to_ascii_lowercase()) {
            return Some(cleaned);
        }
    }

    let parent = Path::new(uninst_exe).parent()?;
    let raw = parent.to_string_lossy();
    let cleaned = strip_non_root_trailing_sep(raw.trim().trim_matches('"'));
    if cleaned.is_empty() || is_shared_root_dir(&cleaned.to_ascii_lowercase()) {
        return None;
    }
    Some(cleaned)
}

fn strip_non_root_trailing_sep(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"').trim();
    if trimmed.len() == 3
        && trimmed.as_bytes()[1] == b':'
        && matches!(trimmed.as_bytes()[2], b'\\' | b'/')
    {
        return trimmed.to_owned();
    }
    trimmed.trim_end_matches(['\\', '/']).to_owned()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;
    use crate::model::Scope;
    use crate::sources::scan_primary_sources;

    static DETECTOR_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let unique = format!(
                "fu_p2_1_det_{tag}_{}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0),
                DETECTOR_TEST_SEQ.fetch_add(1, Ordering::Relaxed)
            );
            let dir = std::env::temp_dir().join(unique);
            fs::create_dir_all(&dir).expect("创建检测器测试临时目录失败");
            Self(dir)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn base_app() -> InstalledApp {
        InstalledApp {
            key_name: "DemoApp".to_owned(),
            scope: Some(Scope::MachineX64),
            name: "Demo App".to_owned(),
            install_location: r"C:\Program Files\Demo App".to_owned(),
            uninstall_string: r#""C:\Program Files\Demo App\uninstall.exe""#.to_owned(),
            ..Default::default()
        }
    }

    /// 构造一个合法的最小 PE32+ 内存镜像，支持可选节名、Manifest XML、VS_VERSIONINFO 与 Overlay。
    fn build_synthetic_pe(
        extra_section_name: Option<&[u8; 8]>,
        manifest_xml: Option<&[u8]>,
        version_info_words: Option<&[u16]>,
        overlay: Option<&[u8]>,
    ) -> Vec<u8> {
        let num_sections: u16 = if extra_section_name.is_some() { 2 } else { 1 };
        let rsrc_raw_offset: u32 = 0x400;
        let rsrc_rva: u32 = 0x2000;

        // 构造简化的两类型（RT_MANIFEST=24 / RT_VERSION=16）3 级资源树
        let mut rsrc = Vec::<u8>::new();
        let mut type_entries: Vec<(u32, Vec<u8>)> = Vec::new();
        if let Some(v_words) = version_info_words {
            let mut bytes = Vec::with_capacity(v_words.len() * 2);
            for w in v_words {
                bytes.extend_from_slice(&w.to_le_bytes());
            }
            type_entries.push((16, bytes));
        }
        if let Some(m_bytes) = manifest_xml {
            type_entries.push((24, m_bytes.to_vec()));
        }

        // 目录结构布局：
        // Root dir (16 + N*8)
        // Per type: ID dir (16 + 8) + Lang dir (16 + 8) + DataEntry (16)
        // Followed by 4-byte aligned resource data payloads
        let n = type_entries.len();
        let root_size = 16 + n * 8;
        let per_type_meta = (16 + 8) + (16 + 8) + 16;
        let meta_total = root_size + n * per_type_meta;
        rsrc.resize(meta_total, 0);

        // Root IMAGE_RESOURCE_DIRECTORY
        rsrc[14..16].copy_from_slice(&(n as u16).to_le_bytes());

        for (i, (type_id, payload)) in type_entries.iter().enumerate() {
            let root_entry_off = 16 + i * 8;
            let id_dir_off = root_size + i * per_type_meta;
            let lang_dir_off = id_dir_off + 24;
            let data_entry_off = lang_dir_off + 24;

            // Root entry -> subdir at id_dir_off
            rsrc[root_entry_off..root_entry_off + 4].copy_from_slice(&type_id.to_le_bytes());
            rsrc[root_entry_off + 4..root_entry_off + 8]
                .copy_from_slice(&(0x8000_0000u32 | id_dir_off as u32).to_le_bytes());

            // ID dir (1 entry: ID=1 -> lang_dir_off)
            rsrc[id_dir_off + 14..id_dir_off + 16].copy_from_slice(&1u16.to_le_bytes());
            rsrc[id_dir_off + 16..id_dir_off + 20].copy_from_slice(&1u32.to_le_bytes());
            rsrc[id_dir_off + 20..id_dir_off + 24]
                .copy_from_slice(&(0x8000_0000u32 | lang_dir_off as u32).to_le_bytes());

            // Lang dir (1 entry: 1033 -> data_entry_off)
            rsrc[lang_dir_off + 14..lang_dir_off + 16].copy_from_slice(&1u16.to_le_bytes());
            rsrc[lang_dir_off + 16..lang_dir_off + 20].copy_from_slice(&1033u32.to_le_bytes());
            rsrc[lang_dir_off + 20..lang_dir_off + 24]
                .copy_from_slice(&(data_entry_off as u32).to_le_bytes());

            // 4 字节对齐追加数据负载
            while !rsrc.len().is_multiple_of(4) {
                rsrc.push(0);
            }
            let data_off_in_rsrc = rsrc.len();
            rsrc.extend_from_slice(payload);

            // IMAGE_RESOURCE_DATA_ENTRY
            let data_rva = rsrc_rva + data_off_in_rsrc as u32;
            rsrc[data_entry_off..data_entry_off + 4].copy_from_slice(&data_rva.to_le_bytes());
            rsrc[data_entry_off + 4..data_entry_off + 8]
                .copy_from_slice(&(payload.len() as u32).to_le_bytes());
            rsrc[data_entry_off + 8..data_entry_off + 12].copy_from_slice(&65001u32.to_le_bytes());
        }

        let rsrc_virtual_size = rsrc.len() as u32;
        let rsrc_raw_size = (rsrc.len().max(0x200) + 0x1FF) & !0x1FF;
        rsrc.resize(rsrc_raw_size, 0);

        let extra_raw_offset = rsrc_raw_offset + rsrc_raw_size as u32;
        let extra_raw_size: u32 = if extra_section_name.is_some() {
            0x200
        } else {
            0
        };
        let size_of_image = rsrc_rva + ((rsrc_raw_size as u32 + 0xFFF) & !0xFFF) + 0x1000;

        let mut pe = vec![0u8; (extra_raw_offset + extra_raw_size) as usize];
        // DOS Header
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());

        // NT Headers at 0x80 (PE32+)
        let nt = 0x80usize;
        pe[nt..nt + 4].copy_from_slice(b"PE\0\0");
        // IMAGE_FILE_HEADER
        pe[nt + 4..nt + 6].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
        pe[nt + 6..nt + 8].copy_from_slice(&num_sections.to_le_bytes());
        pe[nt + 20..nt + 22].copy_from_slice(&0xF0u16.to_le_bytes()); // SizeOfOptionalHeader = 240
        pe[nt + 22..nt + 24].copy_from_slice(&0x0022u16.to_le_bytes()); // Characteristics

        // IMAGE_OPTIONAL_HEADER64 at nt + 24 (len 240)
        let opt = nt + 24;
        pe[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+
        pe[opt + 56..opt + 60].copy_from_slice(&size_of_image.to_le_bytes());
        pe[opt + 60..opt + 64].copy_from_slice(&rsrc_raw_offset.to_le_bytes()); // SizeOfHeaders
        pe[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes

        // DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE = 2] starts at opt + 112 + 2*8
        if !type_entries.is_empty() {
            let dd_rsrc = opt + 112 + 2 * 8;
            pe[dd_rsrc..dd_rsrc + 4].copy_from_slice(&rsrc_rva.to_le_bytes());
            pe[dd_rsrc + 4..dd_rsrc + 8].copy_from_slice(&rsrc_virtual_size.to_le_bytes());
        }

        // Section 0: .rsrc at opt + 240
        let sec0 = opt + 240;
        pe[sec0..sec0 + 8].copy_from_slice(b".rsrc\0\0\0");
        pe[sec0 + 8..sec0 + 12].copy_from_slice(&rsrc_virtual_size.to_le_bytes());
        pe[sec0 + 12..sec0 + 16].copy_from_slice(&rsrc_rva.to_le_bytes());
        pe[sec0 + 16..sec0 + 20].copy_from_slice(&(rsrc_raw_size as u32).to_le_bytes());
        pe[sec0 + 20..sec0 + 24].copy_from_slice(&rsrc_raw_offset.to_le_bytes());

        if let Some(sec_name) = extra_section_name {
            let sec1 = sec0 + 40;
            pe[sec1..sec1 + 8].copy_from_slice(sec_name);
            pe[sec1 + 8..sec1 + 12].copy_from_slice(&extra_raw_size.to_le_bytes());
            pe[sec1 + 12..sec1 + 16].copy_from_slice(&(rsrc_rva + 0x1000).to_le_bytes());
            pe[sec1 + 16..sec1 + 20].copy_from_slice(&extra_raw_size.to_le_bytes());
            pe[sec1 + 20..sec1 + 24].copy_from_slice(&extra_raw_offset.to_le_bytes());
        }

        pe[rsrc_raw_offset as usize..rsrc_raw_offset as usize + rsrc.len()].copy_from_slice(&rsrc);
        if let Some(ov) = overlay {
            pe.extend_from_slice(ov);
        }
        pe
    }

    fn encode_tlv_node(
        key: &str,
        value_words: &[u16],
        w_value_len_in_bytes: bool,
        w_type: u16,
        children: &[u16],
    ) -> Vec<u16> {
        let mut out = vec![0u16; 3];
        out.extend(key.encode_utf16());
        out.push(0);
        while !out.len().is_multiple_of(2) {
            out.push(0);
        }
        out.extend_from_slice(value_words);
        while !out.len().is_multiple_of(2) {
            out.push(0);
        }
        out.extend_from_slice(children);
        let byte_len = (out.len() * 2) as u16;
        out[0] = byte_len;
        out[1] = if w_value_len_in_bytes {
            (value_words.len() * 2) as u16
        } else {
            value_words.len() as u16
        };
        out[2] = w_type;
        out
    }

    fn build_synthetic_version_info(pairs: &[(&str, &str)]) -> Vec<u16> {
        let mut string_nodes = Vec::new();
        for (k, v) in pairs {
            let mut v_words: Vec<u16> = v.encode_utf16().collect();
            v_words.push(0);
            let node = encode_tlv_node(k, &v_words, false, 1, &[]);
            while string_nodes.len() % 2 != 0 {
                string_nodes.push(0);
            }
            string_nodes.extend(node);
        }
        let table = encode_tlv_node("040904B0", &[], true, 1, &string_nodes);
        let string_file_info = encode_tlv_node("StringFileInfo", &[], true, 1, &table);
        encode_tlv_node("VS_VERSION_INFO", &[], true, 0, &string_file_info)
    }

    #[test]
    fn detect_layer_msi_and_wixburn_guid_disambiguation() {
        // 1) WindowsInstaller == 1 -> Msi
        let msi = InstalledApp {
            key_name: "{11111111-2222-3333-4444-555555555555}".to_owned(),
            is_msi: true,
            flags: AppFlags::WINDOWS_INSTALLER,
            uninstall_string: "MsiExec.exe /I{11111111-2222-3333-4444-555555555555}".to_owned(),
            ..Default::default()
        };
        assert_eq!(detect(&msi), InstallerKind::Msi);

        // 2) GUID 键名但无 WindowsInstaller 且无非 msiexec 命令行 -> Msi
        let guid_only = InstalledApp {
            key_name: "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}".to_owned(),
            ..Default::default()
        };
        assert_eq!(detect(&guid_only), InstallerKind::Msi);

        // 3) WiX Burn 也常用 {GUID} 作键名，但 UninstallString 指向 Package Cache + /uninstall -> 必须识别为 WixBurn
        let burn_with_guid = InstalledApp {
            key_name: "{0e4ccf1b-d073-4cfe-8a24-e86185719b56}".to_owned(),
            uninstall_string: r#""C:\ProgramData\Package Cache\{0e4ccf1b-d073-4cfe-8a24-e86185719b56}\VC_redist.x64.exe" /uninstall"#.to_owned(),
            ..Default::default()
        };
        assert_eq!(
            detect_from_signals(&burn_with_guid, &DirSignatures::default(), None),
            InstallerKind::WixBurn
        );
    }

    #[test]
    fn detect_pure_pe_manifest_versioninfo_and_sections() {
        let app = base_app();
        let empty_dir = DirSignatures::default();

        // NSIS Manifest
        let nsis_pe = PeFingerprint {
            manifest_assembly_names: vec!["Nullsoft.NSIS.exehead".to_owned()],
            ..Default::default()
        };
        assert_eq!(
            detect_from_signals(&app, &empty_dir, Some(&nsis_pe)),
            InstallerKind::Nsis
        );

        // Inno Manifest
        let inno_manifest_pe = PeFingerprint {
            manifest_assembly_names: vec!["JR.Inno.Setup".to_owned()],
            ..Default::default()
        };
        assert_eq!(
            detect_from_signals(&app, &empty_dir, Some(&inno_manifest_pe)),
            InstallerKind::Inno
        );

        // Inno VersionInfo Comments
        let inno_vi_pe = PeFingerprint {
            comments: Some("This installation was built with Inno Setup.".to_owned()),
            ..Default::default()
        };
        assert_eq!(
            detect_from_signals(&app, &empty_dir, Some(&inno_vi_pe)),
            InstallerKind::Inno
        );

        // WiX Burn .wixburn section
        let burn_sec_pe = PeFingerprint {
            section_names: vec![".text".into(), ".rsrc".into(), ".wixburn".into()],
            ..Default::default()
        };
        assert_eq!(
            detect_from_signals(&app, &empty_dir, Some(&burn_sec_pe)),
            InstallerKind::WixBurn
        );

        // InstallShield VersionInfo
        let is_pe = PeFingerprint {
            company_name: Some("Flexera Software LLC".to_owned()),
            file_description: Some("InstallShield (R) Setup Launcher".to_owned()),
            ..Default::default()
        };
        assert_eq!(
            detect_from_signals(&app, &empty_dir, Some(&is_pe)),
            InstallerKind::InstallShield
        );

        // Squirrel directory layout & Update.exe command
        let squirrel_dir = DirSignatures {
            has_squirrel_layout: true,
            ..Default::default()
        };
        assert_eq!(
            detect_from_signals(&app, &squirrel_dir, None),
            InstallerKind::Squirrel
        );

        let squirrel_cmd_app = InstalledApp {
            uninstall_string: r#""C:\Users\Demo\AppData\Local\Discord\Update.exe" --uninstall"#
                .to_owned(),
            ..Default::default()
        };
        assert_eq!(
            detect_from_signals(&squirrel_cmd_app, &empty_dir, None),
            InstallerKind::Squirrel
        );

        // 无任何特征的自定义自绘卸载器 -> 必须返回 Unknown
        let custom_pe = PeFingerprint {
            company_name: Some("Contoso Studio".to_owned()),
            file_description: Some("Contoso Uninstaller".to_owned()),
            manifest_assembly_names: vec!["Contoso.Client.Uninstaller".to_owned()],
            ..Default::default()
        };
        assert_eq!(
            detect_from_signals(&app, &empty_dir, Some(&custom_pe)),
            InstallerKind::Unknown
        );
    }

    #[test]
    fn pe_parser_extracts_manifest_version_and_handles_corrupt_inputs_safely() {
        let manifest = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="1.0.0.0" processorArchitecture="*" name="Nullsoft.NSIS.exehead" type="win32"/>
  <description>Nullsoft Install System v3.09</description>
</assembly>"#;
        let vi_words = build_synthetic_version_info(&[
            ("CompanyName", "Demo Corp"),
            ("Comments", "Built with Inno Setup"),
            ("FileDescription", "Demo Setup"),
            ("ProductName", "Demo App"),
        ]);
        let pe_bytes = build_synthetic_pe(
            Some(b".wixburn"),
            Some(manifest),
            Some(&vi_words),
            Some(NSIS_OVERLAY_MAGIC),
        );

        let fp = extract_pe_fingerprint_from_bytes(&pe_bytes).expect("应成功解析合成 PE");
        assert!(fp.section_names.iter().any(|s| s == ".wixburn"));
        assert!(
            fp.manifest_assembly_names
                .iter()
                .any(|n| n == "Nullsoft.NSIS.exehead")
        );
        assert_eq!(
            fp.manifest_description.as_deref(),
            Some("Nullsoft Install System v3.09")
        );
        assert_eq!(fp.company_name.as_deref(), Some("Demo Corp"));
        assert_eq!(fp.comments.as_deref(), Some("Built with Inno Setup"));
        assert!(fp.has_nsis_overlay_magic);

        // 畸形短输入 / 非 PE / 奇数长度不对齐 VS_VERSIONINFO 均不得崩溃
        assert!(extract_pe_fingerprint_from_bytes(b"not-a-pe").is_none());
        let corrupt_vi = [10u16, 0, 1, b'A' as u16, 0]; // 会触发未校验 pelite 越界切片的边界畸形节点
        let corrupt_pe = build_synthetic_pe(None, None, Some(&corrupt_vi), None);
        let fp_corrupt = extract_pe_fingerprint_from_bytes(&corrupt_pe)
            .expect("畸形版本资源不应使 PE 解析失败崩溃");
        assert!(fp_corrupt.comments.is_none());

        // 磁盘有界读取测试：写入含大尾部填充的临时文件，验证仅读头部与资源段即可识别
        let temp = TempDirGuard::new("pe_file");
        let exe_path = temp.0.join("setup.exe");
        let mut on_disk = build_synthetic_pe(None, Some(manifest), None, None);
        on_disk.extend(vec![0u8; 512 * 1024]);
        fs::write(&exe_path, on_disk).unwrap();

        let disk_fp = extract_pe_fingerprint(&exe_path).expect("磁盘读取 PE 指纹失败");
        assert!(
            disk_fp
                .manifest_assembly_names
                .iter()
                .any(|n| n == "Nullsoft.NSIS.exehead")
        );
    }

    #[test]
    fn dir_signatures_detect_inno_and_squirrel_in_temp_dir() {
        let temp = TempDirGuard::new("dirs");
        let inno_dir = temp.0.join("InnoApp");
        fs::create_dir_all(&inno_dir).unwrap();
        fs::write(inno_dir.join("unins000.dat"), b"inno-dat").unwrap();
        let inno_sigs = inspect_dir_signatures(std::slice::from_ref(&inno_dir));
        assert!(inno_sigs.has_inno_files);
        assert!(!inno_sigs.has_squirrel_layout);

        let sq_dir = temp.0.join("SquirrelApp");
        fs::create_dir_all(sq_dir.join("app-1.2.3")).unwrap();
        fs::write(sq_dir.join("Update.exe"), b"stub").unwrap();
        let sq_sigs = inspect_dir_signatures(&[sq_dir]);
        assert!(sq_sigs.has_squirrel_layout);
    }

    #[test]
    fn silent_command_generation_covers_all_installers_and_nsis_rules() {
        // 1) QuietUninstallString 最高优先级
        let with_quiet = InstalledApp {
            key_name: "CustomQuiet".to_owned(),
            uninstall_string: r#""C:\Program Files\Demo\uninst.exe""#.to_owned(),
            quiet_uninstall_string: r#""C:\Program Files\Demo\uninst.exe" --silent --force"#
                .to_owned(),
            ..Default::default()
        };
        let q_spec = silent_command(&with_quiet, InstallerKind::Unknown)
            .expect("有 QuietUninstallString 时即使 Unknown 也应优先采用");
        assert_eq!(q_spec.file, r"C:\Program Files\Demo\uninst.exe");
        assert_eq!(q_spec.params, "--silent --force");

        // 2) Unknown 无 QuietUninstallString 必须返回 None（严禁盲传 /S）
        let unknown_app = base_app();
        assert!(silent_command(&unknown_app, InstallerKind::Unknown).is_none());

        // 3) MSI
        let msi_app = InstalledApp {
            key_name: "{11111111-2222-3333-4444-555555555555}".to_owned(),
            is_msi: true,
            install_location: r"C:\Program Files\MsiApp".to_owned(),
            uninstall_string: "MsiExec.exe /I{11111111-2222-3333-4444-555555555555}".to_owned(),
            ..Default::default()
        };
        let msi_spec = silent_command(&msi_app, InstallerKind::Msi).unwrap();
        assert_eq!(msi_spec.file, "msiexec.exe");
        assert_eq!(
            msi_spec.params,
            "/x {11111111-2222-3333-4444-555555555555} /qn /norestart"
        );

        // 4) NSIS（含空格路径 + 注册表自带引号清理：_?= 必须在最后且绝对不加引号，且记录 residual_uninstaller）
        let nsis_app = InstalledApp {
            key_name: "Mem Reduct".to_owned(),
            install_location: r#""C:\Program Files\My Demo App\""#.to_owned(),
            uninstall_string: r#""C:\Program Files\My Demo App\uninst.exe""#.to_owned(),
            ..Default::default()
        };
        let nsis_spec = silent_command(&nsis_app, InstallerKind::Nsis).unwrap();
        assert_eq!(nsis_spec.file, r"C:\Program Files\My Demo App\uninst.exe");
        assert_eq!(nsis_spec.params, r"/S _?=C:\Program Files\My Demo App");
        assert!(
            nsis_spec
                .params
                .ends_with(r"_?=C:\Program Files\My Demo App")
        );
        assert!(!nsis_spec.params.contains('"'));
        assert_eq!(
            nsis_spec.residual_uninstaller,
            Some(PathBuf::from(r"C:\Program Files\My Demo App\uninst.exe"))
        );
        let full_cmd = nsis_spec.format_command_line();
        assert_eq!(
            full_cmd,
            r#""C:\Program Files\My Demo App\uninst.exe" /S _?=C:\Program Files\My Demo App"#
        );
        assert!(full_cmd.ends_with(r"_?=C:\Program Files\My Demo App"));

        // 4b) NSIS 安装目录误写为含环境变量的共享根目录时能安全展开并回退到卸载程序父目录
        let nsis_env_app = InstalledApp {
            key_name: "NsisEnv".to_owned(),
            install_location: r"%ProgramFiles%".to_owned(),
            uninstall_string: r#""C:\Program Files\Demo Env App\uninst.exe""#.to_owned(),
            ..Default::default()
        };
        let nsis_env_spec = silent_command(&nsis_env_app, InstallerKind::Nsis).unwrap();
        assert_eq!(nsis_env_spec.params, r"/S _?=C:\Program Files\Demo Env App");
        assert!(!nsis_env_spec.params.contains('"'));

        // 5) Inno Setup
        let inno_app = InstalledApp {
            uninstall_string: r#""C:\Program Files\Git\unins000.exe""#.to_owned(),
            ..Default::default()
        };
        let inno_spec = silent_command(&inno_app, InstallerKind::Inno).unwrap();
        assert_eq!(inno_spec.file, r"C:\Program Files\Git\unins000.exe");
        assert_eq!(inno_spec.params, "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART");

        // 6) WiX Burn
        let burn_app = InstalledApp {
            uninstall_string:
                r#""C:\ProgramData\Package Cache\{abc}\PowerShell-Setup.exe" /uninstall"#.to_owned(),
            ..Default::default()
        };
        let burn_spec = silent_command(&burn_app, InstallerKind::WixBurn).unwrap();
        assert_eq!(burn_spec.params, "/uninstall /quiet /norestart");

        // 7) InstallShield（普通 vs MSI 包装器）
        let is_plain = InstalledApp {
            uninstall_string:
                r#""C:\Program Files (x86)\InstallShield Installation Information\{GUID}\setup.exe" -runfromtemp -removeonly"#
                    .to_owned(),
            ..Default::default()
        };
        let is_plain_spec =
            silent_command_with_pe(&is_plain, InstallerKind::InstallShield, None).unwrap();
        assert!(is_plain_spec.params.contains("/s"));
        assert!(!is_plain_spec.params.contains(r#"/v"/qn""#));

        let is_msi_pe = PeFingerprint {
            company_name: Some("InstallShield Software".to_owned()),
            file_description: Some("InstallShield Basic MSI Setup".to_owned()),
            ..Default::default()
        };
        let is_msi_spec =
            silent_command_with_pe(&is_plain, InstallerKind::InstallShield, Some(&is_msi_pe))
                .unwrap();
        assert!(is_msi_spec.params.contains(r#"/s /v"/qn""#));

        // 8) Squirrel
        let sq_app = InstalledApp {
            uninstall_string: r#""C:\Users\Demo\AppData\Local\App\Update.exe" --uninstall"#
                .to_owned(),
            ..Default::default()
        };
        let sq_spec = silent_command(&sq_app, InstallerKind::Squirrel).unwrap();
        assert_eq!(sq_spec.params, "--uninstall -s");
    }

    #[test]
    fn host_installed_apps_detection_stats_readonly() {
        use crate::model::AppCategory;

        let res = scan_primary_sources();
        let mut counts: BTreeMap<InstallerKind, usize> = BTreeMap::new();
        let mut samples: BTreeMap<InstallerKind, Vec<String>> = BTreeMap::new();
        let mut reg_apps_counts: BTreeMap<InstallerKind, usize> = BTreeMap::new();
        let mut reg_apps_samples: BTreeMap<InstallerKind, Vec<String>> = BTreeMap::new();

        for kind in InstallerKind::all() {
            counts.insert(kind, 0);
            samples.insert(kind, Vec::new());
            reg_apps_counts.insert(kind, 0);
            reg_apps_samples.insert(kind, Vec::new());
        }

        for app in &res.apps {
            let kind = detect(app);
            *counts.entry(kind).or_insert(0) += 1;
            let list = samples.entry(kind).or_default();
            if list.len() < 2 {
                let sample = format!(
                    "{} [source={}, key={}]",
                    app.display_name(),
                    app.source_kind.label(),
                    app.key_name
                );
                list.push(sample);
            }

            if app.category() == AppCategory::Apps {
                *reg_apps_counts.entry(kind).or_insert(0) += 1;
                let r_list = reg_apps_samples.entry(kind).or_default();
                if r_list.len() < 2 {
                    r_list.push(app.display_name().to_owned());
                }
            }
        }

        let reg_apps_total: usize = reg_apps_counts.values().sum();
        eprintln!(
            "\n[P2-1 本机只读实测] 全量条目={}（其中常规 Win32 Apps={}），识别统计：",
            res.apps.len(),
            reg_apps_total
        );
        let mut sum = 0usize;
        for kind in InstallerKind::all() {
            let cnt = counts.get(&kind).copied().unwrap_or(0);
            let reg_cnt = reg_apps_counts.get(&kind).copied().unwrap_or(0);
            sum += cnt;
            let ex = reg_apps_samples
                .get(&kind)
                .filter(|v| !v.is_empty())
                .or_else(|| samples.get(&kind))
                .map(|v| v.join(" | "))
                .unwrap_or_default();
            eprintln!(
                "  - {:<25} : 常规Apps={:>3} / 全量={:>4}  示例: {}",
                kind.label(),
                reg_cnt,
                cnt,
                ex
            );
        }
        assert_eq!(sum, res.apps.len());
    }
}
