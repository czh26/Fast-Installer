//! 路径规范化、序数大小写比较、已知目录硬黑名单与混装目录启发式检测。
//!
//! 本模块提供零误删安全引擎的基础防线：
//! 1. [`normalize_path`]：拒绝包含 `..` 的路径与设备命名空间，剥离 `\\?\` / `\\?\UNC\` 前缀，
//!    调用 `GetFullPathNameW` 与 `GetLongPathNameW` 解析 8.3 短路径并清理多余斜杠；
//! 2. [`ordinal_eq`] / [`ordinal_starts_with_components`]：使用 Win32 `CompareStringOrdinal(..., TRUE)`
//!    执行严格与 NTFS 一致的不区分大小写路径及分量比较；
//! 3. [`KnownFoldersBlacklist`]：通过 `SHGetKnownFolderPath` 采集（且支持单测虚拟注入）的系统与用户目录硬黑名单；
//! 4. [`detect_mixed_install_dir`]：针对非独立软件目录的多工具混装启发式探测。

use std::collections::HashSet;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::path::{Component, Path, PathBuf};

use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, MAX_PATH};
use windows::Win32::Globalization::{CSTR_EQUAL, CompareStringOrdinal};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, GetFinalPathNameByHandleW, GetFullPathNameW,
    GetLongPathNameW, OPEN_EXISTING, VOLUME_NAME_DOS,
};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::UI::Shell::{
    FOLDERID_CommonPrograms, FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Downloads,
    FOLDERID_LocalAppData, FOLDERID_LocalAppDataLow, FOLDERID_Music, FOLDERID_Pictures,
    FOLDERID_Profile, FOLDERID_ProgramData, FOLDERID_ProgramFiles, FOLDERID_ProgramFilesCommon,
    FOLDERID_ProgramFilesCommonX64, FOLDERID_ProgramFilesCommonX86, FOLDERID_ProgramFilesX64,
    FOLDERID_ProgramFilesX86, FOLDERID_Programs, FOLDERID_Public, FOLDERID_PublicDesktop,
    FOLDERID_PublicDocuments, FOLDERID_PublicDownloads, FOLDERID_PublicMusic,
    FOLDERID_PublicPictures, FOLDERID_PublicVideos, FOLDERID_RoamingAppData, FOLDERID_SavedGames,
    FOLDERID_StartMenu, FOLDERID_System, FOLDERID_SystemX86, FOLDERID_UserProfiles,
    FOLDERID_Videos, FOLDERID_Windows, KF_FLAG_DEFAULT, SHGetKnownFolderPath,
};
use windows::core::{Error as WinError, GUID, HSTRING, PWSTR};

use crate::ipc::OwnedHandle;
use crate::ipc::protocol::UserContext;
use crate::leftovers::files::enumerate_dir;
use crate::leftovers::{COMMON_STOPWORDS, MatchTerms, is_valid_match_term, term_matches_name};

use super::SafetyError;
use super::whitelist::CoreWhitelist;

/// 非标准独立软件目录中，直接包含带 `.exe` 的无关子目录数量阈值（达到或超过即判为共享混装目录）。
pub const MIXED_UNRELATED_SUBDIRS_THRESHOLD: usize = 3;

/// 非标准独立软件目录中，根目录直接平铺不属于该软件的 `.exe` 数量阈值（达到或超过即判为共享混装目录）。
pub const MIXED_UNRELATED_EXES_THRESHOLD: usize = 4;

/// 混装目录探测时单层最多读取的根目录项上限，避免超大目录阻塞。
const MAX_MIXED_ROOT_ENTRIES: usize = 512;

/// 混装目录探测时单个子目录最多检查的项上限（检查第 1~2 层是否有 `.exe`）。
const MAX_MIXED_SUBDIR_ENTRIES: usize = 128;

/// 常见共享容器目录名（全小写），绝不视作单一软件的专属安装目录名。
const GENERIC_CONTAINER_NAMES: &[&str] = &[
    "tools",
    "mytools",
    "my tools",
    "apps",
    "myapps",
    "my apps",
    "software",
    "softwares",
    "program",
    "programs",
    "portable",
    "portables",
    "green",
    "games",
    "my games",
    "utils",
    "utilities",
    "util",
    "common",
    "shared",
    "share",
    "bin",
    "opt",
    "data",
    "downloads",
    "desktop",
    "documents",
    "work",
    "workspace",
    "workspaces",
    "dev",
    "projects",
    "misc",
    "temp",
    "tmp",
    "root",
    "下载",
    "桌面",
    "文档",
    "工具",
    "常用工具",
    "软件",
    "常用软件",
    "绿色软件",
    "便携软件",
    "游戏",
    "工作",
    "资料",
    "文件",
];

/// 单软件内部常见的正当子目录名（全小写），混装检测时不应视作“其他独立软件”。
const INTERNAL_APP_SUBDIR_NAMES: &[&str] = &[
    "bin",
    "lib",
    "libs",
    "dll",
    "dlls",
    "x64",
    "x86",
    "win64",
    "win32",
    "amd64",
    "arm64",
    "plugin",
    "plugins",
    "ext",
    "extension",
    "extensions",
    "module",
    "modules",
    "resources",
    "resource",
    "res",
    "assets",
    "locale",
    "locales",
    "lang",
    "langs",
    "i18n",
    "data",
    "config",
    "configs",
    "cache",
    "caches",
    "log",
    "logs",
    "temp",
    "tmp",
    "update",
    "updater",
    "updates",
    "uninstall",
    "uninstaller",
    "uninst",
    "crashpad",
    "redist",
    "vcredist",
    "runtime",
    "runtimes",
    "jre",
    "jdk",
    "node_modules",
    "venv",
    "scripts",
    "script",
    "driver",
    "drivers",
    "doc",
    "docs",
    "help",
    "samples",
    "examples",
    "debug",
    "release",
    "usr",
    "etc",
    "var",
    "share",
    "libexec",
    "mingw32",
    "mingw64",
    "swiftshader",
    "locales",
    "versions",
    "app",
    "core",
    "common",
    "tools",
    "utils",
];

/// 经过严格规范化的 Windows 绝对路径。
///
/// 保证：
/// - 不含 `..` 父目录跳转片段、设备命名空间前缀与 `\\?\` 逐字前缀；
/// - 非盘符根路径均已剥离末尾反斜杠，盘符根保留 `X:\` 形式；
/// - `PartialEq` / `Eq` / `Hash` 均采用与 Windows NTFS 一致的不区分大小写序数语义。
#[derive(Debug, Clone)]
pub struct NormalizedPath {
    path: PathBuf,
    display: String,
    compare_key: String,
    components: Vec<String>,
    is_drive_root: bool,
    is_unc_share_root: bool,
}

impl NormalizedPath {
    /// 返回规范化后的 [`Path`] 引用。
    pub fn as_path(&self) -> &Path {
        &self.path
    }

    /// 返回规范化后的路径文本。
    pub fn as_str(&self) -> &str {
        &self.display
    }

    /// 转换为 [`PathBuf`]。
    pub fn to_path_buf(&self) -> PathBuf {
        self.path.clone()
    }

    /// 返回按路径边界拆分的分量列表（盘符根形如 `["C:"]`，UNC 根形如 `["\\\\server\\share"]`）。
    pub fn components(&self) -> &[String] {
        &self.components
    }

    /// 返回路径最后一级名称（盘符根或 UNC 共享根返回 `None`）。
    pub fn leaf_name(&self) -> Option<&str> {
        if self.is_root() {
            None
        } else {
            self.components.last().map(String::as_str)
        }
    }

    /// 是否为盘符根目录（例如 `C:\`、`D:\`）。
    pub fn is_drive_root(&self) -> bool {
        self.is_drive_root
    }

    /// 是否为 UNC 网络共享根目录（例如 `\\server\share`）。
    pub fn is_unc_share_root(&self) -> bool {
        self.is_unc_share_root
    }

    /// 是否为盘符根或 UNC 共享根目录。
    pub fn is_root(&self) -> bool {
        self.is_drive_root || self.is_unc_share_root
    }

    /// 判断 `self` 是否与 `prefix` 相同或位于 `prefix` 目录之下（按分量边界与 Win32 序数比较）。
    pub fn starts_with_components(&self, prefix: &NormalizedPath) -> bool {
        if self.components.len() < prefix.components.len() {
            return false;
        }
        prefix
            .components
            .iter()
            .zip(&self.components)
            .all(|(p, c)| ordinal_eq(p, c))
    }

    /// 判断 `self` 是否等于或是 `other` 的祖先目录。
    pub fn is_ancestor_or_equal(&self, other: &NormalizedPath) -> bool {
        other.starts_with_components(self)
    }
}

impl PartialEq for NormalizedPath {
    fn eq(&self, other: &Self) -> bool {
        ordinal_eq(&self.display, &other.display)
    }
}

impl Eq for NormalizedPath {}

impl Hash for NormalizedPath {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.compare_key.hash(state);
    }
}

impl fmt::Display for NormalizedPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.display)
    }
}

/// 使用 Win32 `CompareStringOrdinal(..., TRUE)` 对两段字符串做不区分大小写的序数相等比较。
pub fn ordinal_eq(a: &str, b: &str) -> bool {
    if a.is_empty() && b.is_empty() {
        return true;
    }
    if a.is_empty() || b.is_empty() {
        return false;
    }
    if a.is_ascii() && b.is_ascii() {
        return a.eq_ignore_ascii_case(b);
    }
    let ua: Vec<u16> = a.encode_utf16().collect();
    let ub: Vec<u16> = b.encode_utf16().collect();
    if ua.len() != ub.len() {
        return false;
    }
    if ua.len() > i32::MAX as usize {
        return ordinal_upper_fold(a) == ordinal_upper_fold(b);
    }
    // SAFETY: `ua` 与 `ub` 为有效 UTF-16 切片且长度均未超过 `i32::MAX`，按序数不区分大小写比较。
    unsafe { CompareStringOrdinal(&ua, &ub, true) == CSTR_EQUAL }
}

/// 按路径分量边界执行 Windows 不区分大小写前缀判定（判断 `path` 是否等于或位于 `prefix` 下）。
///
/// 若任一路径非法或包含 `..` 父目录跳转片段，保守返回 `false`。
pub fn ordinal_starts_with_components(path: &Path, prefix: &Path) -> bool {
    let Ok(norm_path) = normalize_path(path) else {
        return false;
    };
    let Ok(norm_prefix) = normalize_path(prefix) else {
        return false;
    };
    norm_path.starts_with_components(&norm_prefix)
}

/// 将路径规范化为用于比较的统一序数大写文本（拒绝 `..`、剥离 `\\?\`、解析 8.3 短名、清理末尾斜杠）。
pub fn normalize_for_compare(path: &Path) -> Result<String, SafetyError> {
    Ok(normalize_path(path)?.compare_key)
}

/// 解析已存在路径（或最长已存在祖先目录）的最终物理目标路径，用于防祖先目录联接（Junction / Symlink）、
/// `SUBST` 虚拟盘符与本地回环管理共享（`\\localhost\C$\...` / `\\127.0.0.1\C$\...`）绕过黑/白名单。
///
/// 若路径与规范路径物理一致或所有祖先均不可打开，返回 `None` 或规范化的本地物理路径。
pub fn resolve_final_target_path(norm: &NormalizedPath) -> Option<NormalizedPath> {
    // 1) 识别并还原本地回环管理共享 UNC（如 `\\localhost\C$\Windows` -> `C:\Windows`）
    if let Some(local_mapped) = map_loopback_admin_share_to_local(norm.as_str())
        && let Ok(mapped_norm) = normalize_path(Path::new(&local_mapped))
    {
        if let Some(deeper) = resolve_final_target_path_win32(&mapped_norm) {
            return Some(deeper);
        }
        return Some(mapped_norm);
    }
    resolve_final_target_path_win32(norm)
}

fn map_loopback_admin_share_to_local(canonical: &str) -> Option<String> {
    let unc_rest = canonical.strip_prefix(r"\\")?;
    let mut parts = unc_rest.split('\\');
    let server = parts.next()?;
    let share = parts.next()?;
    let is_loopback = server.eq_ignore_ascii_case("localhost")
        || server == "127.0.0.1"
        || server == "::1"
        || server == ".";
    if !is_loopback {
        return None;
    }
    let sb = share.as_bytes();
    if sb.len() == 2 && sb[0].is_ascii_alphabetic() && sb[1] == b'$' {
        let drive = (sb[0] as char).to_ascii_uppercase();
        let tail: Vec<&str> = parts.filter(|p| !p.is_empty()).collect();
        if tail.is_empty() {
            return Some(format!("{drive}:\\"));
        }
        return Some(format!("{drive}:\\{}", tail.join("\\")));
    }
    None
}

fn resolve_final_target_path_win32(norm: &NormalizedPath) -> Option<NormalizedPath> {
    if let Some(final_str) = query_final_path_win32(norm.as_path())
        && let Ok(resolved) = normalize_path(Path::new(&final_str))
    {
        return Some(resolved);
    }

    // 目标尚未存在或本身为悬空符号链接时，自底向上解析最长可打开祖先并拼回尾段。
    let mut current = norm.to_path_buf();
    let mut tail_segments: Vec<String> = Vec::new();
    while let Some(name) = current.file_name() {
        let name_str = name.to_string_lossy().into_owned();
        let Some(parent) = current.parent() else {
            break;
        };
        if parent.as_os_str().is_empty() || parent == current {
            break;
        }
        tail_segments.push(name_str);
        if let Some(final_parent) = query_final_path_win32(parent) {
            let mut rebuilt = PathBuf::from(final_parent);
            for seg in tail_segments.iter().rev() {
                rebuilt.push(seg);
            }
            if let Ok(resolved) = normalize_path(&rebuilt) {
                return Some(resolved);
            }
            break;
        }
        current = parent.to_path_buf();
    }
    None
}

fn query_final_path_win32(path: &Path) -> Option<String> {
    let raw = path.to_string_lossy().replace('/', "\\");
    let query = if raw.starts_with(r"\\?\") {
        raw
    } else if let Some(unc) = raw.strip_prefix(r"\\") {
        format!(r"\\?\UNC\{unc}")
    } else {
        format!(r"\\?\{raw}")
    };
    let wide = HSTRING::from(query.as_str());
    // SAFETY: 仅申请 `FILE_READ_ATTRIBUTES` 与 `FILE_FLAG_BACKUP_SEMANTICS`（不传 `OPEN_REPARSE_POINT`
    // 以便由内核沿整条祖先链解析 Junction / Symlink / SUBST 后的最终物理目标），句柄立即由 `OwnedHandle` 托管。
    let raw_handle = unsafe {
        CreateFileW(
            &wide,
            FILE_READ_ATTRIBUTES.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
    }
    .ok()?;
    let handle = OwnedHandle::from_raw(raw_handle)?;

    let mut buf = vec![0u16; MAX_PATH as usize * 2];
    // SAFETY: `handle` 为有效打开的文件/目录句柄，`buf` 为可写 UTF-16 缓冲区。
    let len = unsafe { GetFinalPathNameByHandleW(handle.raw(), &mut buf, VOLUME_NAME_DOS) };
    if len == 0 {
        return None;
    }
    let resolved = if (len as usize) >= buf.len() {
        buf.resize(len as usize + 1, 0);
        // SAFETY: 扩容后的缓冲区足以容纳内核返回的完整路径。
        let len2 = unsafe { GetFinalPathNameByHandleW(handle.raw(), &mut buf, VOLUME_NAME_DOS) };
        if len2 == 0 || (len2 as usize) >= buf.len() {
            return None;
        }
        String::from_utf16_lossy(&buf[..len2 as usize])
    } else {
        String::from_utf16_lossy(&buf[..len as usize])
    };
    strip_verbatim_prefix(&resolved, &resolved).ok()
}

/// 统一双路径纵深安全核验：要求字面规范路径与解析后的最终物理目标路径**同时通过**
/// [`KnownFoldersBlacklist`] 与 [`CoreWhitelist`] 校验。
pub fn verify_path_against_guards(
    path: &Path,
    blacklist: &KnownFoldersBlacklist,
    whitelist: &CoreWhitelist,
) -> Result<NormalizedPath, SafetyError> {
    let norm = normalize_path(path)?;
    if let Some(hit) = blacklist.check_path(&norm) {
        return Err(SafetyError::RejectedByPolicy(format!(
            "命中受保护系统或用户核心目录黑名单（{}）：{}",
            hit.label,
            norm.as_str()
        )));
    }
    if let Some(hit) = whitelist.check_path(&norm) {
        return Err(SafetyError::RejectedByPolicy(hit.reason));
    }

    if let Some(final_norm) = resolve_final_target_path(&norm)
        && final_norm != norm
    {
        if let Some(hit) = blacklist.check_path(&final_norm) {
            return Err(SafetyError::RejectedByPolicy(format!(
                "路径经符号链接/目录联接/虚拟盘符实际指向受保护目录（{}）：{} -> {}",
                hit.label,
                norm.as_str(),
                final_norm.as_str()
            )));
        }
        if let Some(hit) = whitelist.check_path(&final_norm) {
            return Err(SafetyError::RejectedByPolicy(format!(
                "路径实际物理目标命中核心保护白名单（{}）：{} -> {}",
                hit.reason,
                norm.as_str(),
                final_norm.as_str()
            )));
        }
    }

    Ok(norm)
}

/// 严格规范化 Windows 绝对路径：
/// 1. 拒绝空路径、含 `\0`、相对路径、设备命名空间（`\\.\`）及任何形式的 `..` 父目录跳转；
/// 2. 剥离 `\\?\` 与 `\\?\UNC\` 前缀；
/// 3. 调用 `GetFullPathNameW`，并在路径（或其祖先目录）存在时调用 `GetLongPathNameW` 还原 8.3 短路径；
/// 4. 盘符大写，去除非根目录末尾多余反斜杠（保留 `C:\` 的根斜杠）。
pub fn normalize_path(path: &Path) -> Result<NormalizedPath, SafetyError> {
    let raw = path
        .to_str()
        .ok_or_else(|| SafetyError::InvalidPath("路径包含非法的未配对 UTF-16 编码".to_owned()))?;
    if raw.contains('\0') {
        return Err(SafetyError::InvalidPath("路径包含空字符 \\0".to_owned()));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SafetyError::EmptyPath);
    }

    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(SafetyError::UnsafePathComponent(trimmed.to_owned()));
    }

    let slash_norm = trimmed.replace('/', "\\");
    if slash_norm.starts_with(r"\\.\") {
        return Err(SafetyError::InvalidPath(format!(
            "禁止操作设备命名空间路径：{trimmed}"
        )));
    }

    let stripped = strip_verbatim_prefix(&slash_norm, trimmed)?;

    // 在送入 Win32 之前对逐段切分再次核验 `..`（防范 `\\?\C:\a\..\b` 绕过 `Component::ParentDir`）。
    if stripped.split('\\').any(|seg| seg == "..") {
        return Err(SafetyError::UnsafePathComponent(trimmed.to_owned()));
    }

    if !is_supported_absolute_win_path(&stripped) {
        return Err(SafetyError::NonAbsolutePath(trimmed.to_owned()));
    }

    let full = get_full_path_name_win32(&stripped)?;
    if full.split('\\').any(|seg| seg == "..") {
        return Err(SafetyError::UnsafePathComponent(trimmed.to_owned()));
    }

    let long = resolve_long_path_win32(&full);
    let canonical = canonicalize_trailing_and_drive(&long);

    if canonical.split('\\').any(|seg| seg == "..") {
        return Err(SafetyError::UnsafePathComponent(trimmed.to_owned()));
    }

    let (components, is_drive_root, is_unc_share_root) = split_canonical_components(&canonical)?;
    let compare_key = ordinal_upper_fold(&canonical);

    Ok(NormalizedPath {
        path: PathBuf::from(&canonical),
        display: canonical,
        compare_key,
        components,
        is_drive_root,
        is_unc_share_root,
    })
}

fn strip_verbatim_prefix(slash_norm: &str, original: &str) -> Result<String, SafetyError> {
    if let Some(rest) = slash_norm.strip_prefix(r"\\?\") {
        if rest.len() >= 4 && rest[..4].eq_ignore_ascii_case(r"UNC\") {
            return Ok(format!(r"\\{}", &rest[4..]));
        }
        let bytes = rest.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\'
        {
            return Ok(rest.to_owned());
        }
        return Err(SafetyError::InvalidPath(format!(
            "不支持的逐字路径命名空间：{original}"
        )));
    }
    Ok(slash_norm.to_owned())
}

fn is_supported_absolute_win_path(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        return true;
    }
    if let Some(unc_rest) = s.strip_prefix(r"\\") {
        let mut parts = unc_rest.split('\\').filter(|p| !p.is_empty());
        let server = parts.next();
        let share = parts.next();
        return matches!((server, share), (Some(sv), Some(sh)) if sv != "." && sv != ".." && sh != "." && sh != "..");
    }
    false
}

fn get_full_path_name_win32(path_str: &str) -> Result<String, SafetyError> {
    let wide = HSTRING::from(path_str);
    let mut buf = vec![0u16; MAX_PATH as usize * 2];

    // SAFETY: `wide` 为有效的以 `\0` 结尾宽字符串，`buf` 为可写缓冲区。
    let len = unsafe { GetFullPathNameW(&wide, Some(&mut buf), None) };
    if len == 0 {
        let err = WinError::from_thread();
        return Err(SafetyError::Win32 {
            context: "GetFullPathNameW",
            code: err.code().0 as u32,
            message: err.message(),
        });
    }
    if (len as usize) >= buf.len() {
        buf.resize(len as usize + 1, 0);
        // SAFETY: 按首次返回长度扩容后的缓冲区足以容纳完整结果与终止符。
        let len2 = unsafe { GetFullPathNameW(&wide, Some(&mut buf), None) };
        if len2 == 0 || (len2 as usize) >= buf.len() {
            let err = WinError::from_thread();
            return Err(SafetyError::Win32 {
                context: "GetFullPathNameW(retry)",
                code: err.code().0 as u32,
                message: err.message(),
            });
        }
        return Ok(String::from_utf16_lossy(&buf[..len2 as usize]));
    }
    Ok(String::from_utf16_lossy(&buf[..len as usize]))
}

fn resolve_long_path_win32(full_path: &str) -> String {
    if let Some(long) = call_get_long_path_name_w(full_path) {
        return long;
    }

    // 若目标叶节点尚未存在（如已卸载删除的目录），尝试自底向上定位最长已存在的祖先并解析其 8.3 短名。
    let mut current = PathBuf::from(full_path);
    let mut tail_segments: Vec<String> = Vec::new();
    while let Some(name) = current.file_name() {
        let name_str = name.to_string_lossy().into_owned();
        let Some(parent) = current.parent() else {
            break;
        };
        let parent_str = parent.to_string_lossy().into_owned();
        if parent_str.is_empty() || parent_str == current.to_string_lossy() {
            break;
        }
        tail_segments.push(name_str);
        if let Some(long_parent) = call_get_long_path_name_w(&parent_str) {
            let mut rebuilt = PathBuf::from(long_parent);
            for seg in tail_segments.iter().rev() {
                rebuilt.push(seg);
            }
            return rebuilt.to_string_lossy().into_owned();
        }
        current = parent.to_path_buf();
    }

    full_path.to_owned()
}

fn call_get_long_path_name_w(path_str: &str) -> Option<String> {
    let needs_prefix = path_str.encode_utf16().count() >= 240 && !path_str.starts_with(r"\\?\");
    let query_str = if needs_prefix {
        if let Some(unc) = path_str.strip_prefix(r"\\") {
            format!(r"\\?\UNC\{unc}")
        } else {
            format!(r"\\?\{path_str}")
        }
    } else {
        path_str.to_owned()
    };

    let wide = HSTRING::from(query_str.as_str());
    let mut buf = vec![0u16; MAX_PATH as usize * 2];
    // SAFETY: `wide` 为有效的以 `\0` 结尾宽字符串，`buf` 为可写缓冲区。
    let len = unsafe { GetLongPathNameW(&wide, Some(&mut buf)) };
    if len == 0 {
        let code = WinError::from_thread().code();
        if code == ERROR_FILE_NOT_FOUND.to_hresult() || code == ERROR_PATH_NOT_FOUND.to_hresult() {
            return None;
        }
        return None;
    }

    let resolved = if (len as usize) >= buf.len() {
        buf.resize(len as usize + 1, 0);
        // SAFETY: 缓冲区已按所需长度扩容。
        let len2 = unsafe { GetLongPathNameW(&wide, Some(&mut buf)) };
        if len2 == 0 || (len2 as usize) >= buf.len() {
            return None;
        }
        String::from_utf16_lossy(&buf[..len2 as usize])
    } else {
        String::from_utf16_lossy(&buf[..len as usize])
    };

    if needs_prefix {
        strip_verbatim_prefix(&resolved, &resolved).ok()
    } else {
        Some(resolved)
    }
}

fn canonicalize_trailing_and_drive(input: &str) -> String {
    let mut s = input.replace('/', "\\");
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_lowercase() && bytes[1] == b':' {
        let upper = (bytes[0] as char).to_ascii_uppercase();
        s.replace_range(0..1, &upper.to_string());
    }

    let bytes = s.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        let trimmed = s.trim_end_matches('\\');
        if trimmed.len() == 2 {
            return format!("{trimmed}\\");
        }
        return trimmed.to_owned();
    }

    if s.starts_with(r"\\") {
        let trimmed = s.trim_end_matches('\\');
        if trimmed.len() >= 2 {
            return trimmed.to_owned();
        }
    }

    s
}

fn split_canonical_components(canonical: &str) -> Result<(Vec<String>, bool, bool), SafetyError> {
    let bytes = canonical.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        let drive = canonical[..2].to_owned();
        let rest = &canonical[3..];
        let mut comps = vec![drive];
        if rest.is_empty() {
            return Ok((comps, true, false));
        }
        for seg in rest.split('\\').filter(|p| !p.is_empty()) {
            comps.push(seg.to_owned());
        }
        return Ok((comps, false, false));
    }

    if let Some(unc_rest) = canonical.strip_prefix(r"\\") {
        let parts: Vec<&str> = unc_rest.split('\\').filter(|p| !p.is_empty()).collect();
        if parts.len() < 2 {
            return Err(SafetyError::NonAbsolutePath(canonical.to_owned()));
        }
        let root = format!(r"\\{}\{}", parts[0], parts[1]);
        let mut comps = vec![root];
        for seg in &parts[2..] {
            comps.push((*seg).to_owned());
        }
        let is_unc_share_root = comps.len() == 1;
        return Ok((comps, false, is_unc_share_root));
    }

    Err(SafetyError::NonAbsolutePath(canonical.to_owned()))
}

fn ordinal_upper_fold(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch.is_ascii() {
            out.push(ch.to_ascii_uppercase());
        } else {
            let mut up = ch.to_uppercase();
            let first = up.next();
            if let Some(c1) = first
                && up.next().is_none()
            {
                out.push(c1);
            } else {
                out.push(ch);
            }
        }
    }
    out
}

/// 黑名单命中结果（用于向用户解释为什么禁止删除该路径）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlacklistHit {
    /// 命中的受保护目录类别说明（简体中文）。
    pub label: String,
    /// 是否属于整棵子树禁止删除的目录（例如 `C:\Windows` 及其下所有路径）。
    pub is_subtree: bool,
}

/// 系统关键目录与用户核心文件夹硬黑名单。
///
/// 区分两类保护规则：
/// - **子树保护**：目录自身及其下一切子目录/文件均绝对禁止删除（如 `Windows`、`System32`、`SysWOW64`）；
/// - **目录自身保护**：禁止整目录删除，但允许删除其下属于单个软件的专属子项（如 `Program Files`、`Users`、`AppData`、`Desktop`、`Documents` 等）。
#[derive(Debug, Clone, Default)]
pub struct KnownFoldersBlacklist {
    subtree_roots: Vec<(NormalizedPath, String)>,
    exact_dirs: Vec<(NormalizedPath, String)>,
    virtual_drive_roots: Vec<(NormalizedPath, String)>,
    documents_roots: Vec<NormalizedPath>,
    /// 是否启用真实系统的跨用户/OneDrive 结构级保护（`from_user_context` 默认开启，`empty_for_test` 关闭）。
    enforce_structural_rules: bool,
}

impl KnownFoldersBlacklist {
    /// 采集当前 Windows 环境中的全部已知系统目录与当前用户目录。
    pub fn capture_current() -> Self {
        let user_ctx = UserContext::capture_current().unwrap_or_default();
        Self::from_user_context(&user_ctx)
    }

    /// 结合显式传入的桌面用户上下文 [`UserContext`] 与系统级 `SHGetKnownFolderPath` 构建黑名单。
    ///
    /// 在提权 Worker 或隔离测试中传入桌面用户真实路径，避免因 UAC 账户切换误判用户目录。
    pub fn from_user_context(user_ctx: &UserContext) -> Self {
        let mut bl = Self {
            enforce_structural_rules: true,
            ..Self::default()
        };

        // 1) 系统级子树黑名单：Windows 及其所有子目录、系统盘引导与恢复目录
        let win_dir = known_folder_path(&FOLDERID_Windows).or_else(|| env_path_opt("SystemRoot"));
        if let Some(ref wd) = win_dir
            && let Some(sys_drive) = extract_drive_root_path(wd)
        {
            bl.push_subtree_opt(Some(sys_drive.join("Boot")), "Windows 系统引导目录 (Boot)");
            bl.push_subtree_opt(Some(sys_drive.join("EFI")), "UEFI 系统引导目录 (EFI)");
            bl.push_subtree_opt(
                Some(sys_drive.join("Recovery")),
                "Windows 恢复环境目录 (Recovery)",
            );
            bl.push_subtree_opt(
                Some(sys_drive.join("System Volume Information")),
                "系统卷还原点与卷信息目录",
            );
            bl.push_subtree_opt(
                Some(sys_drive.join("Documents and Settings")),
                "Windows 兼容用户目录联接点 (Documents and Settings)",
            );
            for boot_file in [
                "bootmgr",
                "BOOTNXT",
                "pagefile.sys",
                "hiberfil.sys",
                "swapfile.sys",
            ] {
                bl.push_exact_opt(
                    Some(sys_drive.join(boot_file)),
                    "Windows 系统引导或虚拟内存核心文件",
                );
            }
        }
        bl.push_subtree_opt(win_dir, "Windows 系统目录及其所有子目录");
        bl.push_subtree_opt(env_path_opt("WINDIR"), "Windows 系统目录及其所有子目录");
        bl.push_subtree_opt(
            known_folder_path(&FOLDERID_System),
            "Windows System32 核心系统目录",
        );
        bl.push_subtree_opt(
            known_folder_path(&FOLDERID_SystemX86),
            "Windows SysWOW64 核心系统目录",
        );

        // 2) 系统与公共目录“本身”黑名单
        for pf in [
            known_folder_path(&FOLDERID_ProgramFiles),
            known_folder_path(&FOLDERID_ProgramFilesX64),
            env_path_opt("ProgramW6432"),
            env_path_opt("ProgramFiles"),
        ] {
            bl.push_exact_opt(pf, "Program Files 安装根目录本身");
        }
        for pf86 in [
            known_folder_path(&FOLDERID_ProgramFilesX86),
            env_path_opt("ProgramFiles(x86)"),
        ] {
            bl.push_exact_opt(pf86, "Program Files (x86) 安装根目录本身");
        }
        for cf in [
            known_folder_path(&FOLDERID_ProgramFilesCommon),
            known_folder_path(&FOLDERID_ProgramFilesCommonX64),
            env_path_opt("CommonProgramW6432"),
            env_path_opt("CommonProgramFiles"),
        ] {
            bl.push_exact_opt(cf, "Common Files 公共组件根目录本身");
        }
        for cf86 in [
            known_folder_path(&FOLDERID_ProgramFilesCommonX86),
            env_path_opt("CommonProgramFiles(x86)"),
        ] {
            bl.push_exact_opt(cf86, "Common Files (x86) 公共组件根目录本身");
        }
        bl.push_exact_opt(
            known_folder_path(&FOLDERID_ProgramData).or_else(|| env_path_opt("ProgramData")),
            "ProgramData 公共数据根目录本身",
        );

        let user_profiles = known_folder_path(&FOLDERID_UserProfiles);
        bl.push_exact_opt(user_profiles, "Users 用户总目录本身");
        bl.push_exact_opt(
            known_folder_path(&FOLDERID_Public),
            "Public 公共用户目录本身",
        );
        bl.push_exact_opt(
            known_folder_path(&FOLDERID_PublicDesktop),
            "公共桌面目录本身",
        );
        let pub_docs = known_folder_path(&FOLDERID_PublicDocuments);
        if let Some(ref pd) = pub_docs {
            bl.add_documents_dir(pd);
        }
        bl.push_exact_opt(pub_docs, "公共文档目录本身");
        bl.push_exact_opt(
            known_folder_path(&FOLDERID_PublicDownloads),
            "公共下载目录本身",
        );
        bl.push_exact_opt(
            known_folder_path(&FOLDERID_PublicPictures),
            "公共图片目录本身",
        );
        bl.push_exact_opt(known_folder_path(&FOLDERID_PublicMusic), "公共音乐目录本身");
        bl.push_exact_opt(
            known_folder_path(&FOLDERID_PublicVideos),
            "公共视频目录本身",
        );

        // 3) 当前用户目录“本身”黑名单（优先采用显式 UserContext，缺失时回退 KnownFolder）
        let profile =
            non_empty_path(&user_ctx.user_profile).or_else(|| known_folder_path(&FOLDERID_Profile));
        if let Some(ref p) = profile
            && let Some(parent) = p.parent()
            && parent
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| ordinal_eq(n, "Users"))
        {
            bl.push_exact_opt(Some(parent.to_path_buf()), "Users 用户总目录本身");
        }
        bl.push_exact_opt(profile, "用户主目录 (%UserProfile%) 本身");

        let roaming = non_empty_path(&user_ctx.appdata)
            .or_else(|| known_folder_path(&FOLDERID_RoamingAppData));
        let local = non_empty_path(&user_ctx.local_appdata)
            .or_else(|| known_folder_path(&FOLDERID_LocalAppData));
        let local_low = non_empty_path(&user_ctx.local_appdata_low)
            .or_else(|| known_folder_path(&FOLDERID_LocalAppDataLow));

        // 推导 %UserProfile%\AppData 本身
        if let Some(app_data_root) = roaming
            .as_deref()
            .and_then(Path::parent)
            .or_else(|| local.as_deref().and_then(Path::parent))
            .or_else(|| local_low.as_deref().and_then(Path::parent))
        {
            bl.push_exact_opt(
                Some(app_data_root.to_path_buf()),
                "AppData 应用数据根目录本身",
            );
        }

        bl.push_exact_opt(roaming, "AppData\\Roaming 根目录本身");
        if let Some(ref l) = local {
            let local_programs = l.join("Programs");
            bl.push_exact_opt(
                Some(local_programs),
                "用户级程序安装根目录 (AppData\\Local\\Programs) 本身",
            );
            let local_temp = l.join("Temp");
            bl.push_exact_opt(Some(local_temp), "用户临时目录 (Temp) 本身");
        }
        bl.push_exact_opt(local, "AppData\\Local 根目录本身");
        bl.push_exact_opt(local_low, "AppData\\LocalLow 根目录本身");
        bl.push_exact_opt(Some(std::env::temp_dir()), "系统/用户临时目录 (Temp) 本身");

        bl.push_exact_opt(
            non_empty_path(&user_ctx.desktop).or_else(|| known_folder_path(&FOLDERID_Desktop)),
            "用户桌面目录 (Desktop) 本身",
        );
        let docs =
            non_empty_path(&user_ctx.documents).or_else(|| known_folder_path(&FOLDERID_Documents));
        if let Some(ref d) = docs {
            bl.add_documents_dir(d);
        }
        bl.push_exact_opt(docs, "用户文档目录 (Documents) 本身");
        bl.push_exact_opt(
            non_empty_path(&user_ctx.downloads).or_else(|| known_folder_path(&FOLDERID_Downloads)),
            "用户下载目录 (Downloads) 本身",
        );
        bl.push_exact_opt(
            non_empty_path(&user_ctx.pictures).or_else(|| known_folder_path(&FOLDERID_Pictures)),
            "用户图片目录 (Pictures) 本身",
        );
        bl.push_exact_opt(
            non_empty_path(&user_ctx.music).or_else(|| known_folder_path(&FOLDERID_Music)),
            "用户音乐目录 (Music) 本身",
        );
        bl.push_exact_opt(
            non_empty_path(&user_ctx.videos).or_else(|| known_folder_path(&FOLDERID_Videos)),
            "用户视频目录 (Videos) 本身",
        );

        let start_menu =
            non_empty_path(&user_ctx.start_menu).or_else(|| known_folder_path(&FOLDERID_StartMenu));
        if let Some(ref sm) = start_menu {
            bl.push_exact_opt(Some(sm.join("Programs")), "开始菜单 Programs 根目录本身");
        }
        bl.push_exact_opt(start_menu, "开始菜单目录 (Start Menu) 本身");
        bl.push_exact_opt(
            known_folder_path(&FOLDERID_Programs),
            "开始菜单 Programs 根目录本身",
        );
        bl.push_exact_opt(
            known_folder_path(&FOLDERID_CommonPrograms),
            "公共开始菜单 Programs 根目录本身",
        );
        bl.push_exact_opt(
            known_folder_path(&FOLDERID_SavedGames),
            "已保存的游戏目录 (Saved Games) 本身",
        );

        bl
    }

    /// 创建空白黑名单（仅保留结构化盘符根与 UNC 共享根检测，用于单元测试显式注入虚拟目录）。
    pub fn empty_for_test() -> Self {
        Self::default()
    }

    /// 注入受保护的子树根目录（该目录及其全部子目录/文件均将被阻止）。
    pub fn add_protected_subtree(&mut self, path: &Path, label: impl Into<String>) {
        self.push_subtree_opt(Some(path.to_path_buf()), &label.into());
    }

    /// 注入受保护的目录“本身”（禁止整目录删除该目录自身，但允许其下独立软件子目录）。
    pub fn add_protected_exact_dir(&mut self, path: &Path, label: impl Into<String>) {
        let label = label.into();
        if (label.contains("Documents") || label.contains("文档"))
            && let Ok(norm) = normalize_path(path)
        {
            self.push_unique_doc(norm);
        }
        self.push_exact_opt(Some(path.to_path_buf()), &label);
    }

    /// 注入虚拟盘符根或模拟卷根目录（单测专用）。
    pub fn add_virtual_drive_root(&mut self, path: &Path) {
        if let Ok(norm) = normalize_path(path)
            && !self.virtual_drive_roots.iter().any(|(p, _)| p == &norm)
        {
            self.virtual_drive_roots
                .push((norm, "模拟盘符根目录".to_owned()));
        }
    }

    /// 注册用户的 `Documents` 根目录，供分类器判定个人数据。
    pub fn add_documents_dir(&mut self, path: &Path) {
        if let Ok(norm) = normalize_path(path) {
            self.push_unique_doc(norm);
        }
    }

    /// 返回当前记录的所有 `Documents` 根目录。
    pub fn documents_dirs(&self) -> &[NormalizedPath] {
        &self.documents_roots
    }

    /// 检查给定规范化路径是否命中硬黑名单。
    pub fn check_path(&self, path: &NormalizedPath) -> Option<BlacklistHit> {
        if path.is_drive_root() {
            return Some(BlacklistHit {
                label: "盘符根目录".to_owned(),
                is_subtree: false,
            });
        }
        if path.is_unc_share_root() {
            return Some(BlacklistHit {
                label: "网络共享根目录".to_owned(),
                is_subtree: false,
            });
        }

        for (root, label) in &self.virtual_drive_roots {
            if path == root {
                return Some(BlacklistHit {
                    label: label.clone(),
                    is_subtree: false,
                });
            }
        }

        for (root, label) in &self.subtree_roots {
            if path.starts_with_components(root) {
                return Some(BlacklistHit {
                    label: label.clone(),
                    is_subtree: true,
                });
            }
        }

        for (exact, label) in &self.exact_dirs {
            if path == exact {
                return Some(BlacklistHit {
                    label: label.clone(),
                    is_subtree: false,
                });
            }
        }

        if let Some(hit) = check_structural_boot_and_volume_path(path) {
            return Some(hit);
        }

        if self.enforce_structural_rules
            && let Some(hit) = check_structural_user_profile_root(path)
        {
            return Some(hit);
        }

        None
    }

    /// 判断目录是否属于构建跨软件前缀树时应过滤掉的系统宿主目录或公共根容器。
    ///
    /// 例如 `msiexec.exe` / `rundll32.exe` 所在的 `C:\Windows\System32`、`C:\Program Files` 本身等，
    /// 防止所有安装项都误报与系统目录冲突。
    pub fn is_system_host_or_root_for_trie(&self, dir: &NormalizedPath) -> bool {
        if dir.is_root() {
            return true;
        }
        if self.virtual_drive_roots.iter().any(|(root, _)| dir == root) {
            return true;
        }
        if self
            .subtree_roots
            .iter()
            .any(|(root, _)| dir.starts_with_components(root))
        {
            return true;
        }
        if self.exact_dirs.iter().any(|(exact, _)| dir == exact) {
            return true;
        }
        // 额外拦截未注入环境下常见的系统目录路径名（Windows / System32 / SysWOW64 / WinSxS / Installer）
        let comps = dir.components();
        comps.len() >= 2 && ordinal_eq(&comps[1], "Windows")
    }

    fn push_subtree_opt(&mut self, opt: Option<PathBuf>, label: &str) {
        let Some(p) = opt else {
            return;
        };
        let Ok(norm) = normalize_path(&p) else {
            return;
        };
        if !self
            .subtree_roots
            .iter()
            .any(|(existing, _)| existing == &norm)
        {
            self.subtree_roots.push((norm, label.to_owned()));
        }
    }

    fn push_exact_opt(&mut self, opt: Option<PathBuf>, label: &str) {
        let Some(p) = opt else {
            return;
        };
        let Ok(norm) = normalize_path(&p) else {
            return;
        };
        if norm.is_root() {
            return;
        }
        if !self
            .exact_dirs
            .iter()
            .any(|(existing, _)| existing == &norm)
        {
            self.exact_dirs.push((norm, label.to_owned()));
        }
    }

    fn push_unique_doc(&mut self, norm: NormalizedPath) {
        if !self.documents_roots.iter().any(|d| d == &norm) {
            self.documents_roots.push(norm);
        }
    }
}

/// 混装目录检测的命中原因。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MixedDirReason {
    /// 非独立软件目录下直接包含多个含 `.exe` 的无关子目录。
    UnrelatedSubdirsWithExe {
        /// 探测到的无关子目录名称样本。
        sample_subdirs: Vec<String>,
        /// 命中的无关子目录总数。
        total_count: usize,
    },
    /// 非独立软件目录的根目录平铺了多个不属于目标软件的 `.exe`。
    UnrelatedRootExes {
        /// 探测到的无关 `.exe` 文件名样本。
        sample_exes: Vec<String>,
        /// 命中的无关 `.exe` 总数。
        total_count: usize,
    },
    /// 目录末级名称属于常见共享容器名（如 `Apps`/`Tools`/`Downloads`/`下载`/`Work`），禁止整目录删除。
    GenericContainerDir {
        /// 命中的通用容器目录名。
        dir_name: String,
    },
}

impl MixedDirReason {
    /// 生成面向用户可读的简体中文说明。
    pub fn describe(&self) -> String {
        match self {
            MixedDirReason::UnrelatedSubdirsWithExe {
                sample_subdirs,
                total_count,
            } => format!(
                "检测到该目录疑似为多软件共享目录，包含 {total_count} 个含可执行程序的无关子目录（如：{}），已禁止整目录删除",
                sample_subdirs.join("、")
            ),
            MixedDirReason::UnrelatedRootExes {
                sample_exes,
                total_count,
            } => format!(
                "检测到该目录疑似为多软件混装目录，根目录下直接包含 {total_count} 个无关可执行文件（如：{}），已禁止整目录删除",
                sample_exes.join("、")
            ),
            MixedDirReason::GenericContainerDir { dir_name } => format!(
                "目录「{dir_name}」属于通用共享容器名称，可能存放多个软件或个人资料，已禁止整目录删除"
            ),
        }
    }
}

/// 混装目录启发式检测。
///
/// 若 `dir` 并非目标软件专属的独立安装目录，且满足以下任一条件，则判定为混装共享目录并禁止整目录删除：
/// - 直接包含 `>= MIXED_UNRELATED_SUBDIRS_THRESHOLD` 个含 `.exe` 的无关子目录；
/// - 根目录直接平铺 `>= MIXED_UNRELATED_EXES_THRESHOLD` 个不属于该软件的 `.exe`。
pub fn detect_mixed_install_dir(dir: &Path, target_terms: &MatchTerms) -> Option<MixedDirReason> {
    let norm = normalize_path(dir).ok()?;
    if norm.is_root() {
        return None;
    }
    if is_dedicated_app_dir(&norm, target_terms) {
        return None;
    }

    let entries = enumerate_dir(norm.as_path()).ok()?;
    if entries.is_empty() {
        return None;
    }

    let mut unrelated_subdirs = Vec::new();
    let mut unrelated_exes = Vec::new();

    for entry in entries.into_iter().take(MAX_MIXED_ROOT_ENTRIES) {
        if entry.is_reparse {
            continue;
        }
        if entry.is_dir {
            if is_internal_app_subdir(&entry.name) || matches_target_app(&entry.name, target_terms)
            {
                continue;
            }
            let sub_path = norm.as_path().join(&entry.name);
            if subdir_contains_exe(&sub_path) {
                unrelated_subdirs.push(entry.name);
            }
        } else if entry.name.to_ascii_lowercase().ends_with(".exe")
            && !is_exe_owned_by_target(&entry.name, target_terms)
        {
            unrelated_exes.push(entry.name);
        }
    }

    if unrelated_subdirs.len() >= MIXED_UNRELATED_SUBDIRS_THRESHOLD {
        let total_count = unrelated_subdirs.len();
        let sample_subdirs = unrelated_subdirs.into_iter().take(5).collect();
        return Some(MixedDirReason::UnrelatedSubdirsWithExe {
            sample_subdirs,
            total_count,
        });
    }

    if unrelated_exes.len() >= MIXED_UNRELATED_EXES_THRESHOLD {
        let total_count = unrelated_exes.len();
        let sample_exes = unrelated_exes.into_iter().take(5).collect();
        return Some(MixedDirReason::UnrelatedRootExes {
            sample_exes,
            total_count,
        });
    }

    // 若目录叶名属于通用共享容器（如 D:\Apps、D:\Tools、D:\下载、D:\Work），
    // 即使无关软件/子目录数量少于 3 个（例如仅含 1~2 款绿色工具或个人文档），也禁止整目录删除。
    if let Some(leaf) = norm.leaf_name()
        && is_generic_container_name(leaf)
    {
        return Some(MixedDirReason::GenericContainerDir {
            dir_name: leaf.to_owned(),
        });
    }

    None
}

/// 判断单个目录名是否命中通用共享容器名列表（如 `Tools`、`Apps`、`Downloads`、`下载`、`Work` 等）。
pub fn is_generic_container_name(name: &str) -> bool {
    let lower = name.trim().to_lowercase();
    GENERIC_CONTAINER_NAMES.contains(&lower.as_str())
}

/// 仅当目录末级名称不属于通用容器名且明确命中目标软件名或主程序名时，才视为专属独立目录。
///
/// 注意：刻意**不使用** `target_terms.install_dir_names` 或 `publisher_terms` 放行，
/// 防止劣质安装包把 `InstallLocation` 写成 `D:\MySharedTools` 或 `C:\Program Files\JetBrains` 时绕过混装检测。
fn is_dedicated_app_dir(dir: &NormalizedPath, target_terms: &MatchTerms) -> bool {
    let Some(leaf) = dir.leaf_name() else {
        return false;
    };
    let lower = leaf.to_lowercase();
    if COMMON_STOPWORDS.contains(&lower.as_str())
        || GENERIC_CONTAINER_NAMES.contains(&lower.as_str())
    {
        return false;
    }
    matches_target_app(leaf, target_terms)
}

fn matches_target_app(name: &str, target_terms: &MatchTerms) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return false;
    }
    for term in &target_terms.app_terms {
        if term_matches_name(trimmed, term) {
            return true;
        }
    }
    for exe in &target_terms.exe_names {
        let stem = Path::new(exe)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(exe);
        if is_valid_match_term(stem) && term_matches_name(trimmed, stem) {
            return true;
        }
    }
    false
}

fn is_internal_app_subdir(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if INTERNAL_APP_SUBDIR_NAMES.contains(&lower.as_str()) {
        return true;
    }
    // Electron / Squirrel 版本化子目录（如 `app-1.2.3`）
    if let Some(ver) = lower.strip_prefix("app-")
        && ver.chars().next().is_some_and(|c| c.is_ascii_digit())
    {
        return true;
    }
    false
}

fn is_exe_owned_by_target(file_name: &str, target_terms: &MatchTerms) -> bool {
    let lower = file_name.to_ascii_lowercase();
    // 仅豁免单款软件常见的卸载器与崩溃上报辅助程序；不豁免通用 `setup.exe`/`install.exe`，
    // 避免下载目录中存放多个安装包时被误判为属于同一软件。
    if matches!(
        lower.as_str(),
        "uninstall.exe"
            | "uninst.exe"
            | "unins000.exe"
            | "unins001.exe"
            | "crashpad_handler.exe"
            | "createdump.exe"
    ) {
        return true;
    }
    if target_terms
        .exe_names
        .iter()
        .any(|exe| ordinal_eq(exe, file_name))
    {
        return true;
    }
    let stem = Path::new(file_name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(file_name);
    matches_target_app(stem, target_terms)
}

fn extract_drive_root_path(path: &Path) -> Option<PathBuf> {
    let s = path.to_string_lossy();
    let b = s.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        let drive = (b[0] as char).to_ascii_uppercase();
        return Some(PathBuf::from(format!("{drive}:\\")));
    }
    None
}

fn check_structural_boot_and_volume_path(path: &NormalizedPath) -> Option<BlacklistHit> {
    let comps = path.components();
    if comps.len() < 2 {
        return None;
    }
    let drive = comps[0].as_bytes();
    if !(drive.len() == 2 && drive[0].is_ascii_alphabetic() && drive[1] == b':') {
        return None;
    }

    let top = comps[1].as_str();
    const VOLUME_SUBTREE_ROOTS: &[(&str, &str)] = &[
        ("Boot", "Windows 系统引导目录 (Boot)"),
        ("EFI", "UEFI 系统引导目录 (EFI)"),
        ("Recovery", "Windows 恢复环境目录 (Recovery)"),
        ("System Volume Information", "系统卷还原点与卷信息目录"),
        ("$Recycle.Bin", "Windows 系统回收站元数据目录"),
        ("$Extend", "NTFS 元数据目录 ($Extend)"),
        ("Config.Msi", "Windows Installer 事务回滚目录"),
        ("Documents and Settings", "Windows 兼容用户目录联接点"),
    ];
    for (dir_name, label) in VOLUME_SUBTREE_ROOTS {
        if ordinal_eq(top, dir_name) {
            return Some(BlacklistHit {
                label: (*label).to_owned(),
                is_subtree: true,
            });
        }
    }

    if comps.len() == 2 {
        const VOLUME_ROOT_FILES: &[&str] = &[
            "bootmgr",
            "BOOTNXT",
            "pagefile.sys",
            "hiberfil.sys",
            "swapfile.sys",
            "ntldr",
            "boot.ini",
        ];
        if VOLUME_ROOT_FILES.iter().any(|f| ordinal_eq(top, f)) {
            return Some(BlacklistHit {
                label: "Windows 系统盘引导或虚拟内存核心文件".to_owned(),
                is_subtree: false,
            });
        }
    }

    None
}

fn check_structural_user_profile_root(path: &NormalizedPath) -> Option<BlacklistHit> {
    let comps = path.components();
    if comps.len() < 2 {
        return None;
    }
    let drive = comps[0].as_bytes();
    if !(drive.len() == 2 && drive[0].is_ascii_alphabetic() && drive[1] == b':') {
        return None;
    }

    if ordinal_eq(&comps[1], "Windows") {
        return Some(BlacklistHit {
            label: "Windows 系统目录及其所有子目录".to_owned(),
            is_subtree: true,
        });
    }

    if !ordinal_eq(&comps[1], "Users") {
        return None;
    }
    if comps.len() == 2 {
        return Some(BlacklistHit {
            label: "Users 用户总目录本身".to_owned(),
            is_subtree: false,
        });
    }
    if comps.len() == 3 {
        return Some(BlacklistHit {
            label: "用户主目录 (Users\\<User>) 本身".to_owned(),
            is_subtree: false,
        });
    }

    let c3 = comps[3].as_str();
    if comps.len() == 4 {
        const USER_CORE_ROOTS: &[&str] = &[
            "Desktop",
            "Documents",
            "Downloads",
            "Pictures",
            "Music",
            "Videos",
            "Saved Games",
            "Favorites",
            "Contacts",
            "Links",
            "Searches",
            "OneDrive",
            "AppData",
        ];
        if USER_CORE_ROOTS.iter().any(|r| ordinal_eq(c3, r))
            || c3.to_ascii_lowercase().starts_with("onedrive")
        {
            return Some(BlacklistHit {
                label: format!("用户核心文件夹 ({c3}) 本身"),
                is_subtree: false,
            });
        }
    }

    if comps.len() == 5 && ordinal_eq(c3, "AppData") {
        let c4 = comps[4].as_str();
        if ordinal_eq(c4, "Roaming") || ordinal_eq(c4, "Local") || ordinal_eq(c4, "LocalLow") {
            return Some(BlacklistHit {
                label: format!("用户 AppData\\{c4} 根目录本身"),
                is_subtree: false,
            });
        }
    }

    if comps.len() == 5 && c3.to_ascii_lowercase().starts_with("onedrive") {
        let c4 = comps[4].as_str();
        const ONEDRIVE_KNOWN: &[&str] = &[
            "Desktop",
            "Documents",
            "Pictures",
            "Music",
            "Videos",
            "桌面",
            "文档",
            "图片",
        ];
        if ONEDRIVE_KNOWN.iter().any(|r| ordinal_eq(c4, r)) {
            return Some(BlacklistHit {
                label: format!("OneDrive 同步用户核心文件夹 ({c4}) 本身"),
                is_subtree: false,
            });
        }
    }

    if comps.len() == 6 && ordinal_eq(c3, "AppData") && ordinal_eq(&comps[4], "Local") {
        let c5 = comps[5].as_str();
        if ordinal_eq(c5, "Programs") || ordinal_eq(c5, "Temp") {
            return Some(BlacklistHit {
                label: format!("用户 AppData\\Local\\{c5} 根目录本身"),
                is_subtree: false,
            });
        }
    }

    None
}

fn subdir_contains_exe(dir: &Path) -> bool {
    let Ok(entries) = enumerate_dir(dir) else {
        return false;
    };
    let mut nested_dirs = Vec::new();
    for entry in entries.into_iter().take(MAX_MIXED_SUBDIR_ENTRIES) {
        if entry.is_reparse {
            continue;
        }
        if !entry.is_dir {
            if entry.name.to_ascii_lowercase().ends_with(".exe") {
                return true;
            }
        } else if nested_dirs.len() < 8 {
            nested_dirs.push(dir.join(&entry.name));
        }
    }
    for sub in nested_dirs {
        let Ok(sub_entries) = enumerate_dir(&sub) else {
            continue;
        };
        if sub_entries
            .into_iter()
            .take(MAX_MIXED_SUBDIR_ENTRIES)
            .any(|e| !e.is_dir && !e.is_reparse && e.name.to_ascii_lowercase().ends_with(".exe"))
        {
            return true;
        }
    }
    false
}

struct CoTaskStringGuard(PWSTR);

impl Drop for CoTaskStringGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` 由 `SHGetKnownFolderPath` 分配，必须用 `CoTaskMemFree` 释放。
            unsafe {
                CoTaskMemFree(Some(self.0.0.cast()));
            }
        }
    }
}

fn known_folder_path(folder_id: &GUID) -> Option<PathBuf> {
    // SAFETY: `folder_id` 为静态有效 `GUID`，返回指针立即交由 `CoTaskStringGuard` 释放。
    let raw = unsafe { SHGetKnownFolderPath(folder_id, KF_FLAG_DEFAULT, None) }.ok()?;
    let guard = CoTaskStringGuard(raw);
    // SAFETY: `SHGetKnownFolderPath` 成功返回以 `\0` 结尾的 UTF-16 字符串。
    let s = unsafe { guard.0.to_string() }.ok()?;
    non_empty_path(&s)
}

fn non_empty_path(s: &str) -> Option<PathBuf> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(PathBuf::from(trimmed))
    }
}

fn env_path_opt(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// 生成供测试使用的一组去重后的快捷方式名称集（保持与现有模块互不耦合）。
#[allow(dead_code)]
fn _dedup_strings(items: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    items
        .into_iter()
        .filter(|s| seen.insert(ordinal_upper_fold(s)))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use windows::Win32::Storage::FileSystem::GetShortPathNameW;

    use super::*;

    static SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let unique = format!(
                "fu_p1_4_guard_{tag}_{}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0),
                SEQ.fetch_add(1, Ordering::Relaxed)
            );
            let path = std::env::temp_dir().join(unique);
            fs::create_dir_all(&path).expect("创建测试临时目录失败");
            Self { path }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn short_path_win32(path: &Path) -> Option<PathBuf> {
        let wide = HSTRING::from(path.as_os_str());
        let mut buf = vec![0u16; MAX_PATH as usize * 2];
        // SAFETY: `wide` 为有效以 `\0` 结尾宽字符串，`buf` 为可写缓冲区。
        let len = unsafe { GetShortPathNameW(&wide, Some(&mut buf)) };
        if len == 0 || (len as usize) >= buf.len() {
            return None;
        }
        Some(PathBuf::from(String::from_utf16_lossy(
            &buf[..len as usize],
        )))
    }

    #[test]
    fn normalize_rejects_parent_dir_and_invalid_paths() {
        let unsafe_cases = [
            r"C:\Temp\..\Windows",
            r"\\?\C:\Temp\..\Windows",
            "C:/Tools/../System32",
            r"C:\Tools\..",
            r"..",
            r"",
            "   ",
            r"C:",
            r"relative\dir",
            r"\\.\PhysicalDrive0",
            r"\\?\Volume{00000000-0000-0000-0000-000000000000}\Windows",
        ];

        for raw in unsafe_cases {
            let res = normalize_path(Path::new(raw));
            assert!(
                res.is_err(),
                "应当拒绝不安全或非法路径：{raw}，实际返回：{res:?}"
            );
        }
    }

    #[test]
    fn normalize_handles_case_trailing_slashes_verbatim_and_8_3_short_path() {
        let root = TempDirGuard::new("norm83");
        let long_dir = root
            .path
            .join("Long Vendor Folder Name")
            .join("Target App Directory");
        fs::create_dir_all(&long_dir).expect("创建长名称测试目录失败");

        let long_str = long_dir.to_string_lossy().into_owned();
        let lower_slashes = format!("{}\\\\", long_str.to_lowercase().replace('\\', "/"));
        let verbatim = format!(r"\\?\{}\", long_str.to_uppercase());
        let trailing_many = format!(r"{long_str}\\\\\");

        let n_base = normalize_path(&long_dir).expect("规范化原路径失败");
        let n_lower = normalize_path(Path::new(&lower_slashes)).expect("规范化小写正斜杠失败");
        let n_verbatim = normalize_path(Path::new(&verbatim)).expect("规范化 \\\\?\\ 前缀失败");
        let n_trailing = normalize_path(Path::new(&trailing_many)).expect("规范化多斜杠失败");

        assert_eq!(n_base, n_lower);
        assert_eq!(n_base, n_verbatim);
        assert_eq!(n_base, n_trailing);
        assert!(!n_base.as_str().ends_with('\\'));

        assert_eq!(
            normalize_for_compare(&long_dir).unwrap(),
            normalize_for_compare(Path::new(&verbatim)).unwrap()
        );

        // 真实 8.3 短路径解析测试（若当前盘符启用了 8.3 短名则断言完全还原；若系统关闭 8.3 则也测 C:\PROGRA~1）
        if let Some(short_pb) = short_path_win32(&long_dir) {
            let n_short = normalize_path(&short_pb).expect("规范化短路径失败");
            assert_eq!(n_short, n_base);
            println!(
                "[8.3 测试] 短路径 {} -> 还原长路径 {}",
                short_pb.display(),
                n_short.as_str()
            );
        }

        let progra_short = Path::new(r"C:\PROGRA~1");
        let progra_long = Path::new(r"C:\Program Files");
        if progra_short.exists() && progra_long.exists() {
            let ns = normalize_path(progra_short).unwrap();
            let nl = normalize_path(progra_long).unwrap();
            assert_eq!(ns, nl);
        }

        // 盘符根必须保留末尾 `\`
        let c_root = normalize_path(Path::new(r"c:/")).unwrap();
        assert_eq!(c_root.as_str(), r"C:\");
        assert!(c_root.is_drive_root());
    }

    #[test]
    fn ordinal_component_prefix_prevents_partial_folder_name_bypass() {
        assert!(ordinal_starts_with_components(
            Path::new(r"c:\program files\demoapp\bin"),
            Path::new(r"C:\PROGRAM FILES\")
        ));
        assert!(!ordinal_starts_with_components(
            Path::new(r"C:\Program Files (x86)\DemoApp"),
            Path::new(r"C:\Program Files")
        ));
        assert!(!ordinal_starts_with_components(
            Path::new(r"C:\WindowsOld\System32"),
            Path::new(r"C:\Windows")
        ));
        assert!(ordinal_eq("Program Files", "program files"));
        assert!(!ordinal_eq("Program Files", "Program Files (x86)"));
    }

    #[test]
    fn blacklist_covers_injected_and_real_known_folders() {
        let root = TempDirGuard::new("blacklist");
        let fake_drive = root.path.join("MockDrive");
        let fake_win = fake_drive.join("Windows");
        let fake_sys32 = fake_win.join("System32");
        let fake_pf = fake_drive.join("Program Files");
        let fake_profile = fake_drive.join("Users").join("Alice");
        let fake_appdata = fake_profile.join("AppData");
        let fake_roaming = fake_appdata.join("Roaming");
        let fake_docs = fake_profile.join("Documents");

        let mut bl = KnownFoldersBlacklist::empty_for_test();
        bl.add_virtual_drive_root(&fake_drive);
        bl.add_protected_subtree(&fake_win, "模拟 Windows 目录");
        bl.add_protected_exact_dir(&fake_pf, "模拟 Program Files 本身");
        bl.add_protected_exact_dir(&fake_profile, "模拟用户主目录本身");
        bl.add_protected_exact_dir(&fake_appdata, "模拟 AppData 本身");
        bl.add_protected_exact_dir(&fake_roaming, "模拟 AppData\\Roaming 本身");
        bl.add_protected_exact_dir(&fake_docs, "模拟 Documents 本身");

        // 真实盘符根目录、模拟盘符根目录、Windows 子树、目录本身均应命中
        assert!(
            bl.check_path(&normalize_path(Path::new(r"C:\")).unwrap())
                .is_some()
        );
        assert!(
            bl.check_path(&normalize_path(Path::new(r"D:\")).unwrap())
                .is_some()
        );
        assert!(
            bl.check_path(&normalize_path(&fake_drive).unwrap())
                .is_some()
        );
        assert!(bl.check_path(&normalize_path(&fake_win).unwrap()).is_some());
        assert!(
            bl.check_path(&normalize_path(&fake_sys32).unwrap())
                .is_some()
        );
        assert!(bl.check_path(&normalize_path(&fake_pf).unwrap()).is_some());
        assert!(
            bl.check_path(&normalize_path(&fake_profile).unwrap())
                .is_some()
        );
        assert!(
            bl.check_path(&normalize_path(&fake_appdata).unwrap())
                .is_some()
        );
        assert!(
            bl.check_path(&normalize_path(&fake_roaming).unwrap())
                .is_some()
        );
        assert!(
            bl.check_path(&normalize_path(&fake_docs).unwrap())
                .is_some()
        );

        // 而专属软件子目录（如 Program Files\DemoApp、Roaming\DemoApp、Documents\My Games\Game1）不应被硬黑名单拦截
        assert!(
            bl.check_path(&normalize_path(&fake_pf.join("DemoApp")).unwrap())
                .is_none()
        );
        assert!(
            bl.check_path(&normalize_path(&fake_roaming.join("DemoApp")).unwrap())
                .is_none()
        );
        assert!(
            bl.check_path(&normalize_path(&fake_docs.join("My Games").join("Game1")).unwrap())
                .is_none()
        );

        // 采集本机真实 KnownFolders
        let real_bl = KnownFoldersBlacklist::capture_current();
        if let Ok(win_dir) = std::env::var("SystemRoot") {
            let sys32 = PathBuf::from(win_dir).join("System32");
            assert!(
                real_bl
                    .check_path(&normalize_path(&sys32).unwrap())
                    .is_some()
            );
        }
    }

    #[test]
    fn mixed_install_dir_detects_unrelated_subdirs_and_root_exes() {
        let root = TempDirGuard::new("mixed");

        // 1) 共享目录 Tools 下存在 3 个含 .exe 的无关子目录 -> 命中混装检测
        let tools_dir = root.path.join("Tools");
        for sub in ["ToolOne", "ToolTwo", "ToolThree"] {
            let p = tools_dir.join(sub);
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join(format!("{sub}.exe")), b"MZ").unwrap();
        }
        let target_app = crate::model::InstalledApp {
            key_name: "MyTool".into(),
            name: "MyTool 1.0".into(),
            install_location: tools_dir.display().to_string(),
            ..Default::default()
        };
        let terms = crate::leftovers::match_terms(&target_app);
        let reason = detect_mixed_install_dir(&tools_dir, &terms);
        assert!(
            matches!(
                reason,
                Some(MixedDirReason::UnrelatedSubdirsWithExe { total_count: 3, .. })
            ),
            "应检测到 3 个无关子目录混装：{reason:?}"
        );

        // 2) 共享目录 FlatApps 下平铺 4 个无关 .exe -> 命中混装检测
        let flat_dir = root.path.join("FlatApps");
        fs::create_dir_all(&flat_dir).unwrap();
        for exe in ["alpha.exe", "bravo.exe", "charlie.exe", "delta.exe"] {
            fs::write(flat_dir.join(exe), b"MZ").unwrap();
        }
        let flat_reason = detect_mixed_install_dir(&flat_dir, &terms);
        assert!(
            matches!(
                flat_reason,
                Some(MixedDirReason::UnrelatedRootExes { total_count: 4, .. })
            ),
            "应检测到 4 个平铺无关 exe 混装：{flat_reason:?}"
        );

        // 3) 独立软件目录（含 bin/plugins/updater 等内部子目录）绝不误报
        let solo_dir = root.path.join("MyTool");
        for internal in ["bin", "plugins", "updater"] {
            let p = solo_dir.join(internal);
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("helper.exe"), b"MZ").unwrap();
        }
        assert!(detect_mixed_install_dir(&solo_dir, &terms).is_none());
    }
}
