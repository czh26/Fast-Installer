//! 慢数据磁盘缓存与数据目录解析模块。
//!
//! 负责管理：
//! - 便携模式检测（`portable.flag`）与数据/缓存目录定位（[`data_dir`]、[`cache_dir`]）
//! - 图标 RGBA 像素缓存（`icons.bin`，带版本号头 `FUIC\x01\x00`）
//! - 安装目录真实体积缓存（`dir_sizes.bin`，带版本号头 `FUDS\x01\x00`）
//! - 跨版本稳定 64 位哈希键与临时文件原子落盘

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use windows::Win32::Foundation::MAX_PATH;
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, GetFileAttributesExW, GetFileExInfoStandard, GetFullPathNameW,
    WIN32_FILE_ATTRIBUTE_DATA,
};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::UI::Shell::{FOLDERID_LocalAppData, KF_FLAG_DEFAULT, SHGetKnownFolderPath};
use windows::core::{HSTRING, PWSTR};

use crate::model::SignatureStatus;

/// 便携模式标记文件名（与主程序位于同一目录）。
pub const PORTABLE_FLAG_FILE: &str = "portable.flag";

/// 应用默认数据目录名（位于 `%LocalAppData%` 下）。
pub const APP_DATA_DIR_NAME: &str = "FastUninstaller";

/// 图标缓存文件魔数与版本号头（`FUIC` + 主版本 1 + 次版本 0）。
pub const ICON_CACHE_HEADER: [u8; 6] = *b"FUIC\x01\x00";

/// 目录体积缓存文件魔数与版本号头（`FUDS` + 主版本 1 + 次版本 0）。
pub const DIR_SIZE_CACHE_HEADER: [u8; 6] = *b"FUDS\x01\x00";

/// 数字签名校验缓存文件魔数与版本号头（`FUSG` + 主版本 1 + 次版本 0）。
pub const SIGNATURE_CACHE_HEADER: [u8; 6] = *b"FUSG\x01\x00";

/// 图标缓存文件默认文件名。
pub const ICON_CACHE_FILE_NAME: &str = "icons.bin";

/// 目录体积缓存文件默认文件名。
pub const DIR_SIZE_CACHE_FILE_NAME: &str = "dir_sizes.bin";

/// 数字签名缓存文件默认文件名。
pub const SIGNATURE_CACHE_FILE_NAME: &str = "signatures.bin";

/// 允许读取的单个缓存文件体积上限（64 MiB），防止异常文件导致内存暴涨。
const MAX_CACHE_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// 原子写临时文件序列号，防止同进程并发写冲突。
static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// 磁盘缓存读写与校验错误类型。
#[derive(Debug, Error)]
pub enum CacheError {
    /// 文件系统 I/O 失败。
    #[error("缓存文件 I/O 失败：{0}")]
    Io(#[from] std::io::Error),

    /// 缓存文件魔数不匹配或文件头不完整。
    #[error("缓存文件头魔数无效")]
    InvalidMagic,

    /// 缓存版本号与当前程序不兼容（调用方应视作缓存失效并重建）。
    #[error("缓存版本不匹配：期望 {expected:?}，实际 {actual:?}")]
    VersionMismatch {
        /// 当前代码期望的版本号字节。
        expected: [u8; 2],
        /// 文件中实际读取到的版本号字节。
        actual: [u8; 2],
    },

    /// 缓存文件体积超过安全上限。
    #[error("缓存文件体积过大（{size} 字节，上限 {max} 字节）")]
    FileTooLarge {
        /// 实际文件大小（字节）。
        size: u64,
        /// 允许的最大字节数。
        max: u64,
    },

    /// 序列化缓存负载失败。
    #[error("缓存序列化失败：{0}")]
    Encode(String),

    /// 反序列化或内容校验失败。
    #[error("缓存反序列化失败：{0}")]
    Decode(String),
}

/// 与 UI 无关的图标 RGBA8 像素数据。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IconPixels {
    /// 图标宽度（像素）。
    pub width: u32,
    /// 图标高度（像素）。
    pub height: u32,
    /// 按行主序存储的 RGBA8 像素数据（总长度为 `width * height * 4`）。
    pub rgba: Vec<u8>,
}

impl IconPixels {
    /// 校验宽高与像素缓冲区长度是否一致且非空。
    pub fn is_valid(&self) -> bool {
        if self.width == 0 || self.height == 0 || self.width > 1024 || self.height > 1024 {
            return false;
        }
        let Some(expected) = (self.width as usize)
            .checked_mul(self.height as usize)
            .and_then(|n| n.checked_mul(4))
        else {
            return false;
        };
        self.rgba.len() == expected
    }

    /// 判断图像中是否至少存在一个非全零像素（用于检测提取结果是否空白/全透明）。
    pub fn has_non_zero_pixel(&self) -> bool {
        self.rgba
            .as_chunks::<4>()
            .0
            .iter()
            .any(|&px| px != [0, 0, 0, 0])
    }

    /// 判断图像中是否至少存在一个非全透明像素（`alpha > 0`）。
    pub fn has_visible_alpha(&self) -> bool {
        self.rgba.as_chunks::<4>().0.iter().any(|px| px[3] > 0)
    }
}

/// 检测指定可执行文件所在目录（`exe_dir`）中是否存在 `portable.flag`。
pub fn is_portable_mode_in_dir(exe_dir: &Path) -> bool {
    exe_dir.join(PORTABLE_FLAG_FILE).exists()
}

/// 检测指定可执行文件路径同目录下是否存在 `portable.flag`。
pub fn is_portable_mode_for_exe(exe_path: &Path) -> bool {
    exe_path.parent().is_some_and(is_portable_mode_in_dir)
}

/// 检测当前运行中的可执行文件同目录下是否存在 `portable.flag`。
pub fn is_portable_mode() -> bool {
    std::env::current_exe()
        .ok()
        .is_some_and(|exe| is_portable_mode_for_exe(&exe))
}

/// 纯函数：基于可执行文件所在目录（`exe_dir`）与可选 `LocalAppData` 根路径解析数据目录，
/// 返回 `(data_dir, is_portable)`（便于单元测试彻底隔离宿主机环境变量）。
pub fn resolve_data_dir_with_exe_and_local(
    exe_dir: &Path,
    local_app_data_override: Option<&Path>,
) -> (PathBuf, bool) {
    if is_portable_mode_in_dir(exe_dir) {
        return (exe_dir.join("data"), true);
    }

    let base = local_app_data_override
        .map(Path::to_path_buf)
        .unwrap_or_else(resolve_local_app_data_dir);
    (base.join(APP_DATA_DIR_NAME), false)
}

/// 纯函数：基于可执行文件所在目录（`exe_dir`）解析数据目录与是否处于便携模式，
/// 返回 `(data_dir, is_portable)`。
///
/// 当 `exe_dir.join("portable.flag")` 存在时返回 `(exe_dir.join("data"), true)`；
/// 否则返回 `(%LocalAppData%\FastUninstaller, false)`。
pub fn resolve_data_dir_with_exe(exe_dir: &Path) -> (PathBuf, bool) {
    resolve_data_dir_with_exe_and_local(exe_dir, None)
}

/// 解析应用持久化数据根目录（优先便携模式，否则返回 `%LocalAppData%\FastUninstaller`）。
pub fn data_dir() -> PathBuf {
    let exe = std::env::current_exe().ok();
    data_dir_with_exe(exe.as_deref())
}

/// 基于指定的可执行文件路径解析数据目录（便于测试注入可执行路径）。
pub fn data_dir_with_exe(exe_path: Option<&Path>) -> PathBuf {
    data_dir_with(exe_path, None)
}

/// 基于注入的可执行文件路径与可选 `LocalAppData` 根路径解析数据目录（单元测试隔离用）。
pub fn data_dir_with(exe_path: Option<&Path>, local_app_data_override: Option<&Path>) -> PathBuf {
    if let Some(exe) = exe_path
        && let Some(parent) = exe.parent()
    {
        return resolve_data_dir_with_exe_and_local(parent, local_app_data_override).0;
    }

    let base = local_app_data_override
        .map(Path::to_path_buf)
        .unwrap_or_else(resolve_local_app_data_dir);
    base.join(APP_DATA_DIR_NAME)
}

/// 应用全部持久化子目录与关键配置文件的统一路径布局（全部派生自 [`data_dir`]）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppDataLayout {
    /// 是否处于便携模式（检测到同目录 `portable.flag`）。
    pub is_portable: bool,
    /// 数据根目录（便携模式 `<exe_dir>\data`，标准模式 `%LocalAppData%\FastUninstaller`）。
    pub root: PathBuf,
    /// 慢数据磁盘缓存目录（`<root>\cache`）。
    pub cache: PathBuf,
    /// 按日滚动操作日志目录（`<root>\logs`）。
    pub logs: PathBuf,
    /// 自管事务隔离区目录（`<root>\Quarantine`）。
    pub quarantine: PathBuf,
    /// 安装追踪目录（`<root>\traces`）。
    pub traces: PathBuf,
    /// 全局配置文件路径（`<root>\settings.json`）。
    pub settings_file: PathBuf,
    /// 失效注册表条目 `.reg` 备份目录（`<root>\backup\entries`）。
    pub backup_entries: PathBuf,
}

/// 基于注入的可执行文件路径与可选 `LocalAppData` 路径解析全部应用存储布局（用于便携模式审计与测试）。
pub fn resolve_app_data_layout_with(
    exe_path: Option<&Path>,
    local_app_data_override: Option<&Path>,
) -> AppDataLayout {
    let (root, is_portable) = match exe_path.and_then(Path::parent) {
        Some(parent) => resolve_data_dir_with_exe_and_local(parent, local_app_data_override),
        None => {
            let base = local_app_data_override
                .map(Path::to_path_buf)
                .unwrap_or_else(resolve_local_app_data_dir);
            (base.join(APP_DATA_DIR_NAME), false)
        }
    };
    AppDataLayout {
        is_portable,
        cache: root.join("cache"),
        logs: root.join("logs"),
        quarantine: root.join("Quarantine"),
        traces: root.join("traces"),
        settings_file: root.join("settings.json"),
        backup_entries: root.join("backup").join("entries"),
        root,
    }
}

/// 返回磁盘缓存目录（`data_dir().join("cache")`）。
pub fn cache_dir() -> PathBuf {
    data_dir().join("cache")
}

/// 返回安装追踪记录预设目录（`data_dir().join("traces")`）。
pub fn traces_dir() -> PathBuf {
    data_dir().join("traces")
}

/// 基于指定可执行文件路径返回磁盘缓存目录。
pub fn cache_dir_with_exe(exe_path: Option<&Path>) -> PathBuf {
    data_dir_with_exe(exe_path).join("cache")
}

/// 返回默认图标缓存文件路径（`<cache_dir>\icons.bin`）。
pub fn default_icon_cache_path() -> PathBuf {
    cache_dir().join(ICON_CACHE_FILE_NAME)
}

/// 返回默认目录体积缓存文件路径（`<cache_dir>\dir_sizes.bin`）。
pub fn default_dir_size_cache_path() -> PathBuf {
    cache_dir().join(DIR_SIZE_CACHE_FILE_NAME)
}

/// 返回默认数字签名校验缓存文件路径（`<cache_dir>\signatures.bin`）。
pub fn default_signature_cache_path() -> PathBuf {
    cache_dir().join(SIGNATURE_CACHE_FILE_NAME)
}

fn resolve_local_app_data_dir() -> PathBuf {
    if let Some(known) = known_local_app_data() {
        return known;
    }
    if let Some(env_local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
        return PathBuf::from(env_local);
    }
    if let Some(profile) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
        return PathBuf::from(profile).join("AppData").join("Local");
    }
    std::env::temp_dir()
}

struct CoTaskStringGuard(PWSTR);

impl Drop for CoTaskStringGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` 由 `SHGetKnownFolderPath` 分配，必须通过 `CoTaskMemFree` 释放。
            unsafe {
                CoTaskMemFree(Some(self.0.0.cast()));
            }
        }
    }
}

fn known_local_app_data() -> Option<PathBuf> {
    // SAFETY: `FOLDERID_LocalAppData` 为有效静态 GUID，返回指针立即由 `CoTaskStringGuard` 托管。
    let raw =
        unsafe { SHGetKnownFolderPath(&FOLDERID_LocalAppData, KF_FLAG_DEFAULT, None) }.ok()?;
    let guard = CoTaskStringGuard(raw);
    // SAFETY: `SHGetKnownFolderPath` 成功返回以 `\0` 结尾的 UTF-16 字符串。
    let text = unsafe { guard.0.to_string() }.ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(PathBuf::from(trimmed))
    }
}

/// 跨版本稳定的 64 位增量哈希构造器（FNV-1a 64 + SplitMix64 雪崩混合）。
struct StableHasher64(u64);

impl StableHasher64 {
    const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

    fn new() -> Self {
        Self(Self::FNV_OFFSET_BASIS)
    }

    fn write_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= b as u64;
            self.0 = self.0.wrapping_mul(Self::FNV_PRIME);
        }
    }

    fn write_len_prefixed(&mut self, bytes: &[u8]) {
        self.write_bytes(&(bytes.len() as u64).to_le_bytes());
        self.write_bytes(bytes);
    }

    fn write_u32(&mut self, v: u32) {
        self.write_bytes(&v.to_le_bytes());
    }

    fn write_i32(&mut self, v: i32) {
        self.write_bytes(&v.to_le_bytes());
    }

    fn write_u64(&mut self, v: u64) {
        self.write_bytes(&v.to_le_bytes());
    }

    fn finish(self) -> u64 {
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

/// 将 Windows 路径规范化为大小写折叠后的稳定字符串键（`/` 转 `\`、去掉 `\\?\`、清理非根末尾 `\`）。
pub fn normalize_cache_path_key(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('/', "\\");
    let stripped = if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(local) = raw.strip_prefix(r"\\?\") {
        local.to_owned()
    } else {
        raw
    };

    let trimmed = stripped.trim();
    let resolved = if looks_absolute_win_path(trimmed) {
        full_path_name(trimmed).unwrap_or_else(|| trimmed.to_owned())
    } else {
        trimmed.to_owned()
    };

    let without_trailing = trim_trailing_backslash(&resolved);
    without_trailing.to_lowercase()
}

fn looks_absolute_win_path(s: &str) -> bool {
    let bytes = s.as_bytes();
    let has_drive =
        bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\';
    has_drive || s.starts_with(r"\\")
}

fn trim_trailing_backslash(s: &str) -> &str {
    let bytes = s.as_bytes();
    if bytes.len() == 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        return s;
    }
    let trimmed = s.trim_end_matches('\\');
    if trimmed.len() == 2 && bytes.get(1) == Some(&b':') {
        &s[..3]
    } else if trimmed.is_empty() {
        s
    } else {
        trimmed
    }
}

fn full_path_name(raw: &str) -> Option<String> {
    let wide = HSTRING::from(raw);
    let mut buf = vec![0u16; MAX_PATH as usize * 2];
    // SAFETY: `wide` 为有效的以 `\0` 结尾宽字符串，`buf` 为可写栈/堆缓冲区。
    let len = unsafe { GetFullPathNameW(&wide, Some(&mut buf), None) };
    if len == 0 {
        return None;
    }
    if (len as usize) > buf.len() {
        buf.resize(len as usize, 0);
        // SAFETY: 扩容后再次调用 `GetFullPathNameW`，缓冲区长度满足返回需求。
        let len2 = unsafe { GetFullPathNameW(&wide, Some(&mut buf), None) };
        if len2 == 0 || (len2 as usize) >= buf.len() {
            return None;
        }
        return Some(String::from_utf16_lossy(&buf[..len2 as usize]));
    }
    Some(String::from_utf16_lossy(&buf[..len as usize]))
}

/// 根据图标源路径、资源索引、目标像素尺寸及文件修改时间/大小计算稳定的 64 位缓存键。
pub fn compute_icon_cache_key(
    path: &Path,
    index: i32,
    target_size: u32,
    mtime_secs: u64,
    mtime_nanos: u32,
    file_size: u64,
) -> u64 {
    let norm = normalize_cache_path_key(path);
    let mut hasher = StableHasher64::new();
    hasher.write_len_prefixed(norm.as_bytes());
    hasher.write_i32(index);
    hasher.write_u32(target_size);
    hasher.write_u64(mtime_secs);
    hasher.write_u32(mtime_nanos);
    hasher.write_u64(file_size);
    hasher.finish()
}

/// 读取文件当前的修改时间与文件大小，计算图标缓存键；若文件不存在或不可访问则返回 `None`。
pub fn icon_cache_key_for_file(path: &Path, index: i32, target_size: u32) -> Option<u64> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let (mtime_secs, mtime_nanos) = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| (d.as_secs(), d.subsec_nanos()))
        .unwrap_or((0, 0));
    Some(compute_icon_cache_key(
        path,
        index,
        target_size,
        mtime_secs,
        mtime_nanos,
        meta.len(),
    ))
}

/// 读取文件当前的修改时间与文件大小，计算签名缓存键；若文件不存在或不可访问则返回 `None`。
pub fn signature_cache_key_for_file(path: &Path) -> Option<u64> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let (mtime_secs, mtime_nanos) = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| (d.as_secs(), d.subsec_nanos()))
        .unwrap_or((0, 0));
    Some(compute_signature_cache_key(
        path,
        mtime_secs,
        mtime_nanos,
        meta.len(),
    ))
}

/// 根据文件路径、修改时间与文件大小计算稳定的 64 位签名缓存键。
pub fn compute_signature_cache_key(
    path: &Path,
    mtime_secs: u64,
    mtime_nanos: u32,
    file_size: u64,
) -> u64 {
    let norm = normalize_cache_path_key(path);
    let mut hasher = StableHasher64::new();
    hasher.write_len_prefixed(norm.as_bytes());
    hasher.write_u64(mtime_secs);
    hasher.write_u32(mtime_nanos);
    hasher.write_u64(file_size);
    hasher.finish()
}

/// 查询目录的 Windows `ftLastWriteTime`（合并为 64 位整数），若路径不存在或非目录则返回 `None`。
pub fn dir_last_write_time(path: &Path) -> Option<u64> {
    let query_path = to_win32_long_path(path);
    let wide = HSTRING::from(query_path.as_str());
    let mut info = WIN32_FILE_ATTRIBUTE_DATA::default();
    // SAFETY: `wide` 为有效的以 `\0` 结尾 UTF-16 路径，`info` 为可写栈结构体指针。
    let ok = unsafe {
        GetFileAttributesExW(
            &wide,
            GetFileExInfoStandard,
            (&mut info as *mut WIN32_FILE_ATTRIBUTE_DATA).cast(),
        )
    }
    .is_ok();
    if !ok {
        return None;
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) == 0 {
        return None;
    }
    Some(
        ((info.ftLastWriteTime.dwHighDateTime as u64) << 32)
            | (info.ftLastWriteTime.dwLowDateTime as u64),
    )
}

/// 根据规范化目录路径与目录 `LastWriteTime` 计算稳定的 64 位缓存键。
pub fn compute_dir_size_cache_key(path: &Path, last_write_time: u64) -> u64 {
    let norm = normalize_cache_path_key(path);
    let mut hasher = StableHasher64::new();
    hasher.write_len_prefixed(norm.as_bytes());
    hasher.write_u64(last_write_time);
    hasher.finish()
}

/// 获取指定目录当前的目录体积缓存键（结合路径规范化与 `LastWriteTime`）。
pub fn dir_size_cache_key_for_path(path: &Path) -> Option<u64> {
    let lwt = dir_last_write_time(path)?;
    Some(compute_dir_size_cache_key(path, lwt))
}

fn to_win32_long_path(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('/', "\\");
    if raw.starts_with(r"\\?\") {
        return raw;
    }
    if let Some(unc) = raw.strip_prefix(r"\\") {
        return format!(r"\\?\UNC\{unc}");
    }
    if looks_absolute_win_path(&raw) {
        return format!(r"\\?\{raw}");
    }
    raw
}

/// 图标像素磁盘缓存（键值映射：`64 位稳定哈希 -> IconPixels`）。
#[derive(Debug, Clone, Default)]
pub struct IconCache {
    entries: HashMap<u64, IconPixels>,
    dirty: bool,
}

impl IconCache {
    /// 创建一个空的图标缓存实例。
    pub fn new() -> Self {
        Self::default()
    }

    /// 从指定路径严格加载图标缓存（校验魔数与版本号）。
    pub fn try_load(path: &Path) -> Result<Self, CacheError> {
        let bytes = read_bounded_cache_file(path)?;
        let payload = verify_header(&bytes, &ICON_CACHE_HEADER)?;
        let entries: HashMap<u64, IconPixels> =
            postcard::from_bytes(payload).map_err(|e| CacheError::Decode(e.to_string()))?;
        if entries.values().any(|px| !px.is_valid()) {
            return Err(CacheError::Decode(
                "包含尺寸或像素长度非法的图标记录".into(),
            ));
        }
        Ok(Self {
            entries,
            dirty: false,
        })
    }

    /// 从指定路径加载图标缓存；若文件缺失、版本不符或损坏则静默作废并返回空缓存。
    pub fn load(path: &Path) -> Self {
        Self::try_load(path).unwrap_or_default()
    }

    /// 从默认路径 `<cache_dir>\icons.bin` 加载图标缓存。
    pub fn load_default() -> Self {
        Self::load(&default_icon_cache_path())
    }

    /// 将当前缓存内容原子写入指定路径（先写临时文件再重命名替换）。
    pub fn save(&self, path: &Path) -> Result<(), CacheError> {
        let payload =
            postcard::to_stdvec(&self.entries).map_err(|e| CacheError::Encode(e.to_string()))?;
        write_atomic_cache_file(path, &ICON_CACHE_HEADER, &payload)
    }

    /// 仅当缓存发生变更时原子落盘，并返回是否执行了写入。
    pub fn save_if_dirty(&mut self, path: &Path) -> Result<bool, CacheError> {
        if !self.dirty {
            return Ok(false);
        }
        self.save(path)?;
        self.dirty = false;
        Ok(true)
    }

    /// 按 64 位缓存键查询图标像素数据。
    pub fn get(&self, key: u64) -> Option<&IconPixels> {
        self.entries.get(&key)
    }

    /// 写入或更新一条图标像素缓存记录（无效像素将被忽略）。
    pub fn insert(&mut self, key: u64, pixels: IconPixels) {
        if !pixels.is_valid() {
            return;
        }
        self.entries.insert(key, pixels);
        self.dirty = true;
    }

    /// 返回缓存中的图标条目数量。
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// 判断缓存是否为空。
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 返回自上次加载或保存以来是否有新写入。
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }
}

/// 目录真实体积磁盘缓存（键值映射：`64 位稳定哈希 -> 字节数 u64`）。
#[derive(Debug, Clone, Default)]
pub struct DirSizeCache {
    entries: HashMap<u64, u64>,
    dirty: bool,
}

impl DirSizeCache {
    /// 创建一个空的目录体积缓存实例。
    pub fn new() -> Self {
        Self::default()
    }

    /// 从指定路径严格加载目录体积缓存（校验魔数与版本号）。
    pub fn try_load(path: &Path) -> Result<Self, CacheError> {
        let bytes = read_bounded_cache_file(path)?;
        let payload = verify_header(&bytes, &DIR_SIZE_CACHE_HEADER)?;
        let entries: HashMap<u64, u64> =
            postcard::from_bytes(payload).map_err(|e| CacheError::Decode(e.to_string()))?;
        Ok(Self {
            entries,
            dirty: false,
        })
    }

    /// 从指定路径加载目录体积缓存；若文件缺失、版本不符或损坏则静默作废并返回空缓存。
    pub fn load(path: &Path) -> Self {
        Self::try_load(path).unwrap_or_default()
    }

    /// 从默认路径 `<cache_dir>\dir_sizes.bin` 加载目录体积缓存。
    pub fn load_default() -> Self {
        Self::load(&default_dir_size_cache_path())
    }

    /// 将当前目录体积缓存原子写入指定路径。
    pub fn save(&self, path: &Path) -> Result<(), CacheError> {
        let payload =
            postcard::to_stdvec(&self.entries).map_err(|e| CacheError::Encode(e.to_string()))?;
        write_atomic_cache_file(path, &DIR_SIZE_CACHE_HEADER, &payload)
    }

    /// 仅当缓存发生变更时原子落盘，并返回是否执行了写入。
    pub fn save_if_dirty(&mut self, path: &Path) -> Result<bool, CacheError> {
        if !self.dirty {
            return Ok(false);
        }
        self.save(path)?;
        self.dirty = false;
        Ok(true)
    }

    /// 按 64 位缓存键查询目录占用字节数。
    pub fn get(&self, key: u64) -> Option<u64> {
        self.entries.get(&key).copied()
    }

    /// 直接按目录路径查询当前 `LastWriteTime` 对应的缓存字节数。
    pub fn get_for_path(&self, path: &Path) -> Option<u64> {
        let key = dir_size_cache_key_for_path(path)?;
        self.get(key)
    }

    /// 按 64 位缓存键写入或更新目录字节数。
    pub fn insert(&mut self, key: u64, size_bytes: u64) {
        self.entries.insert(key, size_bytes);
        self.dirty = true;
    }

    /// 直接按目录路径当前 `LastWriteTime` 计算键并写入缓存。
    pub fn insert_for_path(&mut self, path: &Path, size_bytes: u64) -> bool {
        let Some(key) = dir_size_cache_key_for_path(path) else {
            return false;
        };
        self.insert(key, size_bytes);
        true
    }

    /// 返回缓存中的目录条目数量。
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// 判断缓存是否为空。
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 返回自上次加载或保存以来是否有新写入。
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }
}

/// 单条数字签名校验缓存值。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedSignature {
    /// 校验结果状态（`Valid` / `Unsigned` / `Invalid` / `Unknown`）。
    pub status: SignatureStatus,
    /// 可选签署者显示名称。
    pub signer: Option<String>,
}

/// 数字签名校验磁盘缓存（键值映射：`64 位稳定哈希 -> CachedSignature`）。
#[derive(Debug, Clone, Default)]
pub struct SignatureCache {
    entries: HashMap<u64, CachedSignature>,
    dirty: bool,
}

impl SignatureCache {
    /// 创建一个空的数字签名缓存实例。
    pub fn new() -> Self {
        Self::default()
    }

    /// 从指定路径严格加载数字签名缓存（校验魔数与版本号）。
    pub fn try_load(path: &Path) -> Result<Self, CacheError> {
        let bytes = read_bounded_cache_file(path)?;
        let payload = verify_header(&bytes, &SIGNATURE_CACHE_HEADER)?;
        let entries: HashMap<u64, CachedSignature> =
            postcard::from_bytes(payload).map_err(|e| CacheError::Decode(e.to_string()))?;
        Ok(Self {
            entries,
            dirty: false,
        })
    }

    /// 从指定路径加载数字签名缓存；若缺失或版本不兼容则返回空缓存。
    pub fn load(path: &Path) -> Self {
        Self::try_load(path).unwrap_or_default()
    }

    /// 从默认路径 `<cache_dir>\signatures.bin` 加载数字签名缓存。
    pub fn load_default() -> Self {
        Self::load(&default_signature_cache_path())
    }

    /// 将当前缓存原子写入指定路径。
    pub fn save(&self, path: &Path) -> Result<(), CacheError> {
        let payload =
            postcard::to_stdvec(&self.entries).map_err(|e| CacheError::Encode(e.to_string()))?;
        write_atomic_cache_file(path, &SIGNATURE_CACHE_HEADER, &payload)
    }

    /// 仅当缓存发生变更时原子落盘，并返回是否执行了写入。
    pub fn save_if_dirty(&mut self, path: &Path) -> Result<bool, CacheError> {
        if !self.dirty {
            return Ok(false);
        }
        self.save(path)?;
        self.dirty = false;
        Ok(true)
    }

    /// 按 64 位缓存键查询签名校验结果。
    pub fn get(&self, key: u64) -> Option<&CachedSignature> {
        self.entries.get(&key)
    }

    /// 按文件路径当前的 `(mtime, size)` 查询缓存。
    pub fn get_for_path(&self, path: &Path) -> Option<&CachedSignature> {
        let key = signature_cache_key_for_file(path)?;
        self.get(key)
    }

    /// 按 64 位缓存键写入或更新签名结果。
    pub fn insert(&mut self, key: u64, status: SignatureStatus, signer: Option<String>) {
        if status == SignatureStatus::Unknown {
            return;
        }
        self.entries.insert(key, CachedSignature { status, signer });
        self.dirty = true;
    }

    /// 按文件路径当前的 `(mtime, size)` 计算键并写入缓存。
    pub fn insert_for_path(
        &mut self,
        path: &Path,
        status: SignatureStatus,
        signer: Option<String>,
    ) -> bool {
        let Some(key) = signature_cache_key_for_file(path) else {
            return false;
        };
        self.insert(key, status, signer);
        true
    }

    /// 返回缓存条目数。
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// 判断缓存是否为空。
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 返回是否有未落盘写入。
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }
}

fn read_bounded_cache_file(path: &Path) -> Result<Vec<u8>, CacheError> {
    use std::io::Read;

    let mut file = File::open(path)?;
    let meta = file.metadata()?;
    if meta.len() > MAX_CACHE_FILE_BYTES {
        return Err(CacheError::FileTooLarge {
            size: meta.len(),
            max: MAX_CACHE_FILE_BYTES,
        });
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn verify_header<'a>(bytes: &'a [u8], expected: &[u8; 6]) -> Result<&'a [u8], CacheError> {
    if bytes.len() < expected.len() {
        return Err(CacheError::InvalidMagic);
    }
    if bytes[..4] != expected[..4] {
        return Err(CacheError::InvalidMagic);
    }
    if bytes[4..6] != expected[4..6] {
        return Err(CacheError::VersionMismatch {
            expected: [expected[4], expected[5]],
            actual: [bytes[4], bytes[5]],
        });
    }
    Ok(&bytes[expected.len()..])
}

fn write_atomic_cache_file(
    path: &Path,
    header: &[u8; 6],
    payload: &[u8],
) -> Result<(), CacheError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .unwrap_or("cache.bin");
    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = path.with_file_name(format!("{file_name}.tmp.{}.{seq}", std::process::id()));

    let write_res = (|| -> Result<(), std::io::Error> {
        let mut file = File::create(&tmp_path)?;
        file.write_all(header)?;
        file.write_all(payload)?;
        file.flush()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(CacheError::Io(err));
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CacheError::Io(err));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use super::*;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let unique = format!(
                "fu_p0_4_cache_{tag}_{}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0),
                TEST_SEQ.fetch_add(1, Ordering::Relaxed)
            );
            let path = std::env::temp_dir().join(unique);
            fs::create_dir_all(&path).expect("创建临时缓存测试目录失败");
            Self { path }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn portable_mode_and_data_dir_resolution() {
        let root = TempDirGuard::new("portable");
        let app_dir = root.path.join("app_bin");
        let fake_local = root.path.join("LocalAppData");
        fs::create_dir_all(&app_dir).unwrap();
        fs::create_dir_all(&fake_local).unwrap();

        let exe = app_dir.join("uninstaller.exe");
        assert!(!is_portable_mode_for_exe(&exe));
        assert!(!is_portable_mode_in_dir(&app_dir));
        assert_eq!(
            resolve_data_dir_with_exe_and_local(&app_dir, Some(&fake_local)),
            (fake_local.join("FastUninstaller"), false)
        );
        assert_eq!(
            data_dir_with(Some(&exe), Some(&fake_local)),
            fake_local.join("FastUninstaller")
        );
        // 未放置 portable.flag 时，纯函数 resolve_data_dir_with_exe 返回非便携路径
        let (non_portable_dir, is_port_before) = resolve_data_dir_with_exe(&app_dir);
        assert!(!is_port_before);
        assert_eq!(
            non_portable_dir.file_name().and_then(|n| n.to_str()),
            Some("FastUninstaller")
        );

        // 放置 portable.flag 后自动切换到 <exe_dir>\data
        fs::write(app_dir.join(PORTABLE_FLAG_FILE), b"").unwrap();
        assert!(is_portable_mode_for_exe(&exe));
        assert!(is_portable_mode_in_dir(&app_dir));
        assert_eq!(
            resolve_data_dir_with_exe(&app_dir),
            (app_dir.join("data"), true)
        );
        assert_eq!(
            resolve_data_dir_with_exe_and_local(&app_dir, Some(&fake_local)),
            (app_dir.join("data"), true)
        );
        assert_eq!(
            data_dir_with(Some(&exe), Some(&fake_local)),
            app_dir.join("data")
        );
        assert_eq!(
            cache_dir_with_exe(Some(&exe)),
            app_dir.join("data").join("cache")
        );
    }

    #[test]
    fn simulated_exe_dir_portable_layout_covers_all_writable_subdirs() {
        let root = TempDirGuard::new("portable_layout");
        let sim_exe_dir = root.path.join("PortableUsb");
        let sim_local = root.path.join("HostLocalAppData");
        fs::create_dir_all(&sim_exe_dir).unwrap();
        fs::create_dir_all(&sim_local).unwrap();
        let sim_exe = sim_exe_dir.join("uninstaller.exe");

        // 1) 无 portable.flag：全部路径收敛到 <LocalAppData>\FastUninstaller\*
        let std_layout = resolve_app_data_layout_with(Some(&sim_exe), Some(&sim_local));
        let expected_std_root = sim_local.join(APP_DATA_DIR_NAME);
        assert!(!std_layout.is_portable);
        assert_eq!(std_layout.root, expected_std_root);
        assert_eq!(std_layout.cache, expected_std_root.join("cache"));
        assert_eq!(std_layout.logs, expected_std_root.join("logs"));
        assert_eq!(std_layout.quarantine, expected_std_root.join("Quarantine"));
        assert_eq!(std_layout.traces, expected_std_root.join("traces"));
        assert_eq!(
            std_layout.settings_file,
            expected_std_root.join("settings.json")
        );
        assert_eq!(
            std_layout.backup_entries,
            expected_std_root.join("backup").join("entries")
        );

        // 2) 在模拟 exe 同目录放置 portable.flag：全部路径自动切换至 <exe_dir>\data\*
        fs::write(sim_exe_dir.join(PORTABLE_FLAG_FILE), b"").unwrap();
        let port_layout = resolve_app_data_layout_with(Some(&sim_exe), Some(&sim_local));
        let expected_port_root = sim_exe_dir.join("data");
        assert!(port_layout.is_portable);
        assert_eq!(port_layout.root, expected_port_root);
        assert_eq!(port_layout.cache, expected_port_root.join("cache"));
        assert_eq!(port_layout.logs, expected_port_root.join("logs"));
        assert_eq!(
            port_layout.quarantine,
            expected_port_root.join("Quarantine")
        );
        assert_eq!(port_layout.traces, expected_port_root.join("traces"));
        assert_eq!(
            port_layout.settings_file,
            expected_port_root.join("settings.json")
        );
        assert_eq!(
            port_layout.backup_entries,
            expected_port_root.join("backup").join("entries")
        );
        // 且所有写入路径均严格位于 <exe_dir>\data 内部，不触碰宿主 LocalAppData
        assert!(port_layout.cache.starts_with(&expected_port_root));
        assert!(port_layout.logs.starts_with(&expected_port_root));
        assert!(port_layout.quarantine.starts_with(&expected_port_root));
        assert!(port_layout.traces.starts_with(&expected_port_root));
        assert!(port_layout.settings_file.starts_with(&expected_port_root));
        assert!(port_layout.backup_entries.starts_with(&expected_port_root));
    }

    #[test]
    fn stable_keys_are_deterministic_and_sensitive_to_changes() {
        let k1 = compute_icon_cache_key(
            Path::new(r"C:\Program Files\App\a.exe"),
            0,
            32,
            100,
            5,
            4096,
        );
        let k2 = compute_icon_cache_key(
            Path::new(r"c:/Program Files/App/a.exe"),
            0,
            32,
            100,
            5,
            4096,
        );
        assert_eq!(k1, k2, "路径大小写与斜杠差异应规范化到同一缓存键");

        let k_diff_idx = compute_icon_cache_key(
            Path::new(r"C:\Program Files\App\a.exe"),
            -101,
            32,
            100,
            5,
            4096,
        );
        let k_diff_mtime = compute_icon_cache_key(
            Path::new(r"C:\Program Files\App\a.exe"),
            0,
            32,
            101,
            5,
            4096,
        );
        let k_diff_size = compute_icon_cache_key(
            Path::new(r"C:\Program Files\App\a.exe"),
            0,
            32,
            100,
            5,
            8192,
        );
        assert_ne!(k1, k_diff_idx);
        assert_ne!(k1, k_diff_mtime);
        assert_ne!(k1, k_diff_size);

        let d1 = compute_dir_size_cache_key(Path::new(r"C:\Apps\Demo\"), 123_456_789);
        let d2 = compute_dir_size_cache_key(Path::new(r"c:/apps/demo"), 123_456_789);
        let d3 = compute_dir_size_cache_key(Path::new(r"C:\Apps\Demo"), 123_456_790);
        assert_eq!(d1, d2);
        assert_ne!(d1, d3);
    }

    #[test]
    fn icon_cache_roundtrip_and_version_invalidation() {
        let root = TempDirGuard::new("icons");
        let cache_file = root.path.join("cache").join("icons.bin");

        let mut cache = IconCache::new();
        let key = compute_icon_cache_key(Path::new(r"C:\Demo\app.exe"), 0, 32, 10, 20, 30);
        let pixels = IconPixels {
            width: 2,
            height: 2,
            rgba: vec![
                255, 0, 0, 255, // 红
                0, 255, 0, 255, // 绿
                0, 0, 255, 255, // 蓝
                255, 255, 255, 128, // 半透白
            ],
        };
        cache.insert(key, pixels.clone());
        assert!(cache.is_dirty());
        assert!(cache.save_if_dirty(&cache_file).unwrap());
        assert!(!cache.is_dirty());
        assert!(!cache.save_if_dirty(&cache_file).unwrap());

        let loaded = IconCache::try_load(&cache_file).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded.get(key), Some(&pixels));
        assert!(!loaded.is_dirty());

        // 篡改版本字节，验证严格加载报错且容错加载直接作废
        let mut raw = fs::read(&cache_file).unwrap();
        assert_eq!(&raw[..6], &ICON_CACHE_HEADER);
        raw[4] = 0x99;
        fs::write(&cache_file, &raw).unwrap();

        let err = IconCache::try_load(&cache_file).unwrap_err();
        assert!(matches!(
            err,
            CacheError::VersionMismatch {
                expected: [1, 0],
                actual: [0x99, 0]
            }
        ));
        let invalidated = IconCache::load(&cache_file);
        assert!(invalidated.is_empty());

        // 篡改魔数
        raw[0] = b'X';
        fs::write(&cache_file, &raw).unwrap();
        assert!(matches!(
            IconCache::try_load(&cache_file),
            Err(CacheError::InvalidMagic)
        ));
    }

    #[test]
    fn dir_size_cache_roundtrip_and_version_invalidation() {
        let root = TempDirGuard::new("dir_sizes");
        let target_dir = root.path.join("MyApp");
        fs::create_dir_all(&target_dir).unwrap();
        fs::write(target_dir.join("payload.bin"), vec![1u8; 512]).unwrap();

        let cache_file = root.path.join("cache").join("dir_sizes.bin");
        let mut cache = DirSizeCache::new();
        assert!(cache.insert_for_path(&target_dir, 512));
        cache.save(&cache_file).unwrap();

        let loaded = DirSizeCache::try_load(&cache_file).unwrap();
        assert_eq!(loaded.get_for_path(&target_dir), Some(512));

        // 篡改版本字节应直接作废
        let mut raw = fs::read(&cache_file).unwrap();
        assert_eq!(&raw[..6], &DIR_SIZE_CACHE_HEADER);
        raw[5] = 0x02;
        fs::write(&cache_file, &raw).unwrap();
        assert!(matches!(
            DirSizeCache::try_load(&cache_file),
            Err(CacheError::VersionMismatch {
                expected: [1, 0],
                actual: [1, 2]
            })
        ));
        assert!(DirSizeCache::load(&cache_file).is_empty());
    }
}
