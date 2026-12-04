//! 后台真实目录体积计算引擎。
//!
//! 工程设计与安全策略：
//! - 前置拦截盘符根目录、`Windows`、`Program Files`、`Program Files (x86)`、`Common Files`、
//!   `ProgramData`、`Users`、`%UserProfile%`、`AppData` 及其子根、`Desktop`/`Documents`/`Downloads` 等保护目录；
//! - 基于专用有界 `rayon` 工作池执行 `FindFirstFileExW` + `FindExInfoBasic` + `FIND_FIRST_EX_LARGE_FETCH`；
//! - 工作线程内通过 `SetThreadPriority(THREAD_MODE_BACKGROUND_BEGIN)` 开启低 CPU 与磁盘 I/O 优先级，
//!   离开工作作用域时成对恢复 `THREAD_MODE_BACKGROUND_END`，避免影响前台 UI 与系统流畅度；
//! - 遇到 `FILE_ATTRIBUTE_REPARSE_POINT` 严禁递归跟随，防止符号链接/目录联接死循环或重复计入；
//! - 遇到 `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS` 或 `FILE_ATTRIBUTE_RECALL_ON_OPEN`（OneDrive 云端占位文件）
//!   跳过本地体积累加，避免把未下载云端文件计入磁盘占用；
//! - **关于硬链接的工程权衡**：本实现不对同一卷内的 NTFS 硬链接（Hard Link）做跨文件去重统计——
//!   若为每个文件调用 `CreateFileW` + `GetFileInformationByHandle` 查询 `nNumberOfLinks` 与文件 ID，
//!   会产生与文件数量成正比的内核心句柄开闭开销，使遍历速度下降一个数量级；而常规软件安装目录中硬链接极少，
//!   仅依赖 `FindFirstFileExW` 元数据累加可在不打开任何文件句柄的情况下获得最高吞吐。

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use rayon::prelude::*;
use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_NO_MORE_FILES, ERROR_PATH_NOT_FOUND,
    HANDLE, MAX_PATH,
};
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_RECALL_ON_OPEN,
    FILE_ATTRIBUTE_REPARSE_POINT, FIND_FIRST_EX_FLAGS, FIND_FIRST_EX_LARGE_FETCH, FindClose,
    FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW, FindNextFileW, GetFileAttributesExW,
    GetFileExInfoStandard, GetFullPathNameW, WIN32_FILE_ATTRIBUTE_DATA, WIN32_FIND_DATAW,
};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::Threading::{
    GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN, THREAD_MODE_BACKGROUND_END,
};
use windows::Win32::UI::Shell::{
    FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Downloads, FOLDERID_LocalAppDataLow,
    FOLDERID_Public, FOLDERID_PublicDesktop, FOLDERID_PublicDocuments, FOLDERID_PublicDownloads,
    KF_FLAG_DEFAULT, SHGetKnownFolderPath,
};
use windows::core::{GUID, HSTRING, PWSTR};

use crate::uninstall::expand_env;

use super::EnrichError;

/// 目录体积统计最大递归深度，防止畸形或超深路径导致无限遍历。
const MAX_DIR_SIZE_DEPTH: usize = 64;

/// 并行递归分支深度阈值（超过后在同一工作线程内改为迭代栈遍历，减少调度开销）。
const PARALLEL_SIZE_DEPTH: usize = 5;

/// 在单个目录的 `FindNextFileW` 循环中每隔多少条检查一次取消标记。
const CANCEL_CHECK_INTERVAL: usize = 64;

/// 专用低 I/O 优先级目录体积计算线程池（限制 2~4 线程防止机械盘/NVMe 队列过载）。
static DIR_SIZE_POOL: OnceLock<Option<rayon::ThreadPool>> = OnceLock::new();

/// 运行期动态采集的受保护系统/公共目录路径缓存（全小写规范化）。
static DYNAMIC_PROTECTED_DIRS: OnceLock<Vec<String>> = OnceLock::new();

thread_local! {
    /// 记录当前 OS 线程嵌套进入 `THREAD_MODE_BACKGROUND_BEGIN` 的深度。
    static BG_IO_DEPTH: Cell<u32> = const { Cell::new(0) };
}

fn dir_size_pool() -> Option<&'static rayon::ThreadPool> {
    DIR_SIZE_POOL
        .get_or_init(|| {
            let threads = std::thread::available_parallelism()
                .map(|n| n.get().clamp(2, 4))
                .unwrap_or(2);
            rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .thread_name(|idx| format!("fu-dirsize-{idx}"))
                .build()
                .ok()
        })
        .as_ref()
}

/// 线程低 I/O 优先级模式的 RAII 守卫。
///
/// 进入时调用 `SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN)`，
/// 离开作用域时成对调用 `THREAD_MODE_BACKGROUND_END` 恢复。
struct BackgroundIoGuard {
    entered_root: bool,
}

impl BackgroundIoGuard {
    fn enter() -> Self {
        BG_IO_DEPTH.with(|cell| {
            let depth = cell.get();
            cell.set(depth.saturating_add(1));
            if depth == 0 {
                // SAFETY: `GetCurrentThread()` 返回伪句柄无需关闭；
                // `THREAD_MODE_BACKGROUND_BEGIN` 仅调整当前线程 CPU 与 I/O 调度优先级。
                let ok = unsafe {
                    SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN).is_ok()
                };
                Self { entered_root: ok }
            } else {
                Self {
                    entered_root: false,
                }
            }
        })
    }
}

impl Drop for BackgroundIoGuard {
    fn drop(&mut self) {
        BG_IO_DEPTH.with(|cell| {
            let depth = cell.get();
            let next = depth.saturating_sub(1);
            cell.set(next);
            if next == 0 && self.entered_root {
                // SAFETY: 与 `BackgroundIoGuard::enter` 中的 `THREAD_MODE_BACKGROUND_BEGIN` 成对恢复。
                unsafe {
                    let _ = SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_END);
                }
            }
        });
    }
}

/// `FindFirstFileExW` 句柄的 RAII 包装，离开作用域时自动调用 `FindClose`。
struct FindHandle(HANDLE);

impl FindHandle {
    fn open(dir: &Path) -> Result<Option<(Self, WIN32_FIND_DATAW)>, windows::core::Error> {
        let pattern = to_find_pattern(dir);
        let mut data = WIN32_FIND_DATAW::default();

        // SAFETY: `pattern` 为以 `\0` 结尾的有效 UTF-16 字符串，`data` 为可写栈结构体。
        let first = unsafe {
            FindFirstFileExW(
                &pattern,
                FindExInfoBasic,
                (&mut data as *mut WIN32_FIND_DATAW).cast(),
                FindExSearchNameMatch,
                None,
                FIND_FIRST_EX_LARGE_FETCH,
            )
        };

        let handle = match first {
            Ok(h) => h,
            Err(err) if err.code() == ERROR_INVALID_PARAMETER.to_hresult() => {
                // 兼容个别不支持 `FIND_FIRST_EX_LARGE_FETCH` 的虚拟文件系统。
                // SAFETY: 参数合法性与上方一致。
                unsafe {
                    FindFirstFileExW(
                        &pattern,
                        FindExInfoBasic,
                        (&mut data as *mut WIN32_FIND_DATAW).cast(),
                        FindExSearchNameMatch,
                        None,
                        FIND_FIRST_EX_FLAGS(0),
                    )
                }?
            }
            Err(err)
                if err.code() == ERROR_FILE_NOT_FOUND.to_hresult()
                    || err.code() == ERROR_PATH_NOT_FOUND.to_hresult() =>
            {
                return Ok(None);
            }
            Err(err) => return Err(err),
        };

        if handle.is_invalid() || handle.0.is_null() {
            return Ok(None);
        }
        Ok(Some((Self(handle), data)))
    }

    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for FindHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            // SAFETY: `self.0` 由 `FindFirstFileExW` 成功返回且尚未释放。
            unsafe {
                let _ = FindClose(self.0);
            }
        }
    }
}

/// 判断目录是否命中系统/用户公共目录硬黑名单（PLAN.md 3.2 第 1 条）。
///
/// 命中以下目录本身（不含其合法软件专属子目录）时返回 `true`，禁止计算其体积：
/// - 盘符根目录（如 `C:\`、`D:\`）或 UNC 共享根（`\\server\share`）
/// - `Windows`、`Windows\System32`、`Windows\SysWOW64`、`Windows\WinSxS`
/// - `Program Files`、`Program Files (x86)`、`Common Files` 本身
/// - `ProgramData`、`Users` 本身
/// - `%UserProfile%`（`Users\<name>`）本身
/// - `AppData` 及其三层子根目录（`Roaming` / `Local` / `LocalLow`）本身
/// - `Desktop`、`Documents`、`Downloads`、`Pictures`、`Music`、`Videos`、`%Temp%` 本身
pub fn is_protected_dir_for_size(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let trimmed_raw = raw.trim().trim_matches('"').trim();
    if trimmed_raw.is_empty() {
        return true;
    }

    let expanded = expand_env(trimmed_raw);
    let norm = normalize_win_path_lower(&expanded);
    if norm.is_empty() {
        return true;
    }

    // 检查 UNC 共享根（\\server\share）或过短非绝对路径
    if let Some(unc_rest) = norm.strip_prefix(r"\\") {
        let segs: Vec<&str> = unc_rest.split('\\').filter(|s| !s.is_empty()).collect();
        if segs.len() <= 2 {
            return true;
        }
    } else {
        // 盘符根目录（如 `c:\`）或非法单段路径（如 `c:`）
        let trimmed = norm.trim_end_matches('\\');
        if trimmed.len() <= 2 || !trimmed.contains('\\') {
            return true;
        }

        if let Some((_, lower_no_drive)) = trimmed.split_once('\\') {
            if matches!(
                lower_no_drive,
                "windows"
                    | "windows\\system32"
                    | "windows\\syswow64"
                    | "windows\\winsxs"
                    | "program files"
                    | "program files (x86)"
                    | "program files\\common files"
                    | "program files (x86)\\common files"
                    | "programdata"
                    | "users"
            ) {
                return true;
            }

            let parts: Vec<&str> = lower_no_drive.split('\\').collect();
            if parts.first() == Some(&"users") {
                // `Users\<name>` 或 `Users\Public` 本身
                if parts.len() <= 2 {
                    return true;
                }
                if parts.len() == 3
                    && matches!(
                        parts[2],
                        "appdata"
                            | "desktop"
                            | "documents"
                            | "downloads"
                            | "pictures"
                            | "music"
                            | "videos"
                            | "onedrive"
                    )
                {
                    return true;
                }
                if parts.len() == 4
                    && parts[2] == "appdata"
                    && matches!(parts[3], "roaming" | "local" | "locallow")
                {
                    return true;
                }
                if parts.len() == 4
                    && parts[2] == "onedrive"
                    && matches!(
                        parts[3],
                        "desktop" | "documents" | "downloads" | "pictures" | "music" | "videos"
                    )
                {
                    return true;
                }
            }
        }
    }

    // 与本机实际环境变量及 Known Folders 精确比对（兼容重定向到 D:\Documents 等场景）
    let dynamic = dynamic_protected_dirs();
    dynamic.iter().any(|p| p == &norm)
}

fn dynamic_protected_dirs() -> &'static Vec<String> {
    DYNAMIC_PROTECTED_DIRS.get_or_init(|| {
        let mut set = Vec::new();
        for env_key in [
            "SystemRoot",
            "WINDIR",
            "ProgramFiles",
            "ProgramFiles(x86)",
            "ProgramW6432",
            "CommonProgramFiles",
            "CommonProgramFiles(x86)",
            "CommonProgramW6432",
            "ProgramData",
            "ALLUSERSPROFILE",
            "USERPROFILE",
            "APPDATA",
            "LOCALAPPDATA",
            "TEMP",
            "TMP",
        ] {
            if let Some(val) = std::env::var_os(env_key) {
                let s = val.to_string_lossy();
                let norm = normalize_win_path_lower(&s);
                if !norm.is_empty() && !set.contains(&norm) {
                    set.push(norm);
                }
            }
        }

        for folder_id in [
            &FOLDERID_Desktop,
            &FOLDERID_Documents,
            &FOLDERID_Downloads,
            &FOLDERID_LocalAppDataLow,
            &FOLDERID_Public,
            &FOLDERID_PublicDesktop,
            &FOLDERID_PublicDocuments,
            &FOLDERID_PublicDownloads,
        ] {
            if let Some(p) = known_folder_path(folder_id) {
                let norm = normalize_win_path_lower(&p);
                if !norm.is_empty() && !set.contains(&norm) {
                    set.push(norm);
                }
            }
        }
        set
    })
}

struct CoTaskStringGuard(PWSTR);

impl Drop for CoTaskStringGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` 由 `SHGetKnownFolderPath` 分配，必须使用 `CoTaskMemFree` 释放。
            unsafe {
                CoTaskMemFree(Some(self.0.0.cast()));
            }
        }
    }
}

fn known_folder_path(folder_id: &GUID) -> Option<String> {
    // SAFETY: `folder_id` 为有效静态 GUID，返回指针立即由 `CoTaskStringGuard` 托管。
    let raw = unsafe { SHGetKnownFolderPath(folder_id, KF_FLAG_DEFAULT, None) }.ok()?;
    let guard = CoTaskStringGuard(raw);
    // SAFETY: `SHGetKnownFolderPath` 成功返回以 `\0` 结尾的 UTF-16 字符串。
    let s = unsafe { guard.0.to_string() }.ok()?;
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// 在专用低 I/O 优先级工作池上计算目录的真实本地磁盘占用字节数。
///
/// 关键行为：
/// - 若目录命中 [`is_protected_dir_for_size`] 黑名单，直接返回 [`EnrichError::ProtectedDirectory`]；
/// - 若目标路径本身是重解析点（符号链接/联接），直接返回 `Ok(0)` 不跟随；
/// - 遍历过程中跳过所有 `FILE_ATTRIBUTE_REPARSE_POINT` 目录及重解析文件，
///   并跳过带 `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS` / `FILE_ATTRIBUTE_RECALL_ON_OPEN` 的云占位文件；
/// - 支持通过 `cancel` 原子标志随时中断并返回 [`EnrichError::Cancelled`]。
pub fn compute_dir_size_bytes(
    path: &Path,
    cancel: Option<&AtomicBool>,
) -> Result<u64, EnrichError> {
    if is_cancelled(cancel) {
        return Err(EnrichError::Cancelled);
    }

    let raw = path.to_string_lossy();
    let trimmed = raw.trim().trim_matches('"').trim();
    if trimmed.is_empty() {
        return Err(EnrichError::PathNotFound(String::new()));
    }
    let expanded = expand_env(trimmed);
    let root = normalize_path_buf(Path::new(expanded.trim()));

    if is_protected_dir_for_size(&root) {
        return Err(EnrichError::ProtectedDirectory(root.display().to_string()));
    }

    let attrs = query_path_attributes(&root)?;
    if (attrs & FILE_ATTRIBUTE_DIRECTORY.0) == 0 {
        return Err(EnrichError::NotADirectory(root.display().to_string()));
    }
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
        return Ok(0);
    }

    if let Some(pool) = dir_size_pool() {
        pool.install(|| compute_dir_size_parallel(&root, 0, cancel))
    } else {
        let _io_guard = BackgroundIoGuard::enter();
        compute_dir_size_iterative(&root, 0, cancel)
    }
}

fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|flag| flag.load(Ordering::Relaxed))
}

fn compute_dir_size_parallel(
    dir: &Path,
    depth: usize,
    cancel: Option<&AtomicBool>,
) -> Result<u64, EnrichError> {
    if is_cancelled(cancel) {
        return Err(EnrichError::Cancelled);
    }
    if depth >= MAX_DIR_SIZE_DEPTH {
        return Ok(0);
    }

    let _io_guard = BackgroundIoGuard::enter();

    if depth >= PARALLEL_SIZE_DEPTH {
        return compute_dir_size_iterative(dir, depth, cancel);
    }

    let (file_bytes, subdirs) = match scan_single_dir(dir, cancel) {
        Ok(res) => res,
        Err(EnrichError::Cancelled) => return Err(EnrichError::Cancelled),
        Err(_) => return Ok(0),
    };

    if subdirs.is_empty() {
        return Ok(file_bytes);
    }

    let sub_total: u64 = subdirs
        .into_par_iter()
        .map(|sub| compute_dir_size_parallel(&sub, depth + 1, cancel))
        .try_reduce(|| 0u64, |acc, v| Ok(acc.saturating_add(v)))?;

    Ok(file_bytes.saturating_add(sub_total))
}

fn compute_dir_size_iterative(
    start_dir: &Path,
    start_depth: usize,
    cancel: Option<&AtomicBool>,
) -> Result<u64, EnrichError> {
    let mut total: u64 = 0;
    let mut stack: Vec<(PathBuf, usize)> = vec![(start_dir.to_path_buf(), start_depth)];

    while let Some((dir, depth)) = stack.pop() {
        if is_cancelled(cancel) {
            return Err(EnrichError::Cancelled);
        }
        if depth >= MAX_DIR_SIZE_DEPTH {
            continue;
        }
        let (file_bytes, subdirs) = match scan_single_dir(&dir, cancel) {
            Ok(res) => res,
            Err(EnrichError::Cancelled) => return Err(EnrichError::Cancelled),
            Err(_) => continue,
        };
        total = total.saturating_add(file_bytes);
        for sub in subdirs {
            stack.push((sub, depth + 1));
        }
    }

    Ok(total)
}

fn scan_single_dir(
    dir: &Path,
    cancel: Option<&AtomicBool>,
) -> Result<(u64, Vec<PathBuf>), EnrichError> {
    if is_cancelled(cancel) {
        return Err(EnrichError::Cancelled);
    }

    let Some((handle, mut data)) = FindHandle::open(dir).map_err(|e| EnrichError::Win32 {
        context: "FindFirstFileExW",
        message: e.to_string(),
    })?
    else {
        return Ok((0, Vec::new()));
    };

    let mut file_bytes: u64 = 0;
    let mut subdirs = Vec::new();
    let mut iter_count = 0usize;

    loop {
        if iter_count.is_multiple_of(CANCEL_CHECK_INTERVAL) && is_cancelled(cancel) {
            return Err(EnrichError::Cancelled);
        }
        iter_count += 1;

        if let Some(name) = extract_entry_name(&data) {
            let attrs = data.dwFileAttributes;
            let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY.0) != 0;
            let is_reparse = (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0;

            if is_dir {
                // 遇到符号链接/目录联接等重解析点严禁递归，防止循环或把外部磁盘目录重复算入。
                if !is_reparse {
                    subdirs.push(dir.join(name));
                }
            } else {
                // 跳过云端占位符（OneDrive 等）及重解析点文件（如 AppExecLink / 文件符号链接）。
                let is_cloud_placeholder = (attrs
                    & (FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS.0 | FILE_ATTRIBUTE_RECALL_ON_OPEN.0))
                    != 0;
                if !is_reparse && !is_cloud_placeholder {
                    let size = ((data.nFileSizeHigh as u64) << 32) | (data.nFileSizeLow as u64);
                    file_bytes = file_bytes.saturating_add(size);
                }
            }
        }

        // SAFETY: `handle.raw()` 为有效查找句柄，`data` 为可写栈结构体。
        match unsafe { FindNextFileW(handle.raw(), &mut data) } {
            Ok(()) => {}
            Err(err) if err.code() == ERROR_NO_MORE_FILES.to_hresult() => break,
            Err(err) => {
                return Err(EnrichError::Win32 {
                    context: "FindNextFileW",
                    message: err.to_string(),
                });
            }
        }
    }

    Ok((file_bytes, subdirs))
}

fn extract_entry_name(data: &WIN32_FIND_DATAW) -> Option<String> {
    let len = data
        .cFileName
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(data.cFileName.len());
    let name = String::from_utf16_lossy(&data.cFileName[..len]);
    if name.is_empty() || name == "." || name == ".." {
        None
    } else {
        Some(name)
    }
}

fn query_path_attributes(path: &Path) -> Result<u32, EnrichError> {
    let query_path = to_long_win_path(path);
    let wide = HSTRING::from(query_path.as_str());
    let mut info = WIN32_FILE_ATTRIBUTE_DATA::default();
    // SAFETY: `wide` 为有效的以 `\0` 结尾宽路径，`info` 为可写栈结构体。
    unsafe {
        GetFileAttributesExW(
            &wide,
            GetFileExInfoStandard,
            (&mut info as *mut WIN32_FILE_ATTRIBUTE_DATA).cast(),
        )
    }
    .map_err(|_| EnrichError::PathNotFound(path.display().to_string()))?;
    Ok(info.dwFileAttributes)
}

fn normalize_win_path_lower(raw: &str) -> String {
    let slash_fixed = raw.trim().trim_matches('"').trim().replace('/', "\\");
    let stripped = if let Some(unc) = slash_fixed.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(local) = slash_fixed.strip_prefix(r"\\?\") {
        local.to_owned()
    } else {
        slash_fixed
    };

    let resolved = if looks_absolute_win_path(&stripped) {
        full_path_name(&stripped).unwrap_or(stripped)
    } else {
        stripped
    };

    trim_trailing_backslash(&resolved).to_lowercase()
}

fn normalize_path_buf(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy().replace('/', "\\");
    let stripped = if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(local) = raw.strip_prefix(r"\\?\") {
        local.to_owned()
    } else {
        raw
    };
    let resolved = if looks_absolute_win_path(&stripped) {
        full_path_name(&stripped).unwrap_or(stripped)
    } else {
        stripped
    };
    PathBuf::from(trim_trailing_backslash(&resolved))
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
    // SAFETY: `wide` 为有效的以 `\0` 结尾宽路径，`buf` 为可写缓冲区。
    let len = unsafe { GetFullPathNameW(&wide, Some(&mut buf), None) };
    if len == 0 {
        return None;
    }
    if (len as usize) > buf.len() {
        buf.resize(len as usize, 0);
        // SAFETY: 按首次返回长度扩容后的缓冲区足以容纳完整路径。
        let len2 = unsafe { GetFullPathNameW(&wide, Some(&mut buf), None) };
        if len2 == 0 || (len2 as usize) >= buf.len() {
            return None;
        }
        return Some(String::from_utf16_lossy(&buf[..len2 as usize]));
    }
    Some(String::from_utf16_lossy(&buf[..len as usize]))
}

fn to_long_win_path(dir: &Path) -> String {
    let norm = normalize_path_buf(dir);
    let s = norm.to_string_lossy();
    if s.starts_with(r"\\?\") {
        s.into_owned()
    } else if let Some(unc) = s.strip_prefix(r"\\") {
        format!(r"\\?\UNC\{unc}")
    } else if looks_absolute_win_path(&s) {
        format!(r"\\?\{s}")
    } else {
        s.into_owned()
    }
}

fn to_find_pattern(dir: &Path) -> HSTRING {
    let prefixed = to_long_win_path(dir);
    let joined = if prefixed.ends_with('\\') {
        format!("{prefixed}*")
    } else {
        format!(r"{prefixed}\*")
    };
    HSTRING::from(joined.as_str())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::process::Command;
    use std::sync::atomic::AtomicU64;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let unique = format!(
                "fu_p0_4_dirsize_{tag}_{}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0),
                TEST_SEQ.fetch_add(1, Ordering::Relaxed)
            );
            let path = std::env::temp_dir().join(unique);
            fs::create_dir_all(&path).expect("创建临时目录体积测试目录失败");
            Self { path }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn protected_directories_are_blocked() {
        assert!(is_protected_dir_for_size(Path::new(r"C:\")));
        assert!(is_protected_dir_for_size(Path::new(r"D:\")));
        assert!(is_protected_dir_for_size(Path::new(r"C:\Windows")));
        assert!(is_protected_dir_for_size(Path::new(r"C:\Windows\System32")));
        assert!(is_protected_dir_for_size(Path::new(r"C:\Program Files")));
        assert!(is_protected_dir_for_size(Path::new(
            r"C:\Program Files (x86)"
        )));
        assert!(is_protected_dir_for_size(Path::new(
            r"C:\Program Files\Common Files"
        )));
        assert!(is_protected_dir_for_size(Path::new(r"C:\ProgramData")));
        assert!(is_protected_dir_for_size(Path::new(r"C:\Users")));
        assert!(is_protected_dir_for_size(Path::new(r"C:\Users\Alice")));
        assert!(is_protected_dir_for_size(Path::new(
            r"C:\Users\Alice\AppData"
        )));
        assert!(is_protected_dir_for_size(Path::new(
            r"C:\Users\Alice\AppData\Local"
        )));
        assert!(is_protected_dir_for_size(Path::new(
            r"C:\Users\Alice\AppData\Roaming"
        )));
        assert!(is_protected_dir_for_size(Path::new(
            r"C:\Users\Alice\AppData\LocalLow"
        )));
        assert!(is_protected_dir_for_size(Path::new(
            r"C:\Users\Alice\Desktop"
        )));
        assert!(is_protected_dir_for_size(Path::new(
            r"C:\Users\Alice\Documents"
        )));
        assert!(is_protected_dir_for_size(Path::new(
            r"C:\Users\Alice\Downloads"
        )));
        assert!(is_protected_dir_for_size(&std::env::temp_dir()));

        // 合法程序子目录不得误拦
        assert!(!is_protected_dir_for_size(Path::new(
            r"C:\Program Files\FastUninstaller"
        )));
        assert!(!is_protected_dir_for_size(Path::new(
            r"C:\Users\Alice\AppData\Local\Programs\VSCode"
        )));
        assert!(!is_protected_dir_for_size(
            &std::env::temp_dir().join("fu_test_app_dir")
        ));

        let err = compute_dir_size_bytes(Path::new(r"C:\Program Files"), None).unwrap_err();
        assert!(matches!(err, EnrichError::ProtectedDirectory(_)));
    }

    #[test]
    fn compute_dir_size_counts_nested_files_and_skips_junction_and_symlink() {
        let root = TempDirGuard::new("size");
        let app_dir = root.path.join("TargetApp");
        let sub_dir = app_dir.join("modules").join("core");
        let outside_dir = root.path.join("OutsideTarget");

        fs::create_dir_all(&sub_dir).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();

        fs::write(app_dir.join("app.exe"), vec![b'A'; 1024]).unwrap();
        fs::write(sub_dir.join("core.dll"), vec![b'B'; 2500]).unwrap();
        // 外部目标目录放置大文件，若重解析点被跟随则会错误加上 50_000 字节
        fs::write(outside_dir.join("external_big.bin"), vec![b'C'; 50_000]).unwrap();

        // 1) 创建目录联接（Junction，Windows 上无需管理员权限）
        let junction_path = app_dir.join("linked_external");
        let j_status = Command::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                &junction_path.display().to_string(),
                &outside_dir.display().to_string(),
            ])
            .output();
        match j_status {
            Ok(out) if out.status.success() => {}
            other => {
                println!("跳过目录联接测试（当前环境无法创建 Junction：{other:?}）");
            }
        }

        // 2) 尝试创建目录符号链接（若无管理员权限或未启用开发者模式则优雅跳过）
        let symlink_path = app_dir.join("symlink_external");
        match std::os::windows::fs::symlink_dir(&outside_dir, &symlink_path) {
            Ok(()) => {}
            Err(err) => {
                println!(
                    "跳过目录符号链接断言（当前无符号链接创建权限，已由目录联接继续覆盖重解析点逻辑：{err}）"
                );
            }
        }

        let total = compute_dir_size_bytes(&app_dir, None).expect("计算临时目录体积失败");
        assert_eq!(total, 1024 + 2500, "不应重复累加目录联接或符号链接目标体积");

        // 若根目录本身是联接，也应安全返回 0 而不跟随
        if junction_path.exists() {
            assert_eq!(compute_dir_size_bytes(&junction_path, None).unwrap(), 0);
        }

        // 验证取消标志可中断计算
        let cancel = AtomicBool::new(true);
        let cancelled = compute_dir_size_bytes(&app_dir, Some(&cancel));
        assert!(matches!(cancelled, Err(EnrichError::Cancelled)));
    }
}
