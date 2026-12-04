//! 已加载模块（DLL/OCX/IME）与内存映射文件（Section）占用探测（通道 C）。
//!
//! # 为什么需要通道 C（对应 PLAN.md 8.1）
//! 许多字体（`.ttf`）、索引数据库或只读资源在被进程通过 `CreateFileMappingW` + `MapViewOfFile`
//! 映射进虚拟地址空间后，进程往往**立即关闭原始文件句柄**。此时系统句柄表（通道 B）里完全查不到，
//! 但删除文件仍会报 `ERROR_SHARING_VIOLATION` / `ERROR_USER_MAPPED_FILE`。
//! 本模块结合以下两条途径补齐此类隐形占用盲区：
//! 1. `EnumProcessModulesEx(LIST_MODULES_ALL)` + `GetModuleFileNameExW`（失败时回退 ToolHelp32 模块快照）；
//! 2. `VirtualQueryEx` 遍历 `MEM_MAPPED` / `MEM_IMAGE` 虚拟内存区域（按 `AllocationBase` 去重）
//!    + `GetMappedFileNameW`，再经 [`DevicePathMapper`]（基于 `QueryDosDeviceW`）把内核设备路径转换为 DOS 路径匹配。
//!
//! 对受保护进程（PPL）或权限不足导致的 `ERROR_ACCESS_DENIED`，仅记录为「受保护进程无法完整检查」，绝不中断或报错。

use std::collections::HashSet;
use std::ffi::c_void;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::time::Instant;

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, HMODULE};
use windows::Win32::Storage::FileSystem::{GetLogicalDriveStringsW, QueryDosDeviceW};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW, TH32CS_SNAPMODULE,
    TH32CS_SNAPMODULE32,
};
use windows::Win32::System::Memory::{
    MEM_FREE, MEM_IMAGE, MEM_MAPPED, MEMORY_BASIC_INFORMATION, VirtualQueryEx,
};
use windows::Win32::System::ProcessStatus::{
    EnumProcessModulesEx, GetMappedFileNameW, GetModuleFileNameExW, LIST_MODULES_ALL,
};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};
use windows::core::{Error as WinError, HSTRING, PCWSTR};

use crate::ipc::OwnedHandle;
use crate::safety::{NormalizedPath, normalize_path};

use super::handles::{InaccessibleProcess, MatchTarget};
use super::rm::{
    UnlockError, is_critical_system_process, query_handle_creation_time, query_process_exe_path,
    snapshot_process_exe_names, strip_verbatim_prefix, utf16_array_to_string,
    windows_root_dir_lower,
};

const MAX_MODULES_PER_PROCESS: usize = 8192;

/// 通道 C 探测到的内存/模块占用具体分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MmapLockKind {
    /// 通过 `LoadLibrary` 等方式加载的模块（DLL / OCX / IME / EXE）
    LoadedModule,
    /// 通过 `CreateFileMapping` + `MapViewOfFile` 映射进虚拟内存的视图（含字体/数据文件）
    MemoryMapped,
}

impl MmapLockKind {
    /// 返回面向界面的简体中文类型标签。
    pub fn label(self) -> &'static str {
        match self {
            Self::LoadedModule => "已加载模块",
            Self::MemoryMapped => "内存映射",
        }
    }
}

/// 单个命中的已加载模块或内存映射占用记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MmapMatch {
    /// 进程 PID
    pub pid: u32,
    /// 进程创建时间（`FILETIME` 64 位整数）
    pub creation_time: u64,
    /// 进程名称
    pub process_name: String,
    /// 进程可执行文件完整路径
    pub exe_path: Option<String>,
    /// 占用类型（已加载模块 / 内存映射）
    pub kind: MmapLockKind,
    /// 命中的目标路径
    pub matched_target: String,
    /// 映射或加载的规范化文件路径
    pub mapped_path: String,
    /// 是否为受保护系统关键进程
    pub is_critical_system: bool,
}

/// 通道 C 扫描统计指标。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MmapScanStats {
    /// 遍历的进程总数
    pub processes_seen: usize,
    /// 成功打开并检查的进程数
    pub processes_inspected: usize,
    /// 因权限或 PPL 受保护无法完整检查的进程数
    pub processes_inaccessible: usize,
    /// 扫描耗时（毫秒）
    pub elapsed_ms: u64,
}

/// 通道 C（已加载模块 + 内存映射文件）完整探测结果。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MmapScanResult {
    /// 命中的占用列表
    pub matches: Vec<MmapMatch>,
    /// 受保护或权限不足无法完整检查的进程列表
    pub inaccessible_processes: Vec<InaccessibleProcess>,
    /// 扫描统计指标
    pub stats: MmapScanStats,
}

/// Windows NT 内核设备路径（如 `\Device\HarddiskVolume3\...`）到 DOS 盘符/UNC 路径的映射器。
#[derive(Debug, Clone, Default)]
pub struct DevicePathMapper {
    /// 已按 `device_prefix` 长度降序排列的 `(device_prefix, dos_prefix)` 列表。
    mappings: Vec<(String, String)>,
}

impl DevicePathMapper {
    /// 基于当前系统 `GetLogicalDriveStringsW` + `QueryDosDeviceW` 构建实时设备映射表。
    pub fn from_system() -> Self {
        let mut pairs = Vec::new();
        for drive_root in enumerate_logical_drive_roots() {
            let dos_drive = drive_root.trim_end_matches('\\').to_owned();
            if dos_drive.is_empty() {
                continue;
            }
            for target in query_dos_device_targets(&dos_drive) {
                if !target.is_empty() && !target.starts_with(r"\??\") {
                    pairs.push((target, dos_drive.clone()));
                }
            }
        }
        Self::from_pairs(pairs)
    }

    /// 使用显式 `(device_prefix, dos_prefix)` 对构造映射表（便于离线单测）。
    pub fn from_pairs(pairs: Vec<(String, String)>) -> Self {
        let mut normalized: Vec<(String, String)> = pairs
            .into_iter()
            .filter_map(|(dev, dos)| {
                let d = dev.trim().trim_end_matches('\\').replace('/', "\\");
                let p = dos.trim().trim_end_matches('\\').replace('/', "\\");
                if d.is_empty() || p.is_empty() {
                    None
                } else {
                    Some((d, p))
                }
            })
            .collect();
        // 按前缀长度降序排序，避免 `\Device\HarddiskVolume1` 误吞 `\Device\HarddiskVolume10`。
        normalized.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
        normalized.dedup();
        Self {
            mappings: normalized,
        }
    }

    /// 将 NT 设备路径（如 `\Device\HarddiskVolume3\Windows\a.dll`、`\Device\Mup\srv\share\a.txt`、
    /// `\??\C:\a.txt`、`\SystemRoot\System32\a.dll`）转换为标准 DOS/UNC 路径。
    pub fn to_dos_path(&self, raw_device_path: &str) -> Option<String> {
        let trimmed = raw_device_path.trim().replace('/', "\\");
        if trimmed.is_empty() {
            return None;
        }

        // 已是盘符绝对路径或 UNC 路径（含逐字前缀）
        let stripped = strip_verbatim_prefix(&trimmed);
        if is_dos_or_unc_path(&stripped) {
            return Some(stripped);
        }

        // 处理 `\??\C:\...` 与 `\??\UNC\...`
        if let Some(rest) = stripped.strip_prefix(r"\??\") {
            if let Some(unc) = rest.strip_prefix(r"UNC\") {
                return Some(format!(r"\\{unc}"));
            }
            if rest.len() >= 2
                && rest.as_bytes()[0].is_ascii_alphabetic()
                && rest.as_bytes()[1] == b':'
            {
                return Some(rest.to_owned());
            }
        }

        // 处理 `\SystemRoot\...`
        if let Some(rest) = strip_prefix_ignore_ascii_case(&stripped, r"\SystemRoot\") {
            return Some(format!(r"{}\{rest}", windows_root_dir_lower()));
        }

        // 匹配 `QueryDosDeviceW` 映射表（严格边界检查）
        for (dev_prefix, dos_prefix) in &self.mappings {
            if let Some(rest) = strip_prefix_ignore_ascii_case(&stripped, dev_prefix) {
                if rest.is_empty() {
                    return Some(format!(r"{dos_prefix}\"));
                }
                if rest.starts_with('\\') {
                    return Some(format!("{dos_prefix}{rest}"));
                }
            }
        }

        // 处理 UNC 映射 `\Device\Mup\server\share\...`
        if let Some(rest) = strip_prefix_ignore_ascii_case(&stripped, r"\Device\Mup\")
            && !rest.is_empty()
        {
            return Some(format!(r"\\{rest}"));
        }

        // 处理 `\Device\LanmanRedirector\;<drive>:<session>\server\share\...`
        if let Some(lanman_rest) =
            strip_prefix_ignore_ascii_case(&stripped, r"\Device\LanmanRedirector\")
        {
            if let Some(after_semi) = lanman_rest.strip_prefix(';')
                && let Some((_, unc_tail)) = after_semi.split_once('\\')
                && !unc_tail.is_empty()
            {
                return Some(format!(r"\\{unc_tail}"));
            }
            if !lanman_rest.is_empty() {
                return Some(format!(r"\\{lanman_rest}"));
            }
        }

        None
    }
}

/// 探测占用指定文件或目录的已加载模块（DLL）与内存映射文件（Section）。
pub fn find_mmap_lockers(
    paths: &[PathBuf],
    skip_pids: &[u32],
) -> Result<MmapScanResult, UnlockError> {
    let start = Instant::now();
    let targets: Vec<MatchTarget> = paths
        .iter()
        .filter_map(|p| MatchTarget::from_path(p))
        .collect();
    if targets.is_empty() {
        return Ok(MmapScanResult::default());
    }

    let mapper = DevicePathMapper::from_system();
    let snapshot_names = snapshot_process_exe_names();
    let self_pid = std::process::id();
    let skip_set: HashSet<u32> = skip_pids
        .iter()
        .copied()
        .chain(std::iter::once(self_pid))
        .collect();

    let mut pids: Vec<u32> = snapshot_names.keys().copied().collect();
    pids.sort_unstable();

    let per_pid_results: Vec<(bool, Option<InaccessibleProcess>, Vec<MmapMatch>)> = pids
        .par_iter()
        .filter(|&&pid| pid != 0 && pid != 4 && !skip_set.contains(&pid))
        .map(|&pid| {
            let fallback_name = snapshot_names
                .get(&pid)
                .cloned()
                .unwrap_or_else(|| format!("PID {pid}"));

            // SAFETY: 请求有限查询与读取虚拟内存权限，句柄由 `OwnedHandle` 自动关闭。
            let open_res =
                unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid) };
            let proc_handle = match open_res.ok().and_then(OwnedHandle::from_raw) {
                Some(h) => h,
                None => {
                    let err = WinError::from_thread();
                    let reason = if err.code() == ERROR_ACCESS_DENIED.to_hresult() {
                        "受保护进程（PPL/权限不足），无法完整检查模块与内存映射".to_owned()
                    } else {
                        format!("无法打开进程进行内存映射检查（{}）", err.message())
                    };
                    return (
                        false,
                        Some(InaccessibleProcess {
                            pid,
                            name: fallback_name,
                            reason,
                        }),
                        Vec::new(),
                    );
                }
            };

            let exe_path = query_process_exe_path(pid);
            let creation_time = query_handle_creation_time(&proc_handle).unwrap_or(0);
            let process_name = exe_path
                .as_deref()
                .and_then(|p| p.rsplit(['\\', '/']).next())
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .unwrap_or_else(|| fallback_name.clone());
            let is_critical_system =
                is_critical_system_process(pid, &process_name, exe_path.as_deref())
                    || (exe_path.is_none()
                        && is_critical_system_process(pid, &fallback_name, None));

            let mut local_matches = Vec::new();

            // 1) 枚举已加载模块（DLL/OCX/IME/EXE）
            let mut seen_loaded_keys: HashSet<String> = HashSet::new();
            for mod_raw_path in enumerate_process_module_paths(&proc_handle, pid) {
                let Some(dos_path) = mapper.to_dos_path(&mod_raw_path) else {
                    continue;
                };
                let Some(norm) = normalize_path(Path::new(&dos_path)).ok() else {
                    continue;
                };
                let norm_key = norm.as_str().to_ascii_lowercase();
                if let Some(target) = find_first_matching_target(&targets, &norm)
                    && seen_loaded_keys.insert(norm_key)
                {
                    local_matches.push(MmapMatch {
                        pid,
                        creation_time,
                        process_name: process_name.clone(),
                        exe_path: exe_path.clone(),
                        kind: MmapLockKind::LoadedModule,
                        matched_target: target.raw_display.clone(),
                        mapped_path: norm.as_str().to_owned(),
                        is_critical_system,
                    });
                }
            }

            // 2) VirtualQueryEx 遍历 MEM_MAPPED / MEM_IMAGE 视图并用 GetMappedFileNameW 转换匹配
            let mut seen_mapped_keys: HashSet<String> = HashSet::new();
            for mapped_raw_path in enumerate_mapped_file_device_paths(&proc_handle) {
                let Some(dos_path) = mapper.to_dos_path(&mapped_raw_path) else {
                    continue;
                };
                let Some(norm) = normalize_path(Path::new(&dos_path)).ok() else {
                    continue;
                };
                let norm_key = norm.as_str().to_ascii_lowercase();
                // 若该路径已在通道 C1 作为 LoadedModule 报告，不重复输出。
                if seen_loaded_keys.contains(&norm_key) {
                    continue;
                }
                if let Some(target) = find_first_matching_target(&targets, &norm)
                    && seen_mapped_keys.insert(norm_key)
                {
                    local_matches.push(MmapMatch {
                        pid,
                        creation_time,
                        process_name: process_name.clone(),
                        exe_path: exe_path.clone(),
                        kind: MmapLockKind::MemoryMapped,
                        matched_target: target.raw_display.clone(),
                        mapped_path: norm.as_str().to_owned(),
                        is_critical_system,
                    });
                }
            }

            (true, None, local_matches)
        })
        .collect();

    let mut result = MmapScanResult::default();
    for (inspected, inacc, matches) in per_pid_results {
        result.stats.processes_seen += 1;
        if inspected {
            result.stats.processes_inspected += 1;
        }
        if let Some(item) = inacc {
            result.stats.processes_inaccessible += 1;
            result.inaccessible_processes.push(item);
        }
        result.matches.extend(matches);
    }

    result.stats.elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(result)
}

fn find_first_matching_target<'a>(
    targets: &'a [MatchTarget],
    candidate: &NormalizedPath,
) -> Option<&'a MatchTarget> {
    targets
        .iter()
        .find(|target| target.matches_candidate(candidate))
}

fn enumerate_process_module_paths(proc_handle: &OwnedHandle, pid: u32) -> Vec<String> {
    let mut modules = vec![HMODULE::default(); 256];
    let mut needed_bytes = 0u32;

    // SAFETY: `proc_handle` 持有 `PROCESS_QUERY_INFORMATION | PROCESS_VM_READ`，`modules` 为有效缓冲区。
    let ok = unsafe {
        EnumProcessModulesEx(
            proc_handle.raw(),
            modules.as_mut_ptr(),
            (modules.len() * size_of::<HMODULE>()) as u32,
            &mut needed_bytes,
            LIST_MODULES_ALL,
        )
    };

    if ok.is_ok() {
        let count_needed = (needed_bytes as usize) / size_of::<HMODULE>();
        if count_needed > modules.len() {
            let capped = count_needed.min(MAX_MODULES_PER_PROCESS);
            modules.resize(capped, HMODULE::default());
            // SAFETY: 扩容后再次查询模块列表。
            if unsafe {
                EnumProcessModulesEx(
                    proc_handle.raw(),
                    modules.as_mut_ptr(),
                    (modules.len() * size_of::<HMODULE>()) as u32,
                    &mut needed_bytes,
                    LIST_MODULES_ALL,
                )
            }
            .is_err()
            {
                return enumerate_modules_via_toolhelp(pid);
            }
        }
        let actual = ((needed_bytes as usize) / size_of::<HMODULE>()).min(modules.len());
        let mut paths = Vec::with_capacity(actual);
        let mut name_buf = vec![0u16; 1024];
        for &hmod in &modules[..actual] {
            if hmod.0.is_null() {
                continue;
            }
            // SAFETY: `hmod` 刚由 `EnumProcessModulesEx` 返回，`name_buf` 可写。
            let len =
                unsafe { GetModuleFileNameExW(Some(proc_handle.raw()), Some(hmod), &mut name_buf) };
            if len > 0 && (len as usize) <= name_buf.len() {
                let s = String::from_utf16_lossy(&name_buf[..len as usize]);
                if !s.is_empty() {
                    paths.push(s);
                }
            }
        }
        return paths;
    }

    enumerate_modules_via_toolhelp(pid)
}

fn enumerate_modules_via_toolhelp(pid: u32) -> Vec<String> {
    // SAFETY: 创建进程模块快照（含 32 位模块视图），交由 `OwnedHandle` 自动关闭。
    let Ok(raw_snap) =
        (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) })
    else {
        return Vec::new();
    };
    let Some(snap) = OwnedHandle::from_raw(raw_snap) else {
        return Vec::new();
    };

    let mut entry = MODULEENTRY32W {
        dwSize: size_of::<MODULEENTRY32W>() as u32,
        ..Default::default()
    };
    // SAFETY: `entry.dwSize` 已正确初始化。
    if unsafe { Module32FirstW(snap.raw(), &raw mut entry) }.is_err() {
        return Vec::new();
    }

    let mut out = Vec::new();
    loop {
        let path = utf16_array_to_string(&entry.szExePath);
        if !path.is_empty() {
            out.push(path);
        }
        // SAFETY: 遍历下一条模块记录。
        if unsafe { Module32NextW(snap.raw(), &raw mut entry) }.is_err() {
            break;
        }
    }
    out
}

fn enumerate_mapped_file_device_paths(proc_handle: &OwnedHandle) -> Vec<String> {
    let mut out = Vec::new();
    let mut addr: usize = 0;
    let mut seen_alloc_bases: HashSet<usize> = HashSet::new();
    let mut name_buf = vec![0u16; 1024];

    loop {
        let mut mbi = MEMORY_BASIC_INFORMATION::default();
        // SAFETY: `proc_handle` 持有 `PROCESS_QUERY_INFORMATION`，`mbi` 为可写栈内存。
        let ret = unsafe {
            VirtualQueryEx(
                proc_handle.raw(),
                Some(addr as *const c_void),
                &mut mbi,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if ret == 0 || mbi.RegionSize == 0 {
            break;
        }

        let is_file_backed =
            mbi.State != MEM_FREE && (mbi.Type == MEM_MAPPED || mbi.Type == MEM_IMAGE);
        if is_file_backed {
            let alloc_key = mbi.AllocationBase as usize;
            let should_query = alloc_key == 0 || seen_alloc_bases.insert(alloc_key);
            if should_query {
                // SAFETY: `mbi.BaseAddress` 为当前进程虚拟地址空间内由 `VirtualQueryEx` 报告的区域基址。
                let mut len = unsafe {
                    GetMappedFileNameW(proc_handle.raw(), mbi.BaseAddress, &mut name_buf)
                };
                if len as usize >= name_buf.len().saturating_sub(1) && name_buf.len() < 4096 {
                    name_buf.resize(4096, 0);
                    // SAFETY: 扩容至 4096 UTF-16 字符后重试获取完整映射设备路径。
                    len = unsafe {
                        GetMappedFileNameW(proc_handle.raw(), mbi.BaseAddress, &mut name_buf)
                    };
                }
                if len > 0 && (len as usize) <= name_buf.len() {
                    let s = String::from_utf16_lossy(&name_buf[..len as usize]);
                    if !s.is_empty() {
                        out.push(s);
                    }
                }
            }
        }

        let Some(next) = (mbi.BaseAddress as usize).checked_add(mbi.RegionSize) else {
            break;
        };
        if next <= addr {
            break;
        }
        addr = next;
    }

    out
}

fn enumerate_logical_drive_roots() -> Vec<String> {
    let mut buf = vec![0u16; 512];
    // SAFETY: `buf` 为有效可写缓冲区。
    let len = unsafe { GetLogicalDriveStringsW(Some(&mut buf)) } as usize;
    if len == 0 {
        return Vec::new();
    }
    if len > buf.len() {
        buf.resize(len + 1, 0);
        // SAFETY: 扩容后的缓冲区足以容纳全部盘符字符串。
        let len2 = unsafe { GetLogicalDriveStringsW(Some(&mut buf)) } as usize;
        if len2 == 0 || len2 > buf.len() {
            return Vec::new();
        }
        return split_multi_sz(&buf[..len2]);
    }
    split_multi_sz(&buf[..len])
}

fn query_dos_device_targets(dos_device: &str) -> Vec<String> {
    let dev_h = HSTRING::from(dos_device);
    let mut buf = vec![0u16; 1024];
    // SAFETY: `dev_h` 为有效以 `\0` 结尾宽字符串，`buf` 为可写缓冲区。
    let len = unsafe { QueryDosDeviceW(PCWSTR(dev_h.as_ptr()), Some(&mut buf)) } as usize;
    if len == 0 || len > buf.len() {
        return Vec::new();
    }
    split_multi_sz(&buf[..len])
}

fn split_multi_sz(slice: &[u16]) -> Vec<String> {
    slice
        .split(|&c| c == 0)
        .filter(|part| !part.is_empty())
        .map(String::from_utf16_lossy)
        .collect()
}

fn is_dos_or_unc_path(s: &str) -> bool {
    let bytes = s.as_bytes();
    (bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\')
        || s.starts_with(r"\\")
}

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        s.get(prefix.len()..)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Child, Command, Stdio};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let unique = format!(
                "{prefix}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos())
            );
            let dir = std::env::temp_dir().join(unique);
            std::fs::create_dir_all(&dir).expect("创建临时测试目录失败");
            Self(dir)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct ChildGuard(Option<Child>);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if let Some(mut child) = self.0.take() {
                if let Ok(None) = child.try_wait() {
                    let _ = child.kill();
                }
                let _ = child.wait();
            }
        }
    }

    /// 构造一个合法的最小 x64 PE32+ DLL（1024 字节：`DllMain` 仅含 `mov eax, 1; ret`），
    /// 可被 Windows `LoadLibraryW` 原生安全加载用于测试模块占用检测。
    #[cfg(target_arch = "x86_64")]
    fn build_minimal_x64_pe_dll_bytes() -> Vec<u8> {
        let mut img = vec![0u8; 0x400];

        // DOS Header (`IMAGE_DOS_HEADER`)
        img[0..2].copy_from_slice(b"MZ");
        img[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes()); // e_lfanew = 0x80

        // NT Signature "PE\0\0"
        img[0x80..0x84].copy_from_slice(b"PE\0\0");

        // COFF File Header (20 bytes at 0x84..0x98)
        img[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // Machine = IMAGE_FILE_MACHINE_AMD64
        img[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections = 1
        img[0x94..0x96].copy_from_slice(&0x00F0u16.to_le_bytes()); // SizeOfOptionalHeader = 240
        img[0x96..0x98].copy_from_slice(&0x2022u16.to_le_bytes()); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE | DLL

        // Optional Header PE32+ (240 bytes at 0x98..0x188)
        let opt = 0x98usize;
        img[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes()); // Magic = PE32+
        img[opt + 2] = 14; // MajorLinkerVersion
        img[opt + 4..opt + 8].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfCode
        img[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // AddressOfEntryPoint = 0x1000
        img[opt + 20..opt + 24].copy_from_slice(&0x1000u32.to_le_bytes()); // BaseOfCode
        img[opt + 24..opt + 32].copy_from_slice(&0x0001_8000_0000_u64.to_le_bytes()); // ImageBase
        img[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
        img[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
        img[opt + 40..opt + 42].copy_from_slice(&6u16.to_le_bytes()); // MajorOperatingSystemVersion
        img[opt + 48..opt + 50].copy_from_slice(&6u16.to_le_bytes()); // MajorSubsystemVersion
        img[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes()); // SizeOfImage
        img[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders
        img[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes()); // Subsystem = WINDOWS_CUI
        img[opt + 70..opt + 72].copy_from_slice(&0x0100u16.to_le_bytes()); // DllCharacteristics = NX_COMPAT (无重定位无需 DYNAMIC_BASE)
        img[opt + 72..opt + 80].copy_from_slice(&0x10_0000u64.to_le_bytes()); // SizeOfStackReserve
        img[opt + 80..opt + 88].copy_from_slice(&0x1000u64.to_le_bytes()); // SizeOfStackCommit
        img[opt + 88..opt + 96].copy_from_slice(&0x10_0000u64.to_le_bytes()); // SizeOfHeapReserve
        img[opt + 96..opt + 104].copy_from_slice(&0x1000u64.to_le_bytes()); // SizeOfHeapCommit
        img[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes = 16

        // Section Header `.text` (40 bytes at 0x188..0x1B0)
        let sec = 0x188usize;
        img[sec..sec + 5].copy_from_slice(b".text");
        img[sec + 8..sec + 12].copy_from_slice(&0x100u32.to_le_bytes()); // VirtualSize
        img[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
        img[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfRawData
        img[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes()); // PointerToRawData
        img[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // CODE | EXECUTE | READ

        // Section `.text` body at file offset 0x200: `mov eax, 1; ret` (DllMain returns TRUE)
        img[0x200..0x206].copy_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]);

        img
    }

    fn spawn_dll_loader_powershell(dll_path: &Path) -> Child {
        use std::os::windows::process::CommandExt;

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let escaped = dll_path.to_string_lossy().replace('\'', "''");
        let script = format!(
            "Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; \
             public static class FuDllLoader {{ \
               [DllImport(\"kernel32.dll\", CharSet=CharSet.Unicode, SetLastError=true)] \
               public static extern IntPtr LoadLibraryW(string lpLibFileName); \
               [DllImport(\"kernel32.dll\", SetLastError=true)] \
               public static extern bool FreeLibrary(IntPtr hModule); \
             }}'; \
             $h = [FuDllLoader]::LoadLibraryW('{escaped}'); \
             if ($h -eq [IntPtr]::Zero) {{ throw ('LoadLibraryW failed: ' + [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()) }}; \
             [Console]::Out.WriteLine('DLL_LOADED'); \
             [Console]::Out.Flush(); \
             [Console]::In.ReadLine() | Out-Null; \
             [FuDllLoader]::FreeLibrary($h) | Out-Null"
        );

        let mut child = Command::new("powershell.exe")
            .args(["-NoProfile", "-Command", &script])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("启动加载 DLL 测试子进程失败");

        let stdout = child.stdout.take().expect("获取 stdout 失败");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).expect("读取 DLL_LOADED 失败");
        if line.trim() != "DLL_LOADED" {
            let mut err_msg = String::new();
            if let Some(mut stderr) = child.stderr.take() {
                use std::io::Read;
                let _ = stderr.read_to_string(&mut err_msg);
            }
            panic!("子进程加载测试 DLL 失败：stdout={line:?}, stderr={err_msg:?}");
        }
        child
    }

    fn spawn_mmap_without_handle_powershell(data_path: &Path) -> Child {
        use std::os::windows::process::CommandExt;

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let escaped = data_path.to_string_lossy().replace('\'', "''");
        // 创建 MemoryMappedFile + ViewAccessor 后立刻 Dispose 原始 FileStream 与 MemoryMappedFile 句柄，
        // 仅保留视图映射（句柄表里完全不可见，但文件被内存视图锁住）。
        let script = format!(
            "$ErrorActionPreference = 'Stop'; \
             Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; \
             public static class FuMapHelper {{ \
               [DllImport(\"kernel32.dll\", CharSet=CharSet.Unicode, SetLastError=true)] \
               public static extern IntPtr CreateFileW(string lpFileName, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile); \
               [DllImport(\"kernel32.dll\", CharSet=CharSet.Unicode, SetLastError=true)] \
               public static extern IntPtr CreateFileMappingW(IntPtr hFile, IntPtr lpFileMappingAttributes, uint flProtect, uint dwMaximumSizeHigh, uint dwMaximumSizeLow, string lpName); \
               [DllImport(\"kernel32.dll\", SetLastError=true)] \
               public static extern IntPtr MapViewOfFile(IntPtr hFileMappingObject, uint dwDesiredAccess, uint dwFileOffsetHigh, uint dwFileOffsetLow, UIntPtr dwNumberOfBytesToMap); \
               [DllImport(\"kernel32.dll\", SetLastError=true)] \
               public static extern bool UnmapViewOfFile(IntPtr lpBaseAddress); \
               [DllImport(\"kernel32.dll\", SetLastError=true)] \
               public static extern bool CloseHandle(IntPtr hObject); \
             }}'; \
             $hf = [FuMapHelper]::CreateFileW('{escaped}', [uint32]2147483648, 1, [IntPtr]::Zero, 3, 0x80, [IntPtr]::Zero); \
             if ($hf -eq [IntPtr](-1) -or $hf -eq [IntPtr]::Zero) {{ throw 'CreateFileW failed' }}; \
             $hm = [FuMapHelper]::CreateFileMappingW($hf, [IntPtr]::Zero, 0x02, 0, 0, $null); \
             if ($hm -eq [IntPtr]::Zero) {{ throw 'CreateFileMappingW failed' }}; \
             $view = [FuMapHelper]::MapViewOfFile($hm, 0x04, 0, 0, [UIntPtr]::Zero); \
             if ($view -eq [IntPtr]::Zero) {{ throw 'MapViewOfFile failed' }}; \
             [FuMapHelper]::CloseHandle($hm) | Out-Null; \
             [FuMapHelper]::CloseHandle($hf) | Out-Null; \
             [Console]::Out.WriteLine('MAPPED_ONLY'); \
             [Console]::Out.Flush(); \
             [Console]::In.ReadLine() | Out-Null; \
             [FuMapHelper]::UnmapViewOfFile($view) | Out-Null"
        );

        let mut child = Command::new("powershell.exe")
            .args(["-NoProfile", "-Command", &script])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("启动内存映射测试子进程失败");

        let stdout = child.stdout.take().expect("获取 stdout 失败");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).expect("读取 MAPPED_ONLY 失败");
        assert_eq!(line.trim(), "MAPPED_ONLY", "未收到 MAPPED_ONLY：{line:?}");
        child
    }

    #[test]
    fn device_path_to_dos_path_handles_volume_prefix_boundary_and_unc() {
        let mapper = DevicePathMapper::from_pairs(vec![
            (r"\Device\HarddiskVolume1".to_owned(), "C:".to_owned()),
            (r"\Device\HarddiskVolume10".to_owned(), "D:".to_owned()),
            (r"\Device\HarddiskVolume3".to_owned(), "E:".to_owned()),
        ]);

        assert_eq!(
            mapper
                .to_dos_path(r"\device\harddiskvolume1\Windows\Fonts\a.ttf")
                .as_deref(),
            Some(r"C:\Windows\Fonts\a.ttf")
        );
        // 严格边界：HarddiskVolume10 不能被 HarddiskVolume1 误吞
        assert_eq!(
            mapper
                .to_dos_path(r"\Device\HarddiskVolume10\Games\mod.dll")
                .as_deref(),
            Some(r"D:\Games\mod.dll")
        );
        // 卷根本身
        assert_eq!(
            mapper.to_dos_path(r"\Device\HarddiskVolume3").as_deref(),
            Some(r"E:\")
        );
        // UNC MUP 与 LanmanRedirector
        assert_eq!(
            mapper
                .to_dos_path(r"\Device\Mup\fileserver\share\app.dll")
                .as_deref(),
            Some(r"\\fileserver\share\app.dll")
        );
        assert_eq!(
            mapper
                .to_dos_path(r"\Device\LanmanRedirector\;Z:00000001\nas\docs\data.bin")
                .as_deref(),
            Some(r"\\nas\docs\data.bin")
        );
        // \??\ 路径
        assert_eq!(
            mapper.to_dos_path(r"\??\C:\Temp\a.dll").as_deref(),
            Some(r"C:\Temp\a.dll")
        );
        // 未映射的未知设备返回 None
        assert_eq!(
            mapper.to_dos_path(r"\Device\HarddiskVolume99\foo.dll"),
            None
        );
    }

    #[test]
    fn system_device_mapper_resolves_current_system_drive() {
        let mapper = DevicePathMapper::from_system();
        assert!(!mapper.mappings.is_empty(), "系统盘符设备映射表不应为空");
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn stability_3_detects_loaded_temp_dll_and_memory_mapped_file_in_child_process() {
        let dir = TempDirGuard::new("fu_p3_2_s3");
        let dll_path = dir.0.join("fu_tiny_probe.dll");
        std::fs::write(&dll_path, build_minimal_x64_pe_dll_bytes()).unwrap();

        // 1) LoadLibraryW 加载临时目录下的极小合法 PE DLL
        let mut dll_child = ChildGuard(Some(spawn_dll_loader_powershell(&dll_path)));
        let dll_pid = dll_child.0.as_ref().unwrap().id();

        let scan_dll = find_mmap_lockers(std::slice::from_ref(&dll_path), &[])
            .expect("检测已加载模块占用失败");
        let dll_match = scan_dll
            .matches
            .iter()
            .find(|m| m.pid == dll_pid && m.kind == MmapLockKind::LoadedModule)
            .expect("应准确检出子进程 LoadLibraryW 加载的临时目录 DLL");
        eprintln!(
            "[P3-2 稳定性3a] DLL 模块占用检测：pid={}, name={}, path={}, stats={:?}",
            dll_match.pid, dll_match.process_name, dll_match.mapped_path, scan_dll.stats
        );
        assert!(!dll_match.is_critical_system);

        // 也验证按目录前缀能检出同一 DLL
        let scan_dir = find_mmap_lockers(std::slice::from_ref(&dir.0), &[]).unwrap();
        assert!(scan_dir.matches.iter().any(|m| m.pid == dll_pid));

        if let Some(child) = dll_child.0.as_mut()
            && let Some(mut stdin) = child.stdin.take()
        {
            let _ = writeln!(stdin);
        }
        if let Some(mut child) = dll_child.0.take() {
            let _ = child.wait();
        }

        // 2) CreateFileMappingW + MapViewOfFile 并立即关闭文件句柄 → VirtualQueryEx + GetMappedFileNameW 检出 MemoryMapped
        let map_file = dir.0.join("mapped_font_like.dat");
        std::fs::write(&map_file, vec![0x41u8; 4096]).unwrap();
        let mut map_child = ChildGuard(Some(spawn_mmap_without_handle_powershell(&map_file)));
        let map_pid = map_child.0.as_ref().unwrap().id();

        let scan_map =
            find_mmap_lockers(std::slice::from_ref(&map_file), &[]).expect("检测内存映射占用失败");
        let map_match = scan_map
            .matches
            .iter()
            .find(|m| m.pid == map_pid && m.kind == MmapLockKind::MemoryMapped)
            .expect("即使文件句柄已关闭，VirtualQueryEx + GetMappedFileNameW 也应检出内存映射占用");
        eprintln!(
            "[P3-2 稳定性3b] 隐形内存映射占用检测：pid={}, kind={:?}, mapped_path={}",
            map_match.pid, map_match.kind, map_match.mapped_path
        );

        if let Some(child) = map_child.0.as_mut()
            && let Some(mut stdin) = child.stdin.take()
        {
            let _ = writeln!(stdin);
        }
        if let Some(mut child) = map_child.0.take() {
            let _ = child.wait();
        }
    }

    #[test]
    fn to_dos_path_and_prefix_strip_never_panic_on_non_ascii_utf8_boundaries() {
        let mapper = DevicePathMapper::from_pairs(vec![(
            r"\Device\HarddiskVolume3".to_owned(),
            "C:".to_owned(),
        )]);

        // 多字节中文字符跨越字节索引 12（原 `\SystemRoot\` / `\Device\Mup\` 切片边界）以及 dev_prefix 长度
        assert_eq!(
            strip_prefix_ignore_ascii_case(r"\爱爱爱爱爱\test.dll", r"\SystemRoot\"),
            None
        );
        assert_eq!(mapper.to_dos_path(r"\爱爱爱爱爱\test.dll"), None);
        assert_eq!(
            mapper.to_dos_path(r"\Device\HarddiskVolume爱中文\a.dll"),
            None
        );
        assert_eq!(
            mapper
                .to_dos_path(r"\Device\HarddiskVolume3\爱中文\a.dll")
                .as_deref(),
            Some(r"C:\爱中文\a.dll")
        );
        assert_eq!(
            mapper
                .to_dos_path(r"\Device\Mup\爱奇艺\共享\a.dll")
                .as_deref(),
            Some(r"\\爱奇艺\共享\a.dll")
        );
    }
}
