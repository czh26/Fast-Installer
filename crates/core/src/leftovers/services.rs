//! Windows 服务与驱动残留扫描及安全停止/删除/还原模块。
//!
//! - 只读扫描：通过 `EnumServicesStatusExW` + `QueryServiceConfigW`（含 `SERVICE_CONFIG_DESCRIPTION`）
//!   枚举本机服务与驱动，解析 `ImagePath`（双引号、尾部参数、`\SystemRoot\`、`\\??\\` / `\??\`、
//!   以及 `svchost.exe -k ...` 的 `Parameters\ServiceDll`），命中独占安装目录时产出候选；
//! - 严格标识内核/文件系统驱动服务（`Type == 1 || Type == 2`）；
//! - 事务操作：删除前完整备份 `HKLM\SYSTEM\CurrentControlSet\Services\<name>` 注册表键树 →
//!   `ControlService(SERVICE_CONTROL_STOP)` 并等待停止 → `DeleteService`（支持提权 Worker）；
//! - 还原：从备份恢复服务注册表键并提示需要重启系统后生效。

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_DEPENDENT_SERVICES_RUNNING, ERROR_INSUFFICIENT_BUFFER,
    ERROR_INVALID_SERVICE_CONTROL, ERROR_MORE_DATA, ERROR_SERVICE_DOES_NOT_EXIST,
    ERROR_SERVICE_MARKED_FOR_DELETE, ERROR_SERVICE_NOT_ACTIVE,
};
use windows::Win32::Storage::FileSystem::DELETE;
use windows::Win32::System::Services::{
    CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
    ENUM_SERVICE_STATUS_PROCESSW, ENUM_SERVICE_TYPE, EnumServicesStatusExW, OpenSCManagerW,
    OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfig2W, QueryServiceConfigW,
    QueryServiceStatusEx, SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_CONNECT,
    SC_MANAGER_CREATE_SERVICE, SC_MANAGER_ENUMERATE_SERVICE, SC_STATUS_PROCESS_INFO,
    SERVICE_ALL_ACCESS, SERVICE_CONFIG_DESCRIPTION, SERVICE_CONTROL_STOP, SERVICE_DESCRIPTIONW,
    SERVICE_DRIVER, SERVICE_ERROR, SERVICE_ERROR_NORMAL, SERVICE_FILE_SYSTEM_DRIVER,
    SERVICE_KERNEL_DRIVER, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_START_TYPE,
    SERVICE_STATE_ALL, SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOPPED,
    SERVICE_WIN32,
};
use windows::core::{HSTRING, PCWSTR, PWSTR};
use windows_registry::{Key, LOCAL_MACHINE};

use crate::ipc::client::ElevatedClient;
use crate::ipc::protocol::{Request, Response, UserContext};
use crate::model::{Evidence, InstalledApp, LeftoverItem, LeftoverKind, LeftoverLocation};
use crate::quarantine::QuarantineError;
use crate::quarantine::reg_hive::{
    RegBackupArtifact, backup_service_registry_key, is_current_process_elevated,
    restore_service_registry_key,
};
use crate::quarantine::tx::ConflictPolicy;
use crate::uninstall::expand_env;

use super::{
    MatchTerms, ScanContext, is_path_equal_or_under, is_unsafe_substring_anchor,
    make_leftover_item, normalize_path_buf,
};

/// 停止服务等待上限（15 秒）。
pub const DEFAULT_SERVICE_STOP_TIMEOUT_MS: u64 = 15_000;

/// 单次服务扫描产出。
#[derive(Debug, Default)]
pub(crate) struct ServiceScanOutput {
    pub items: Vec<LeftoverItem>,
    pub skipped_reasons: Vec<String>,
}

/// 服务 `ImagePath` 解析结果（纯数据结构，便于单测）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedServiceImage {
    /// 原始未处理的 `ImagePath` 字符串。
    pub raw: String,
    /// 剥离前缀/引号/参数并规范化后的可执行文件或驱动文件路径。
    pub executable_path: PathBuf,
    /// 剥离可执行文件后的命令行参数部分。
    pub arguments: String,
    /// 主程序是否为 `svchost.exe`。
    pub is_svchost: bool,
    /// 若为 `svchost.exe -k <group>`，记录其 `-k` 后的服务组名。
    pub svchost_group: Option<String>,
}

/// 隔离区中保存的服务备份快照（`.svc.json`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceBackupSnapshot {
    /// 服务内部名。
    pub service_name: String,
    /// 服务显示名。
    pub display_name: String,
    /// 服务类型码。
    pub service_type: u32,
    /// 是否为内核/文件系统驱动。
    pub is_driver: bool,
    /// 原二进制路径。
    pub binary_path: String,
    /// 原启动类型（`SERVICE_AUTO_START` / `SERVICE_DEMAND_START` 等，供 `CreateServiceW` 实时重建 SCM 条目）。
    #[serde(default)]
    pub start_type: Option<u32>,
    /// 原错误控制级别（`SERVICE_ERROR_NORMAL` 等）。
    #[serde(default)]
    pub error_control: Option<u32>,
    /// 关联的 `HKLM\SYSTEM\CurrentControlSet\Services\<name>` 注册表备份索引。
    pub reg_backup: RegBackupArtifact,
}

/// RAII 包装 Win32 `SC_HANDLE`，析构时自动 `CloseServiceHandle`。
pub(crate) struct ScHandleGuard(SC_HANDLE);

impl ScHandleGuard {
    pub(crate) fn from_handle(h: SC_HANDLE) -> Option<Self> {
        if h.is_invalid() || h.0.is_null() {
            None
        } else {
            Some(Self(h))
        }
    }

    pub(crate) fn raw(&self) -> SC_HANDLE {
        self.0
    }
}

impl Drop for ScHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            // SAFETY: `self.0` 为有效且尚未关闭的服务管理句柄。
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}

/// 判断服务类型码是否为内核驱动或文件系统驱动（`Type == 1 || Type == 2` 或低位驱动标志）。
pub fn is_driver_service_type(service_type: u32) -> bool {
    let driver_bits = SERVICE_KERNEL_DRIVER.0 | SERVICE_FILE_SYSTEM_DRIVER.0;
    (service_type & driver_bits) != 0 && (service_type & SERVICE_WIN32.0) == 0
}

/// 解析服务 `ImagePath` 纯函数：
/// - 处理双引号与尾部参数（如 `"C:\Program Files\App\svc.exe" --arg`）；
/// - 处理无引号带空格路径与参数（按 `.exe`/`.sys`/`.dll`/`.bat`/`.cmd` 边界拆分）；
/// - 处理 `\??\`、`\\??\\`、`\??\UNC\` 对象命名空间前缀；
/// - 处理 `\SystemRoot\` / `SystemRoot\` 与相对 `System32\...` 路径；
/// - 展开 `%SystemRoot%` / `%ProgramFiles%` 等环境变量；
/// - 识别 `svchost.exe -k <GroupName>`。
pub fn parse_service_image_path(raw: &str, system_root: &Path) -> Option<ParsedServiceImage> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let (raw_exe, raw_args) = split_service_command(trimmed);
    let expanded_exe = expand_env(raw_exe.trim());
    let cleaned_exe = normalize_service_binary_str(&expanded_exe, system_root)?;
    let executable_path = normalize_path_buf(Path::new(&cleaned_exe));

    let is_svchost = executable_path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("svchost.exe"));
    let svchost_group = if is_svchost {
        extract_svchost_group(&raw_args)
    } else {
        None
    };

    Some(ParsedServiceImage {
        raw: raw.to_owned(),
        executable_path,
        arguments: raw_args,
        is_svchost,
        svchost_group,
    })
}

/// 按服务命令特征拆分为 `(可执行路径, 尾部参数)`（支持 `.exe` / `.sys` / `.dll`）。
fn split_service_command(cmd: &str) -> (String, String) {
    let trimmed = cmd.trim();
    if let Some(rest) = trimmed.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return (rest[..end].to_owned(), rest[end + 1..].trim().to_owned());
        }
        return (rest.to_owned(), String::new());
    }

    let lower = trimmed.to_ascii_lowercase();
    let mut best_end: Option<usize> = None;
    for ext in [".exe", ".sys", ".dll", ".bat", ".cmd"] {
        let mut search_from = 0usize;
        while let Some(pos) = lower[search_from..].find(ext) {
            let end = search_from + pos + ext.len();
            if end == trimmed.len() || trimmed[end..].starts_with(char::is_whitespace) {
                best_end = Some(best_end.map_or(end, |prev| prev.min(end)));
                break;
            }
            search_from = end;
        }
    }
    if let Some(end) = best_end {
        return (trimmed[..end].to_owned(), trimmed[end..].trim().to_owned());
    }

    match trimmed.split_once(char::is_whitespace) {
        Some((exe, args)) => (exe.to_owned(), args.trim().to_owned()),
        None => (trimmed.to_owned(), String::new()),
    }
}

fn normalize_service_binary_str(raw: &str, system_root: &Path) -> Option<String> {
    let mut s = raw.trim().trim_matches('"').trim().replace('/', "\\");
    if s.is_empty() {
        return None;
    }

    // 处理 `\??\`、`\\??\\` 及 `\??\UNC\` 内核对象前缀
    for prefix in [r"\\??\\UNC\", r"\??\UNC\"] {
        if let Some(rest) = strip_prefix_ci(&s, prefix) {
            s = format!(r"\\{rest}");
            break;
        }
    }
    for prefix in [r"\\??\\", r"\??\"] {
        if let Some(rest) = strip_prefix_ci(&s, prefix) {
            s = rest.trim_start_matches('\\').to_owned();
            break;
        }
    }

    // 处理 `\SystemRoot\` / `SystemRoot\`
    let sys_root_str = system_root.to_string_lossy();
    let sys_root_clean = sys_root_str.trim_end_matches('\\');
    for prefix in [r"\SystemRoot\", r"SystemRoot\"] {
        if let Some(rest) = strip_prefix_ci(&s, prefix) {
            s = format!(r"{sys_root_clean}\{}", rest.trim_start_matches('\\'));
            break;
        }
    }

    // 若为驱动/系统常见相对路径（如 `system32\drivers\foo.sys` 或 `SysWOW64\...`）
    if !looks_absolute_win_path(&s) && !s.starts_with(r"\\") {
        let lower = s.to_ascii_lowercase();
        if lower.starts_with(r"system32\")
            || lower.starts_with(r"syswow64\")
            || lower.starts_with(r"system\")
        {
            s = format!(r"{sys_root_clean}\{s}");
        } else if lower.starts_with(r"drivers\") {
            s = format!(r"{sys_root_clean}\System32\{s}");
        }
    }

    if s.is_empty() { None } else { Some(s) }
}

fn extract_svchost_group(args: &str) -> Option<String> {
    let tokens: Vec<&str> = args.split_whitespace().collect();
    for pair in tokens.windows(2) {
        if pair[0].eq_ignore_ascii_case("-k") || pair[0].eq_ignore_ascii_case("/k") {
            let group = pair[1].trim_matches('"').trim();
            if !group.is_empty() {
                return Some(group.to_owned());
            }
        }
    }
    None
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() < prefix.len() {
        return None;
    }
    let head = s.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn looks_absolute_win_path(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
}

/// 从已打开的 `Parameters` 注册表键中读取并解析 `ServiceDll` 路径（便于单元测试注入测试键）。
pub fn resolve_svchost_service_dll_in_key(params_key: &Key, system_root: &Path) -> Option<PathBuf> {
    let raw_dll = params_key.get_string("ServiceDll").ok()?;
    let parsed = parse_service_image_path(&raw_dll, system_root)?;
    Some(parsed.executable_path)
}

pub(crate) fn resolve_svchost_service_dll(
    service_name: &str,
    system_root: &Path,
) -> Option<PathBuf> {
    let sub = format!(r"SYSTEM\CurrentControlSet\Services\{service_name}\Parameters");
    let key = LOCAL_MACHINE.options().read().open(&sub).ok()?;
    resolve_svchost_service_dll_in_key(&key, system_root)
}

/// 只读扫描所有指向目标软件独占安装目录的 Windows 服务与内核/文件系统驱动。
pub(crate) fn scan_services(
    _app: &InstalledApp,
    terms: &MatchTerms,
    ctx: &ScanContext,
) -> ServiceScanOutput {
    let mut output = ServiceScanOutput::default();
    if !ctx.scan_system_objects {
        return output;
    }

    let Some(ref install_dir) = terms.normalized_install_location else {
        return output;
    };
    if is_unsafe_substring_anchor(install_dir) {
        return output;
    }

    let system_root = default_system_root();

    // SAFETY: 仅请求只读枚举权限 `SC_MANAGER_ENUMERATE_SERVICE`，不修改 SCM 状态。
    let raw_scm =
        unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ENUMERATE_SERVICE) };
    let scm = match raw_scm {
        Ok(h) => match ScHandleGuard::from_handle(h) {
            Some(g) => g,
            None => {
                output
                    .skipped_reasons
                    .push("打开服务控制管理器返回无效句柄".to_owned());
                return output;
            }
        },
        Err(err) => {
            output
                .skipped_reasons
                .push(format!("无法枚举系统服务：{err}"));
            return output;
        }
    };

    let services = match enum_all_services(scm.raw()) {
        Ok(list) => list,
        Err(msg) => {
            output.skipped_reasons.push(msg);
            return output;
        }
    };

    for svc_entry in services {
        let svc_h = HSTRING::from(svc_entry.service_name.as_str());
        // SAFETY: 请求 `SERVICE_QUERY_CONFIG` 只读查询服务配置，返回句柄由 `ScHandleGuard` 自动释放。
        let Ok(raw_svc) = (unsafe { OpenServiceW(scm.raw(), &svc_h, SERVICE_QUERY_CONFIG) }) else {
            continue;
        };
        let Some(svc_guard) = ScHandleGuard::from_handle(raw_svc) else {
            continue;
        };

        let Some((cfg_type, _start_type, _error_control, raw_binary_path, cfg_display_name)) =
            query_service_config_readonly(svc_guard.raw())
        else {
            continue;
        };

        let Some(parsed) = parse_service_image_path(&raw_binary_path, &system_root) else {
            continue;
        };

        let effective_type = if cfg_type != 0 {
            cfg_type
        } else {
            svc_entry.service_type
        };
        let is_driver = is_driver_service_type(effective_type);
        let display_name = if !cfg_display_name.trim().is_empty() {
            cfg_display_name
        } else {
            svc_entry.display_name
        };

        // 主 ImagePath 指向目标安装目录
        if is_path_equal_or_under(&parsed.executable_path, install_dir) {
            let bin_str = parsed.executable_path.display().to_string();
            let _description = query_service_description_readonly(svc_guard.raw());
            output.items.push(make_leftover_item(
                LeftoverKind::Service,
                LeftoverLocation::Service {
                    name: svc_entry.service_name.clone(),
                    display_name,
                    service_type: effective_type,
                    is_driver,
                    binary_path: bin_str.clone(),
                },
                0,
                vec![Evidence::ServiceBinaryInInstallDir {
                    service_name: svc_entry.service_name,
                    binary_path: bin_str,
                    is_driver,
                }],
            ));
            continue;
        }

        // 若为 svchost.exe -k ... 共享进程服务，继续解析其 Parameters\ServiceDll
        if parsed.is_svchost
            && let Some(dll_path) =
                resolve_svchost_service_dll(&svc_entry.service_name, &system_root)
            && is_path_equal_or_under(&dll_path, install_dir)
        {
            let dll_str = dll_path.display().to_string();
            output.items.push(make_leftover_item(
                LeftoverKind::Service,
                LeftoverLocation::Service {
                    name: svc_entry.service_name.clone(),
                    display_name,
                    service_type: effective_type,
                    is_driver,
                    binary_path: dll_str.clone(),
                },
                0,
                vec![Evidence::ServiceDllInInstallDir {
                    service_name: svc_entry.service_name,
                    dll_path: dll_str,
                }],
            ));
        }
    }

    output
}

#[derive(Debug)]
pub(crate) struct EnumeratedService {
    pub(crate) service_name: String,
    pub(crate) display_name: String,
    pub(crate) service_type: u32,
}

pub(crate) fn enum_all_services(scm: SC_HANDLE) -> Result<Vec<EnumeratedService>, String> {
    let mut bytes_needed = 0u32;
    let mut count = 0u32;
    let mut resume = 0u32;
    let wanted_types = ENUM_SERVICE_TYPE(SERVICE_WIN32.0 | SERVICE_DRIVER.0);

    // SAFETY: 首次传入空缓冲仅查询所需字节数。
    let first = unsafe {
        EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            wanted_types,
            SERVICE_STATE_ALL,
            None,
            &mut bytes_needed,
            &mut count,
            Some(&mut resume),
            PCWSTR::null(),
        )
    };
    if let Err(err) = first {
        let code = err.code().0 as u32 & 0xFFFF;
        if code != ERROR_MORE_DATA.0 && code != ERROR_INSUFFICIENT_BUFFER.0 {
            return Err(format!("EnumServicesStatusExW 查询大小失败：{err}"));
        }
    }
    if bytes_needed == 0 {
        return Ok(Vec::new());
    }

    // 额外留出 4 KiB 裕量防止枚举期间新增服务触发二次截断，并用 u64 对齐数组存储。
    let cap_bytes = (bytes_needed as usize) + 4096;
    let mut aligned_buf = vec![0u64; cap_bytes.div_ceil(std::mem::size_of::<u64>())];
    // SAFETY: `aligned_buf` 为连续可写缓冲区，`u8` 切片长度未超出已分配字节容量。
    let byte_slice = unsafe {
        std::slice::from_raw_parts_mut(
            aligned_buf.as_mut_ptr().cast::<u8>(),
            aligned_buf.len() * std::mem::size_of::<u64>(),
        )
    };

    resume = 0;
    count = 0;
    // SAFETY: `byte_slice` 满足 `ENUM_SERVICE_STATUS_PROCESSW` 对齐与长度要求。
    unsafe {
        EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            wanted_types,
            SERVICE_STATE_ALL,
            Some(byte_slice),
            &mut bytes_needed,
            &mut count,
            Some(&mut resume),
            PCWSTR::null(),
        )
    }
    .map_err(|e| format!("EnumServicesStatusExW 枚举服务失败：{e}"))?;

    // SAFETY: `EnumServicesStatusExW` 成功写入 `count` 个 `ENUM_SERVICE_STATUS_PROCESSW` 元素在 `aligned_buf` 头部。
    let entries = unsafe {
        std::slice::from_raw_parts(
            aligned_buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(),
            count as usize,
        )
    };

    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let name = pwstr_to_string(entry.lpServiceName);
        if name.trim().is_empty() {
            continue;
        }
        let disp = pwstr_to_string(entry.lpDisplayName);
        out.push(EnumeratedService {
            service_name: name,
            display_name: disp,
            service_type: entry.ServiceStatusProcess.dwServiceType.0,
        });
    }
    Ok(out)
}

fn query_service_config_readonly(svc: SC_HANDLE) -> Option<(u32, u32, u32, String, String)> {
    let mut bytes_needed = 0u32;
    // SAFETY: 首次传入 `None` 与 `0` 仅探测所需字节长度。
    let first = unsafe { QueryServiceConfigW(svc, None, 0, &mut bytes_needed) };
    if let Err(err) = first {
        let code = err.code().0 as u32 & 0xFFFF;
        if code != ERROR_INSUFFICIENT_BUFFER.0 {
            return None;
        }
    }
    if bytes_needed < std::mem::size_of::<QUERY_SERVICE_CONFIGW>() as u32 {
        return None;
    }

    let words = (bytes_needed as usize).div_ceil(std::mem::size_of::<u64>());
    let mut buf = vec![0u64; words];
    let cfg_ptr = buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
    // SAFETY: `buf` 按 `u64` 对齐且长度至少为 `bytes_needed`。
    unsafe { QueryServiceConfigW(svc, Some(cfg_ptr), bytes_needed, &mut bytes_needed) }.ok()?;

    // SAFETY: `QueryServiceConfigW` 成功填充了 `QUERY_SERVICE_CONFIGW` 及尾部字符串池。
    let cfg = unsafe { &*cfg_ptr };
    let service_type = cfg.dwServiceType.0;
    let start_type = cfg.dwStartType.0;
    let error_control = cfg.dwErrorControl.0;
    let binary_path = pwstr_to_string(cfg.lpBinaryPathName);
    let display_name = pwstr_to_string(cfg.lpDisplayName);
    Some((
        service_type,
        start_type,
        error_control,
        binary_path,
        display_name,
    ))
}

/// 实时只读查询单个服务的 `(dwStartType, dwErrorControl)`，用于安全引擎阻断 Boot/System/Severe/Critical 驱动服务。
pub(crate) fn query_service_boot_risk(service_name: &str) -> Option<(u32, u32)> {
    let clean = service_name.trim();
    if clean.is_empty() {
        return None;
    }
    // SAFETY: 仅请求只读连接权限。
    let raw_scm =
        unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }.ok()?;
    let scm = ScHandleGuard::from_handle(raw_scm)?;
    let svc_h = HSTRING::from(clean);
    // SAFETY: 仅请求只读配置查询权限。
    let raw_svc = unsafe { OpenServiceW(scm.raw(), &svc_h, SERVICE_QUERY_CONFIG) }.ok()?;
    let svc = ScHandleGuard::from_handle(raw_svc)?;
    let (_, start_type, error_control, _, _) = query_service_config_readonly(svc.raw())?;
    Some((start_type, error_control))
}

/// 收集注册表 `HKLM\SYSTEM\CurrentControlSet\Control\Class\*` 下所有注册为 `UpperFilters` / `LowerFilters` 的驱动名（全小写）。
pub(crate) fn collect_pnp_class_filter_drivers() -> HashSet<String> {
    let mut filters = HashSet::new();
    let Ok(class_root) = LOCAL_MACHINE
        .options()
        .read()
        .open(r"SYSTEM\CurrentControlSet\Control\Class")
    else {
        return filters;
    };
    let Ok(subkeys) = class_root.keys() else {
        return filters;
    };
    for sub in subkeys.take(1024) {
        let Ok(sub_key) = class_root.options().read().open(&sub) else {
            continue;
        };
        for val_name in ["UpperFilters", "LowerFilters"] {
            for drv in read_multi_sz_strings(&sub_key, val_name) {
                let lower = drv.trim().to_ascii_lowercase();
                if !lower.is_empty() {
                    filters.insert(lower);
                }
            }
        }
    }
    filters
}

fn read_multi_sz_strings(key: &Key, value_name: &str) -> Vec<String> {
    let Ok(val) = key.get_value(value_name) else {
        return Vec::new();
    };
    let raw = val.to_vec();
    if raw.len() < 2 {
        return Vec::new();
    }
    let (chunks, _) = raw.as_chunks::<2>();
    let units: Vec<u16> = chunks.iter().map(|c| u16::from_le_bytes(*c)).collect();
    let mut out = Vec::new();
    for slice in units.split(|&u| u == 0) {
        if !slice.is_empty() {
            let s = String::from_utf16_lossy(slice).trim().to_owned();
            if !s.is_empty() {
                out.push(s);
            }
        }
    }
    out
}

/// 收集当前 SCM 中全部已注册内核/文件系统驱动服务（`Type == 1 || Type == 2`）的 `.sys` 规范化路径（小写）-> 服务名映射，
/// 防止安全引擎放行删除仍被活动驱动服务引用的 `.sys` 文件或所在目录。
pub(crate) fn collect_all_registered_driver_binaries() -> HashMap<String, String> {
    let mut out = HashMap::new();
    let system_root = default_system_root();

    // SAFETY: 仅请求只读枚举权限 `SC_MANAGER_ENUMERATE_SERVICE`。
    let Ok(raw_scm) =
        (unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ENUMERATE_SERVICE) })
    else {
        return out;
    };
    let Some(scm) = ScHandleGuard::from_handle(raw_scm) else {
        return out;
    };
    let Ok(services) = enum_all_services(scm.raw()) else {
        return out;
    };

    for svc_entry in services {
        if !is_driver_service_type(svc_entry.service_type) {
            continue;
        }
        let svc_h = HSTRING::from(svc_entry.service_name.as_str());
        // SAFETY: 仅请求只读配置查询权限。
        let Ok(raw_svc) = (unsafe { OpenServiceW(scm.raw(), &svc_h, SERVICE_QUERY_CONFIG) }) else {
            continue;
        };
        let Some(svc_guard) = ScHandleGuard::from_handle(raw_svc) else {
            continue;
        };
        let Some((cfg_type, _, _, raw_binary_path, _)) =
            query_service_config_readonly(svc_guard.raw())
        else {
            continue;
        };
        let effective_type = if cfg_type != 0 {
            cfg_type
        } else {
            svc_entry.service_type
        };
        if !is_driver_service_type(effective_type) {
            continue;
        }
        if let Some(parsed) = parse_service_image_path(&raw_binary_path, &system_root) {
            let norm_lc = parsed
                .executable_path
                .to_string_lossy()
                .trim_end_matches('\\')
                .to_ascii_lowercase();
            if !norm_lc.is_empty() {
                out.entry(norm_lc).or_insert(svc_entry.service_name);
            }
        }
    }

    out
}

fn query_service_description_readonly(svc: SC_HANDLE) -> String {
    let mut needed = 0u32;
    // SAFETY: 探测服务描述结构所需缓冲区字节数。
    let first = unsafe { QueryServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, None, &mut needed) };
    if let Err(err) = first {
        let code = err.code().0 as u32 & 0xFFFF;
        if code != ERROR_INSUFFICIENT_BUFFER.0 {
            return String::new();
        }
    }
    if needed < std::mem::size_of::<SERVICE_DESCRIPTIONW>() as u32 {
        return String::new();
    }

    let words = (needed as usize).div_ceil(std::mem::size_of::<u64>());
    let mut buf = vec![0u64; words];
    // SAFETY: `buf` 为连续可写堆内存。
    let byte_slice = unsafe {
        std::slice::from_raw_parts_mut(
            buf.as_mut_ptr().cast::<u8>(),
            buf.len() * std::mem::size_of::<u64>(),
        )
    };
    // SAFETY: `byte_slice` 大小与对齐满足 `SERVICE_DESCRIPTIONW` 要求。
    if unsafe {
        QueryServiceConfig2W(
            svc,
            SERVICE_CONFIG_DESCRIPTION,
            Some(byte_slice),
            &mut needed,
        )
    }
    .is_err()
    {
        return String::new();
    }
    // SAFETY: `QueryServiceConfig2W` 成功返回有效 `SERVICE_DESCRIPTIONW`。
    let desc = unsafe { &*(buf.as_ptr().cast::<SERVICE_DESCRIPTIONW>()) };
    pwstr_to_string(desc.lpDescription)
}

pub(crate) fn pwstr_to_string(p: PWSTR) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: Windows 服务配置返回以 `\0` 结尾的有效 UTF-16 指针（位于调用方缓冲区内）。
    unsafe { p.to_string() }.unwrap_or_default()
}

pub(crate) fn default_system_root() -> PathBuf {
    std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("windir"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

/// 备份服务注册表键、停止服务并删除服务（本地有权限时直接执行，否则经由 [`ElevatedClient`]）。
#[allow(clippy::too_many_arguments)]
pub(crate) fn backup_and_delete_service(
    user_ctx: &UserContext,
    name: &str,
    display_name: &str,
    service_type: u32,
    is_driver: bool,
    binary_path: &str,
    backup_dir: &Path,
    stem: &str,
    should_backup: bool,
    client: Option<&ElevatedClient>,
) -> Result<(Option<PathBuf>, Option<RegBackupArtifact>, bool), QuarantineError> {
    let clean_name = validate_service_name(name)?;

    if !is_current_process_elevated() {
        let Some(c) = client else {
            return Err(QuarantineError::ElevationRequired(format!(
                "停止并删除服务 \"{clean_name}\" 需要管理员权限"
            )));
        };

        let mut reg_art: Option<RegBackupArtifact> = None;
        let mut snap_path_out: Option<PathBuf> = None;

        if should_backup {
            // 优先经由 Worker 备份服务注册表键树（Worker 持有 SeBackupPrivilege 可同时导出 .hiv 与可读 .reg）
            let art = backup_service_registry_key(user_ctx, clean_name, backup_dir, stem, Some(c))?;
            let (captured_start, captured_err_ctrl) =
                query_service_start_and_error_control(clean_name);
            let snap = ServiceBackupSnapshot {
                service_name: clean_name.to_owned(),
                display_name: display_name.to_owned(),
                service_type,
                is_driver,
                binary_path: binary_path.to_owned(),
                start_type: captured_start,
                error_control: captured_err_ctrl,
                reg_backup: art.clone(),
            };
            let svc_snap_path = backup_dir.join(format!("{stem}.svc.json"));
            std::fs::write(
                crate::quarantine::to_win32_long_path(&svc_snap_path),
                serde_json::to_vec_pretty(&snap)?,
            )?;
            reg_art = Some(art);
            snap_path_out = Some(svc_snap_path);
        }

        let resp = c
            .call(Request::DeleteService {
                service_name: clean_name.to_owned(),
                stop_timeout_ms: DEFAULT_SERVICE_STOP_TIMEOUT_MS,
                dry_run: false,
            })
            .map_err(crate::quarantine::map_ipc_err)?;

        return match resp {
            Response::ServiceOpResult {
                succeeded: true,
                marked_for_reboot,
                ..
            } => Ok((snap_path_out, reg_art, marked_for_reboot)),
            Response::ServiceOpResult { message, .. } => Err(QuarantineError::Win32 {
                context: "Worker DeleteService",
                code: 5,
                message,
            }),
            other => Err(QuarantineError::Win32 {
                context: "Worker DeleteService",
                code: 0,
                message: format!("非预期服务操作 IPC 响应：{other:?}"),
            }),
        };
    }

    let mut reg_art: Option<RegBackupArtifact> = None;
    let mut snap_path_out: Option<PathBuf> = None;
    if should_backup {
        let art = backup_service_registry_key(user_ctx, clean_name, backup_dir, stem, None)?;
        let (captured_start, captured_err_ctrl) = query_service_start_and_error_control(clean_name);
        let snap = ServiceBackupSnapshot {
            service_name: clean_name.to_owned(),
            display_name: display_name.to_owned(),
            service_type,
            is_driver,
            binary_path: binary_path.to_owned(),
            start_type: captured_start,
            error_control: captured_err_ctrl,
            reg_backup: art.clone(),
        };
        let svc_snap_path = backup_dir.join(format!("{stem}.svc.json"));
        std::fs::write(
            crate::quarantine::to_win32_long_path(&svc_snap_path),
            serde_json::to_vec_pretty(&snap)?,
        )?;
        reg_art = Some(art);
        snap_path_out = Some(svc_snap_path);
    }

    let marked_for_reboot =
        stop_and_delete_service_local(clean_name, DEFAULT_SERVICE_STOP_TIMEOUT_MS)?;
    Ok((snap_path_out, reg_art, marked_for_reboot))
}

/// 在当前已提权进程内直接停止并删除指定服务，返回是否被标记为「重启后删除」。
pub fn stop_and_delete_service_local(
    service_name: &str,
    stop_timeout_ms: u64,
) -> Result<bool, QuarantineError> {
    let clean_name = validate_service_name(service_name)?;
    // SAFETY: 请求连接本地 SCM。
    let raw_scm = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
        .map_err(|e| QuarantineError::from_win32_error("OpenSCManagerW", e))?;
    let scm = ScHandleGuard::from_handle(raw_scm).ok_or_else(|| QuarantineError::Win32 {
        context: "OpenSCManagerW",
        code: 0,
        message: "返回无效 SCM 句柄".to_owned(),
    })?;

    let svc_h = HSTRING::from(clean_name);
    let desired = SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE.0;
    // SAFETY: 打开目标服务句柄，用于查询状态、发送 STOP 并删除；句柄由 `ScHandleGuard` 释放。
    let raw_svc = match unsafe { OpenServiceW(scm.raw(), &svc_h, desired) } {
        Ok(h) => h,
        Err(err) => {
            let w32 = err.code().0 as u32 & 0xFFFF;
            if w32 == ERROR_SERVICE_DOES_NOT_EXIST.0 {
                return Ok(false);
            }
            return Err(QuarantineError::from_win32_error("OpenServiceW", err));
        }
    };
    let svc = ScHandleGuard::from_handle(raw_svc).ok_or_else(|| QuarantineError::Win32 {
        context: "OpenServiceW",
        code: 0,
        message: "返回无效服务句柄".to_owned(),
    })?;

    let mut marked_for_reboot = false;
    if let Some(status) = query_service_status_process(svc.raw())
        && status.dwCurrentState != SERVICE_STOPPED
    {
        let mut ctrl_status = SERVICE_STATUS::default();
        // SAFETY: 发送停止控制码，`ctrl_status` 为可写栈结构体。
        match unsafe { ControlService(svc.raw(), SERVICE_CONTROL_STOP, &mut ctrl_status) } {
            Ok(()) => {
                let stopped = wait_for_service_stopped(
                    svc.raw(),
                    Duration::from_millis(stop_timeout_ms.max(1000)),
                );
                if !stopped {
                    marked_for_reboot = true;
                }
            }
            Err(err) => {
                let code = err.code().0 as u32 & 0xFFFF;
                if code == ERROR_SERVICE_NOT_ACTIVE.0 {
                    // 已经停止
                } else if code == ERROR_DEPENDENT_SERVICES_RUNNING.0
                    || code == ERROR_INVALID_SERVICE_CONTROL.0
                {
                    // 部分驱动或不响应 STOP 的服务将在 DeleteService 时标记为重启后移除
                    marked_for_reboot = true;
                } else if code == ERROR_ACCESS_DENIED.0 {
                    return Err(QuarantineError::from_win32_error(
                        "ControlService(STOP)",
                        err,
                    ));
                } else {
                    marked_for_reboot = true;
                }
            }
        }
    }

    // SAFETY: `svc` 为具备 `DELETE` 权限的有效服务句柄。
    match unsafe { DeleteService(svc.raw()) } {
        Ok(()) => Ok(marked_for_reboot),
        Err(err) => {
            let code = err.code().0 as u32 & 0xFFFF;
            if code == ERROR_SERVICE_MARKED_FOR_DELETE.0 {
                Ok(true)
            } else {
                Err(QuarantineError::from_win32_error("DeleteService", err))
            }
        }
    }
}

/// 从隔离区 `.svc.json` 快照还原服务（已提权且服务未在 SCM 注册时优先通过 `CreateServiceW` 实时重建，
/// 再非破坏性合并写回扩展子键；无权限或无法实时创建时回退注册表写回并提示重启生效）。
pub(crate) fn restore_service_from_snapshot(
    user_ctx: &UserContext,
    snapshot_path: &Path,
    conflict_policy: ConflictPolicy,
    client: Option<&ElevatedClient>,
) -> Result<crate::quarantine::RegRestoreOutcome, QuarantineError> {
    let bytes = std::fs::read(crate::quarantine::to_win32_long_path(snapshot_path))?;
    let snap: ServiceBackupSnapshot = serde_json::from_slice(&bytes)?;

    // 若当前进程已提权且 SCM 中尚无此服务，先经由 CreateServiceW 在内存中实时注册，再合并写回 Parameters 等扩展子键。
    let created_live = if is_current_process_elevated()
        && !check_service_exists(&snap.service_name).unwrap_or(true)
        && !snap.binary_path.trim().is_empty()
    {
        try_create_service_in_scm_local(&snap).is_ok()
    } else {
        false
    };

    let effective_policy = if created_live {
        ConflictPolicy::Overwrite
    } else {
        conflict_policy
    };
    let res = restore_service_registry_key(
        user_ctx,
        &snap.service_name,
        &snap.reg_backup,
        effective_policy,
        client,
    )?;
    if created_live && let crate::quarantine::RegRestoreOutcome::Restored { .. } = res {
        return Ok(crate::quarantine::RegRestoreOutcome::Restored {
            method: format!(
                "CreateServiceW 实时重建服务 {} 并合并恢复扩展配置键（无需重启即可识别）",
                snap.service_name
            ),
        });
    }
    Ok(res)
}

fn query_service_start_and_error_control(service_name: &str) -> (Option<u32>, Option<u32>) {
    // SAFETY: 只读连接本地 SCM 查询启动类型与错误控制位。
    let Ok(raw_scm) =
        (unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) })
    else {
        return (None, None);
    };
    let Some(scm) = ScHandleGuard::from_handle(raw_scm) else {
        return (None, None);
    };
    let svc_h = HSTRING::from(service_name);
    // SAFETY: 只读查询配置。
    let Ok(raw_svc) = (unsafe { OpenServiceW(scm.raw(), &svc_h, SERVICE_QUERY_CONFIG) }) else {
        return (None, None);
    };
    let Some(svc) = ScHandleGuard::from_handle(raw_svc) else {
        return (None, None);
    };
    query_service_config_readonly(svc.raw())
        .map(|(_, start_type, error_control, _, _)| (Some(start_type), Some(error_control)))
        .unwrap_or((None, None))
}

fn try_create_service_in_scm_local(snap: &ServiceBackupSnapshot) -> Result<(), QuarantineError> {
    let clean_name = validate_service_name(&snap.service_name)?;
    // SAFETY: 连接本地 SCM 请求创建服务权限。
    let raw_scm =
        unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CREATE_SERVICE) }
            .map_err(|e| QuarantineError::from_win32_error("OpenSCManagerW(CREATE)", e))?;
    let scm = ScHandleGuard::from_handle(raw_scm).ok_or_else(|| QuarantineError::Win32 {
        context: "OpenSCManagerW(CREATE)",
        code: 0,
        message: "返回无效 SCM 句柄".to_owned(),
    })?;

    let svc_name_h = HSTRING::from(clean_name);
    let disp_h = HSTRING::from(if snap.display_name.trim().is_empty() {
        clean_name
    } else {
        snap.display_name.as_str()
    });
    let bin_h = HSTRING::from(snap.binary_path.as_str());
    let svc_type = if snap.service_type == 0 {
        0x0000_0010 // SERVICE_WIN32_OWN_PROCESS
    } else {
        snap.service_type
    };
    // 还原时默认采用需求启动（3）或原启动类型（仅限非 Boot/System 危险类型），避免刚还原就引发启动异常。
    let start_type = snap.start_type.unwrap_or(3).max(2);
    let error_control = snap.error_control.unwrap_or(SERVICE_ERROR_NORMAL.0);

    // SAFETY: 所有宽字符串句柄在本调用期间保持存活，返回的句柄立即交由 ScHandleGuard 释放。
    let raw_svc = unsafe {
        CreateServiceW(
            scm.raw(),
            &svc_name_h,
            &disp_h,
            SERVICE_ALL_ACCESS,
            ENUM_SERVICE_TYPE(svc_type),
            SERVICE_START_TYPE(start_type),
            SERVICE_ERROR(error_control),
            &bin_h,
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
        )
    }
    .map_err(|e| QuarantineError::from_win32_error("CreateServiceW", e))?;
    let _guard = ScHandleGuard::from_handle(raw_svc);
    Ok(())
}

/// 供提权 Worker 执行 [`Request::DeleteService`]（统一委托至带完整 SCM 纵深校验的 `quarantine::worker_exec_delete_service`）。
pub fn worker_exec_delete_service(
    service_name: &str,
    stop_timeout_ms: u64,
    dry_run: bool,
) -> Result<Response, crate::ipc::IpcError> {
    crate::quarantine::worker_exec_delete_service(service_name, stop_timeout_ms, dry_run)
}

/// 检测服务当前在系统中是否仍然存在（用于还原前冲突检查）。
pub(crate) fn check_service_exists(service_name: &str) -> Result<bool, QuarantineError> {
    let clean_name = validate_service_name(service_name)?;
    // SAFETY: 仅查询 SCM 中是否存在该服务。
    let raw_scm = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
        .map_err(|e| QuarantineError::from_win32_error("OpenSCManagerW", e))?;
    let Some(scm) = ScHandleGuard::from_handle(raw_scm) else {
        return Ok(false);
    };
    let svc_h = HSTRING::from(clean_name);
    // SAFETY: 只读探测服务句柄。
    match unsafe { OpenServiceW(scm.raw(), &svc_h, SERVICE_QUERY_STATUS) } {
        Ok(h) => {
            let _guard = ScHandleGuard::from_handle(h);
            Ok(true)
        }
        Err(err) => {
            let code = err.code().0 as u32 & 0xFFFF;
            Ok(code == ERROR_ACCESS_DENIED.0)
        }
    }
}

fn query_service_status_process(svc: SC_HANDLE) -> Option<SERVICE_STATUS_PROCESS> {
    let mut ssp = SERVICE_STATUS_PROCESS::default();
    let mut needed = 0u32;
    // SAFETY: `ssp` 为栈上可写结构，`u8` 切片长度等于结构体精确字节大小。
    let buf = unsafe {
        std::slice::from_raw_parts_mut(
            (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
            std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
        )
    };
    // SAFETY: `svc` 持有 `SERVICE_QUERY_STATUS`，`buf` 长度与 `SERVICE_STATUS_PROCESS` 匹配。
    unsafe { QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, Some(buf), &mut needed) }.ok()?;
    Some(ssp)
}

fn wait_for_service_stopped(svc: SC_HANDLE, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        let Some(ssp) = query_service_status_process(svc) else {
            return false;
        };
        if ssp.dwCurrentState == SERVICE_STOPPED {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        let hint_ms = (ssp.dwWaitHint / 10).clamp(150, 500) as u64;
        thread::sleep(Duration::from_millis(hint_ms));
    }
}

pub(crate) fn validate_service_name(name: &str) -> Result<&str, QuarantineError> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.contains('\\')
        || trimmed.contains('/')
        || trimmed.contains('\0')
        || trimmed == "."
        || trimmed == ".."
    {
        return Err(QuarantineError::InvalidArgument(format!(
            "非法的 Windows 服务名称：{name}"
        )));
    }
    Ok(trimmed)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use windows_registry::CURRENT_USER;

    use super::*;

    static SEQ: AtomicU64 = AtomicU64::new(0);
    const TEST_REG_ROOT: &str = r"Software\FastUninstallerTest";

    struct RegTestGuard(String);

    impl RegTestGuard {
        fn new(tag: &str) -> (Self, Key) {
            let id = format!(
                "p2_2_svc_{tag}_{}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0),
                SEQ.fetch_add(1, Ordering::Relaxed)
            );
            let root = CURRENT_USER.create(TEST_REG_ROOT).unwrap();
            let key = root.create(&id).unwrap();
            (Self(id), key)
        }
    }

    impl Drop for RegTestGuard {
        fn drop(&mut self) {
            if let Ok(root) = CURRENT_USER.options().read().write().open(TEST_REG_ROOT) {
                let _ = root.remove_tree(&self.0);
            }
        }
    }

    #[test]
    fn parse_service_image_path_handles_all_windows_formats() {
        let sys_root = Path::new(r"C:\Windows");

        // 1. 双引号 + 尾部参数
        let p1 = parse_service_image_path(
            r#""C:\Program Files\Acme App\acme_svc.exe" --daemon --port 8080"#,
            sys_root,
        )
        .unwrap();
        assert_eq!(
            p1.executable_path,
            PathBuf::from(r"C:\Program Files\Acme App\acme_svc.exe")
        );
        assert_eq!(p1.arguments, "--daemon --port 8080");
        assert!(!p1.is_svchost);

        // 2. 无引号带空格 + 参数
        let p2 = parse_service_image_path(
            r"D:\My Apps\Vendor Suite\daemon svc.exe /run -quiet",
            sys_root,
        )
        .unwrap();
        assert_eq!(
            p2.executable_path,
            PathBuf::from(r"D:\My Apps\Vendor Suite\daemon svc.exe")
        );
        assert_eq!(p2.arguments, "/run -quiet");

        // 3. \SystemRoot\ 前缀
        let p3 =
            parse_service_image_path(r"\SystemRoot\system32\drivers\mydrv.sys", sys_root).unwrap();
        assert_eq!(
            p3.executable_path,
            PathBuf::from(r"C:\Windows\system32\drivers\mydrv.sys")
        );

        // 4. \??\ 与 \\??\\ 内核对象前缀
        let p4 = parse_service_image_path(r"\??\C:\Program Files\Demo\kernel_helper.sys", sys_root)
            .unwrap();
        assert_eq!(
            p4.executable_path,
            PathBuf::from(r"C:\Program Files\Demo\kernel_helper.sys")
        );

        let p4b = parse_service_image_path(r"\\??\\D:\Drivers\demo_fs.sys", sys_root).unwrap();
        assert_eq!(
            p4b.executable_path,
            PathBuf::from(r"D:\Drivers\demo_fs.sys")
        );

        // 5. 相对 system32\ 路径
        let p5 = parse_service_image_path(r"system32\drivers\usb_filter.sys", sys_root).unwrap();
        assert_eq!(
            p5.executable_path,
            PathBuf::from(r"C:\Windows\system32\drivers\usb_filter.sys")
        );

        // 6. svchost.exe -k <group>
        let p6 =
            parse_service_image_path(r"%SystemRoot%\System32\svchost.exe -k netsvcs -p", sys_root)
                .unwrap();
        assert!(p6.is_svchost);
        assert_eq!(p6.svchost_group.as_deref(), Some("netsvcs"));
    }

    #[test]
    fn resolves_svchost_service_dll_from_hkcu_test_key() {
        let (_guard, key) = RegTestGuard::new("svchost");
        key.set_string("ServiceDll", r#""D:\Apps\RogueSuite\rogue_svc.dll""#)
            .unwrap();
        let resolved = resolve_svchost_service_dll_in_key(&key, Path::new(r"C:\Windows")).unwrap();
        assert_eq!(resolved, PathBuf::from(r"D:\Apps\RogueSuite\rogue_svc.dll"));
    }

    #[test]
    fn identifies_driver_service_types_accurately() {
        assert!(is_driver_service_type(1)); // SERVICE_KERNEL_DRIVER
        assert!(is_driver_service_type(2)); // SERVICE_FILE_SYSTEM_DRIVER
        assert!(!is_driver_service_type(0x10)); // SERVICE_WIN32_OWN_PROCESS
        assert!(!is_driver_service_type(0x20)); // SERVICE_WIN32_SHARE_PROCESS
        assert!(!is_driver_service_type(0x110)); // WIN32_OWN_PROCESS | INTERACTIVE
    }

    #[test]
    fn readonly_service_scan_benchmark_never_modifies_host() {
        let app = InstalledApp {
            key_name: "NonExistentBenchSvcApp".into(),
            name: "NonExistentBenchSvcApp".into(),
            install_location: r"C:\__FastUninstaller_NonExistent_Bench_Svc__".into(),
            ..Default::default()
        };
        let terms = crate::leftovers::match_terms(&app);
        let mut ctx = ScanContext::empty_for_test();
        ctx.scan_system_objects = true;

        let t0 = Instant::now();
        let out = scan_services(&app, &terms, &ctx);
        let elapsed = t0.elapsed();
        assert!(out.items.is_empty());
        println!(
            "[P2-2 基准] Windows 服务全量只读枚举与解析耗时：{:.2} ms（跳过原因：{:?}）",
            elapsed.as_secs_f64() * 1000.0,
            out.skipped_reasons
        );
    }
}
