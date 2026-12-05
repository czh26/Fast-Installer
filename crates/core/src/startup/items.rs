//! 系统启动项枚举、非破坏性启用/禁用（`StartupApproved` / 任务 / 服务）与隔离删除模块。

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, FILETIME, VARIANT_BOOL};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::Registry::{
    HKEY, REG_BINARY, REG_VALUE_TYPE, RegQueryValueExW, RegSetValueExW,
};
use windows::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, ENUM_SERVICE_TYPE, OpenSCManagerW, OpenServiceW,
    QUERY_SERVICE_CONFIGW, QueryServiceConfig2W, QueryServiceConfigW, SC_HANDLE,
    SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_AUTO_START, SERVICE_CHANGE_CONFIG,
    SERVICE_CONFIG_DELAYED_AUTO_START_INFO, SERVICE_DELAYED_AUTO_START_INFO, SERVICE_DEMAND_START,
    SERVICE_ERROR, SERVICE_NO_CHANGE, SERVICE_QUERY_CONFIG, SERVICE_START_TYPE,
};
use windows::Win32::System::SystemInformation::GetSystemTimeAsFileTime;
use windows::Win32::System::TaskScheduler::{
    IExecAction, IRegisteredTask, ITaskFolder, TASK_ACTION_EXEC, TASK_ENUM_HIDDEN,
    TASK_TRIGGER_BOOT, TASK_TRIGGER_LOGON, TASK_TRIGGER_TYPE2,
};
use windows::Win32::System::Variant::VARIANT;
use windows::Win32::UI::Shell::{
    FOLDERID_CommonStartup, FOLDERID_Startup, KNOWN_FOLDER_FLAG, SHGetKnownFolderPath,
};
use windows::core::{BSTR, HSTRING, Interface, PCWSTR, PWSTR};

use crate::cache::{SignatureCache, default_signature_cache_path, signature_cache_key_for_file};
use crate::enrich::verify_file_signature;
use crate::force_clean::locate_installed_app_by_path;
use crate::ipc::client::ElevatedClient;
use crate::ipc::protocol::{RegistryHive, RegistryView, Request, Response, UserContext};
use crate::ipc::{
    validate_and_normalize_reg_value_parent, validate_and_normalize_service_name,
    validate_service_mutation_allowed,
};
use crate::leftovers::com_util::{bstr_to_string, variant_i32};
use crate::leftovers::files::enumerate_dir;
use crate::leftovers::resolve_lnk_info;
use crate::leftovers::services::{
    ScHandleGuard, default_system_root, enum_all_services, is_driver_service_type,
    parse_service_image_path, pwstr_to_string as svc_pwstr_to_string, resolve_svchost_service_dll,
};
use crate::leftovers::tasks::{
    connect_task_service, is_access_denied_hr, is_protected_system_task_folder,
    is_task_not_found_hr, parse_exec_actions_from_task_xml, split_task_path,
};
use crate::model::{
    Confidence, DataNature, InstalledApp, LeftoverItem, LeftoverKind, LeftoverLocation, Scope,
    SignatureStatus,
};
use crate::quarantine::reg_hive::{is_current_process_elevated, open_reg_key_with_ctx};
use crate::quarantine::{CleanupOptions, CleanupPlan, DeleteMode, TxReport, execute_cleanup};
use crate::safety::path_guard::verify_path_against_guards;
use crate::safety::whitelist::is_critical_windows_service;
use crate::safety::{
    CoreWhitelist, KnownFoldersBlacklist, SafetyApproved, SafetyContext, evaluate_item,
    normalize_path,
};
use crate::uninstall::{expand_env, split_command};

use super::StartupError;

/// `Explorer\StartupApproved` 12 字节禁用/启用状态结构体中的标准长度。
pub const STARTUP_APPROVED_BYTE_LEN: usize = 12;

/// 注册表 `Run` / `RunOnce` 自启动根路径描述元组类型。
pub(crate) type RunRegistryLocationSpec = (
    RegistryHive,
    RegistryView,
    &'static str,
    &'static str,
    Option<(RegistryHive, RegistryView, &'static str)>,
);

/// 注册表 `Run` / `RunOnce` 自启动根路径集合（`hive`, `view`, `sub_path`, `source_label`, `approved_spec`）。
pub(crate) const RUN_REGISTRY_LOCATIONS: &[RunRegistryLocationSpec] = &[
    (
        RegistryHive::Hkcu,
        RegistryView::Native64,
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        "当前用户注册表 Run",
        Some((
            RegistryHive::Hkcu,
            RegistryView::Native64,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        )),
    ),
    (
        RegistryHive::Hkcu,
        RegistryView::Native64,
        r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        "当前用户注册表 RunOnce",
        None,
    ),
    (
        RegistryHive::Hklm,
        RegistryView::Native64,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "系统级注册表 Run (64 位)",
        Some((
            RegistryHive::Hklm,
            RegistryView::Native64,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        )),
    ),
    (
        RegistryHive::Hklm,
        RegistryView::Wow6432,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "系统级注册表 Run (32 位)",
        // Windows 任务管理器固定将 32 位 Run 的 StartupApproved 存储在 64 位视图下的 `Run32` 键中
        Some((
            RegistryHive::Hklm,
            RegistryView::Native64,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
        )),
    ),
    (
        RegistryHive::Hklm,
        RegistryView::Native64,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        "系统级注册表 RunOnce (64 位)",
        None,
    ),
    (
        RegistryHive::Hklm,
        RegistryView::Wow6432,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        "系统级注册表 RunOnce (32 位)",
        None,
    ),
];

const STARTUP_DISABLED_SERVICES_FILE: &str = "startup_disabled_services.json";

/// 启动项来源分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StartupSourceKind {
    /// 注册表 `Run` / `RunOnce`。
    RegistryRun,
    /// 用户或公共启动文件夹（`.lnk` / 可执行文件 / 脚本）。
    StartupFolder,
    /// 登录（Logon）或开机（Boot）触发器的计划任务。
    ScheduledTask,
    /// 第三方自动启动系统服务（`SERVICE_AUTO_START` 且非 Microsoft 签名）。
    AutoService,
}

impl StartupSourceKind {
    /// 返回简体中文来源标签。
    pub fn label(self) -> &'static str {
        match self {
            StartupSourceKind::RegistryRun => "注册表启动",
            StartupSourceKind::StartupFolder => "启动文件夹",
            StartupSourceKind::ScheduledTask => "计划任务",
            StartupSourceKind::AutoService => "系统服务",
        }
    }
}

/// 对应 Windows 任务管理器 `StartupApproved` 12 字节状态键定位信息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupApprovedKey {
    /// 目标注册表根键（`Hkcu` 或 `Hklm`）。
    pub hive: RegistryHive,
    /// 注册表视图（注意 `Run32` 与 `StartupFolder` 均固定为 `Native64`）。
    pub view: RegistryView,
    /// 相对根键的 `StartupApproved` 子键路径。
    pub key_path: String,
}

/// 解析后的 12 字节 `StartupApproved` 状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartupApprovedState {
    /// `true` 表示启用（状态首字节为偶数如 `0x02`/`0x06`），`false` 表示禁用（奇数如 `0x03`/`0x07`）。
    pub enabled: bool,
    /// 禁用时记录的 Windows `FILETIME` 64 位整数（启用状态通常为 `0`）。
    pub disabled_filetime: u64,
    /// 原始状态标志位字节（首字节）。
    pub state_byte: u8,
}

/// 统一建模的一条系统启动项信息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupItem {
    /// 全局唯一标识符（同一来源下的稳定规范化键值）。
    pub id: String,
    /// 展示名称（值名 / 快捷方式文件名 / 任务名 / 服务显示名）。
    pub name: String,
    /// 完整启动命令行或目标可执行描述。
    pub command: String,
    /// 提取并展开环境变量后的目标文件（`.exe` / `.dll` / 脚本）绝对路径。
    pub target_path: Option<PathBuf>,
    /// 目标文件当前是否在磁盘上实际存在（`false` 可提示断链或无效残留）。
    pub target_exists: bool,
    /// Authenticode 数字签名签署者或 PE 发布者名称。
    pub publisher: Option<String>,
    /// 目标文件的 Authenticode 数字签名状态。
    pub signature_status: SignatureStatus,
    /// 关联的已安装软件显示名（通过最长路径前缀反查匹配）。
    pub associated_app_name: Option<String>,
    /// 当前是否处于启用状态。
    pub enabled: bool,
    /// 面向 UI 展示的来源位置说明（如“当前用户注册表 Run” / “公共启动文件夹”等）。
    pub source_label: String,
    /// 启动项类别枚举。
    pub source_kind: StartupSourceKind,
    /// 对应可交由 P1-5 隔离区执行删除与还原的底层对象定位。
    pub location: LeftoverLocation,
    /// 执行启用/禁用或删除是否通常需要管理员权限（`HKLM` / 系统服务 / 系统任务等）。
    pub needs_elevation: bool,
    /// 若通过 `StartupApproved` 管理状态，记录其注册表键路径；计划任务与服务为 `None`。
    pub approved_key: Option<StartupApprovedKey>,
    /// `StartupApproved` 键值名（注册表 `Run` 为值名；启动文件夹为带扩展名的文件名如 `App.lnk`）。
    pub approved_value_name: Option<String>,
    /// 若为服务且原自启动方式为“延迟自动启动”，标记为 `true` 以便恢复。
    pub delayed_auto_start: bool,
}

/// 被本工具从“自动启动”临时改为“手动启动”的第三方服务持久化记录（确保刷新后仍可见并可一键恢复）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupDisabledServiceRecord {
    /// Windows 服务内部名称。
    pub service_name: String,
    /// 原始启动类型（通常为 `SERVICE_AUTO_START` = 2）。
    pub original_start_type: u32,
    /// 原始是否为“延迟自动启动”。
    pub original_delayed_auto_start: bool,
    /// 记录写入时间（Unix 秒）。
    pub disabled_at_epoch: u64,
}

/// 持久化管理“由本工具禁用的第三方服务”列表的小型 JSON 存储。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StartupDisabledServicesStore {
    /// 按小写服务名索引的禁用记录表。
    #[serde(default)]
    pub records: BTreeMap<String, StartupDisabledServiceRecord>,
}

impl StartupDisabledServicesStore {
    /// 返回生产环境默认持久化文件路径（`<data_dir>\startup_disabled_services.json`）。
    pub fn default_path() -> PathBuf {
        crate::cache::data_dir().join(STARTUP_DISABLED_SERVICES_FILE)
    }

    /// 从指定路径加载（不存在或损坏时安全回退为空表）。
    pub fn load_from(path: &Path) -> Self {
        match fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
            Err(_) => Self::default(),
        }
    }

    /// 从默认路径加载。
    pub fn load_default() -> Self {
        Self::load_from(&Self::default_path())
    }

    /// 原子保存到指定路径（先写 `.tmp` 再覆盖，防止中途掉电损坏）。
    pub fn save_to(&self, path: &Path) -> Result<(), StartupError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        let bytes = serde_json::to_vec_pretty(self)?;
        fs::write(&tmp, bytes)?;
        fs::rename(&tmp, path)?;
        Ok(())
    }

    /// 原子保存到默认路径。
    pub fn save_default(&self) -> Result<(), StartupError> {
        self.save_to(&Self::default_path())
    }

    /// 记录被禁用的自动启动服务。
    pub fn insert(&mut self, record: StartupDisabledServiceRecord) {
        self.records
            .insert(record.service_name.to_ascii_lowercase(), record);
    }

    /// 查询并移除服务的历史自启动配置。
    pub fn take(&mut self, service_name: &str) -> Option<StartupDisabledServiceRecord> {
        self.records.remove(&service_name.to_ascii_lowercase())
    }

    /// 查询指定服务是否曾被本工具禁用。
    pub fn get(&self, service_name: &str) -> Option<&StartupDisabledServiceRecord> {
        self.records.get(&service_name.to_ascii_lowercase())
    }
}

/// 启动项枚举行为选项。
#[derive(Debug, Clone)]
pub struct StartupScanOptions {
    /// 是否扫描 `Run` / `RunOnce` 注册表。
    pub include_registry_run: bool,
    /// 是否扫描用户与公共启动文件夹。
    pub include_startup_folders: bool,
    /// 是否扫描 Logon / Boot 触发器的计划任务。
    pub include_scheduled_tasks: bool,
    /// 是否扫描第三方自动启动系统服务。
    pub include_auto_services: bool,
    /// 用于反查关联软件的已安装应用切片。
    pub installed_apps: Vec<InstalledApp>,
    /// 自定义服务禁用状态持久化文件路径（`None` 时使用默认 `<data_dir>` 路径）。
    pub disabled_services_store_path: Option<PathBuf>,
    /// 测试隔离：覆盖注册表 `Run` 与 `StartupApproved` 的 HKCU 根路径（仅单元测试用，生产为 `None`）。
    pub test_registry_root: Option<String>,
    /// 测试隔离：覆盖启动文件夹路径 `(目录, 标签, 是否需提权)`（仅单元测试用，生产为 `None`）。
    pub test_startup_folders: Option<Vec<(PathBuf, String, bool)>>,
}

impl Default for StartupScanOptions {
    fn default() -> Self {
        Self {
            include_registry_run: true,
            include_startup_folders: true,
            include_scheduled_tasks: true,
            include_auto_services: true,
            installed_apps: Vec::new(),
            disabled_services_store_path: None,
            test_registry_root: None,
            test_startup_folders: None,
        }
    }
}

/// 启动项启用/禁用切换结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupToggleOutcome {
    /// 目标启动项 ID。
    pub id: String,
    /// 操作后的最新启用状态。
    pub enabled: bool,
    /// 是否为演练模式（`dry_run = true`）。
    pub dry_run: bool,
    /// 是否通过提权 Worker 执行。
    pub used_elevation: bool,
    /// 简体中文执行结果说明。
    pub message: String,
}

/// 启动项隔离删除执行结果。
#[derive(Debug, Clone)]
pub struct StartupDeleteReport {
    /// 成功提交至 P1-5 事务隔离区的条目数。
    pub deleted_count: usize,
    /// 失败或被安全策略阻止的条目列表 `(id, reason)`。
    pub failed_items: Vec<(String, String)>,
    /// P1-5 事务报告列表（若全部前置拦截则为空）。
    pub tx_reports: Vec<TxReport>,
}

/// 构造“启用”状态的 12 字节 `StartupApproved` 载荷（`[0x02, 0..0]`）。
pub fn encode_startup_approved_enabled() -> [u8; STARTUP_APPROVED_BYTE_LEN] {
    [0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
}

/// 构造“禁用”状态的 12 字节 `StartupApproved` 载荷（`[0x03, 0, 0, 0, <8-byte FILETIME LE>]`）。
pub fn encode_startup_approved_disabled(filetime: u64) -> [u8; STARTUP_APPROVED_BYTE_LEN] {
    let mut out = [0u8; STARTUP_APPROVED_BYTE_LEN];
    out[0] = 0x03;
    out[4..12].copy_from_slice(&filetime.to_le_bytes());
    out
}

/// 解析 `StartupApproved` 原始二进制字节：
/// Windows 任务管理器使用状态首字节最低位奇偶判定：`0x02`/`0x06`（偶数）为启用，`0x03`/`0x07`（奇数）为禁用。
pub fn parse_startup_approved_bytes(bytes: &[u8]) -> Option<StartupApprovedState> {
    let &first = bytes.first()?;
    let enabled = (first & 0x01) == 0;
    let disabled_filetime = if bytes.len() >= 12 {
        let mut ts = [0u8; 8];
        ts.copy_from_slice(&bytes[4..12]);
        u64::from_le_bytes(ts)
    } else {
        0
    };
    Some(StartupApprovedState {
        enabled,
        disabled_filetime,
        state_byte: first,
    })
}

fn current_windows_filetime_u64() -> u64 {
    // SAFETY: `GetSystemTimeAsFileTime` 仅向栈上有效 `FILETIME` 结构写入当前 UTC 时间戳。
    let ft: FILETIME = unsafe { GetSystemTimeAsFileTime() };
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
}

fn current_unix_epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 枚举本机全部启动项（注册表 `Run`/`RunOnce`、启动文件夹、Logon/Boot 计划任务、第三方自启动服务）。
pub fn scan_startup_items(options: &StartupScanOptions) -> Vec<StartupItem> {
    let mut raw_items = Vec::new();

    if options.include_registry_run {
        collect_registry_run_items(options, &mut raw_items);
    }

    if options.include_startup_folders {
        collect_startup_folder_items(options, &mut raw_items);
    }

    if options.include_scheduled_tasks && options.test_registry_root.is_none() {
        collect_scheduled_task_items(&mut raw_items);
    }

    let store = match &options.disabled_services_store_path {
        Some(p) => StartupDisabledServicesStore::load_from(p),
        None => StartupDisabledServicesStore::load_default(),
    };

    let mut service_items = if options.include_auto_services && options.test_registry_root.is_none()
    {
        collect_auto_service_items(&store)
    } else {
        Vec::new()
    };

    // 对全部候选目标路径并发校验 Authenticode 数字签名，并反查已安装软件
    let sig_cache_path = default_signature_cache_path();
    let mut sig_cache = SignatureCache::load(&sig_cache_path);

    let mut unique_targets: Vec<PathBuf> = Vec::new();
    let mut seen_targets: HashSet<String> = HashSet::new();
    for item in raw_items.iter().chain(service_items.iter()) {
        if let Some(path) = &item.target_path
            && item.target_exists
        {
            let key = path.to_string_lossy().to_ascii_lowercase();
            if seen_targets.insert(key) {
                unique_targets.push(path.clone());
            }
        }
    }

    let mut sig_map: HashMap<String, (SignatureStatus, Option<String>)> = HashMap::new();
    let mut uncached: Vec<(String, PathBuf, Option<u64>)> = Vec::new();
    for p in unique_targets {
        let lower = p.to_string_lossy().to_ascii_lowercase();
        if let Some(cached) = sig_cache.get_for_path(&p) {
            sig_map.insert(lower, (cached.status, cached.signer.clone()));
        } else {
            let ck = signature_cache_key_for_file(&p);
            uncached.push((lower, p, ck));
        }
    }

    if !uncached.is_empty() {
        let verified: Vec<_> = uncached
            .into_par_iter()
            .map(|(lower, path, ck)| {
                let res = verify_file_signature(&path)
                    .map(|r| (r.status, r.signer))
                    .unwrap_or((SignatureStatus::Unknown, None));
                (lower, ck, res)
            })
            .collect();

        for (lower, ck, (status, signer)) in verified {
            if let Some(key) = ck {
                sig_cache.insert(key, status, signer.clone());
            }
            sig_map.insert(lower, (status, signer));
        }
        let _ = sig_cache.save_if_dirty(&sig_cache_path);
    }

    for item in &mut raw_items {
        apply_enrichment(item, &sig_map, &options.installed_apps);
    }

    // 对服务应用签名并过滤 Microsoft 签署或关键系统服务，仅保留第三方自启动服务
    let sys_root = default_system_root();
    service_items.retain_mut(|item| {
        apply_enrichment(item, &sig_map, &options.installed_apps);
        !is_microsoft_or_system_service(item, &sys_root)
    });

    raw_items.extend(service_items);
    raw_items.sort_by(|a, b| {
        a.source_kind
            .label()
            .cmp(b.source_kind.label())
            .then_with(|| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            })
    });
    raw_items
}

fn apply_enrichment(
    item: &mut StartupItem,
    sig_map: &HashMap<String, (SignatureStatus, Option<String>)>,
    installed_apps: &[InstalledApp],
) {
    if let Some(path) = &item.target_path {
        let lower = path.to_string_lossy().to_ascii_lowercase();
        if let Some((status, signer)) = sig_map.get(&lower) {
            item.signature_status = *status;
            if signer.is_some() {
                item.publisher = signer.clone();
            }
        }
        if item.associated_app_name.is_none()
            && !installed_apps.is_empty()
            && let Some(m) = locate_installed_app_by_path(path, installed_apps)
        {
            item.associated_app_name = Some(m.app.display_name().to_owned());
        }
    }
}

fn is_microsoft_or_system_service(item: &StartupItem, sys_root: &Path) -> bool {
    if let LeftoverLocation::Service { name, .. } = &item.location
        && is_critical_windows_service(name)
    {
        return true;
    }

    if item.signature_status == SignatureStatus::Valid
        && let Some(pub_name) = &item.publisher
    {
        let lower = pub_name.to_ascii_lowercase();
        if lower.contains("microsoft") {
            return true;
        }
    }

    // 针对受 PPL/权限保护无法读取签名的 Defender / System32 内建服务做路径兜底过滤
    if let Some(path) = &item.target_path
        && let Ok(norm) = normalize_path(path)
    {
        let s = norm.as_str().to_ascii_lowercase();
        let sys_lower = sys_root.to_string_lossy().to_ascii_lowercase();
        let in_system_bin = s.starts_with(&format!("{sys_lower}\\system32\\"))
            || s.starts_with(&format!("{sys_lower}\\syswow64\\"))
            || s.starts_with(&format!("{sys_lower}\\winsxs\\"))
            || s.contains("\\windows defender\\")
            || s.contains("\\windows security\\")
            || s.contains("\\windowsapps\\microsoft.");
        if in_system_bin && item.signature_status != SignatureStatus::Unsigned {
            return true;
        }
    }

    false
}

fn collect_registry_run_items(options: &StartupScanOptions, out: &mut Vec<StartupItem>) {
    let user_ctx = UserContext::capture_current().unwrap_or_default();

    if let Some(test_root) = &options.test_registry_root {
        let clean_root = test_root.trim().trim_matches('\\');
        for (sub_suffix, label, approved_suffix) in [
            ("Run", "测试注册表 Run", Some("StartupApproved\\Run")),
            ("RunOnce", "测试注册表 RunOnce", None),
        ] {
            let key_path = format!("{clean_root}\\{sub_suffix}");
            let approved = approved_suffix.map(|s| StartupApprovedKey {
                hive: RegistryHive::Hkcu,
                view: RegistryView::Native64,
                key_path: format!("{clean_root}\\{s}"),
            });
            enumerate_run_key(
                &user_ctx,
                RegistryHive::Hkcu,
                RegistryView::Native64,
                &key_path,
                label,
                approved,
                false,
                out,
            );
        }
        return;
    }

    for (hive, view, key_path, source_label, approved_spec) in RUN_REGISTRY_LOCATIONS {
        let approved = approved_spec.map(|(ah, av, ak)| StartupApprovedKey {
            hive: ah,
            view: av,
            key_path: ak.to_owned(),
        });
        enumerate_run_key(
            &user_ctx,
            *hive,
            *view,
            key_path,
            source_label,
            approved,
            *hive == RegistryHive::Hklm,
            out,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn enumerate_run_key(
    user_ctx: &UserContext,
    hive: RegistryHive,
    view: RegistryView,
    key_path: &str,
    source_label: &str,
    approved_key: Option<StartupApprovedKey>,
    needs_elevation: bool,
    out: &mut Vec<StartupItem>,
) {
    let Ok(key) = open_reg_key_with_ctx(user_ctx, hive, view, key_path, false, false) else {
        return;
    };
    let Ok(values) = key.values() else {
        return;
    };

    for (val_name, val) in values {
        if val_name.is_empty() {
            continue;
        }
        let command = match String::try_from(val) {
            Ok(s) => s,
            Err(_) => continue,
        };
        if command.trim().is_empty() {
            continue;
        }

        let target_path = resolve_command_target_path(&command);
        let target_exists = target_path.as_ref().is_some_and(|p| p.exists());
        let enabled = match &approved_key {
            Some(ak) => {
                query_startup_approved_at(user_ctx, ak.hive, ak.view, &ak.key_path, &val_name)
                    .map(|st| st.enabled)
                    .unwrap_or(true)
            }
            None => true,
        };

        let id = format!(
            "reg:{}:{}:{}:{}",
            hive_tag(hive),
            view_tag(view),
            key_path.to_ascii_lowercase(),
            val_name.to_ascii_lowercase()
        );

        out.push(StartupItem {
            id,
            name: val_name.clone(),
            command,
            target_path,
            target_exists,
            publisher: None,
            signature_status: SignatureStatus::Unknown,
            associated_app_name: None,
            enabled,
            source_label: source_label.to_owned(),
            source_kind: StartupSourceKind::RegistryRun,
            location: LeftoverLocation::Registry {
                hive,
                view,
                key_path: key_path.to_owned(),
                value_name: Some(val_name.clone()),
            },
            needs_elevation,
            approved_key: approved_key.clone(),
            approved_value_name: if approved_key.is_some() {
                Some(val_name)
            } else {
                None
            },
            delayed_auto_start: false,
        });
    }
}

fn collect_startup_folder_items(options: &StartupScanOptions, out: &mut Vec<StartupItem>) {
    let user_ctx = UserContext::capture_current().unwrap_or_default();

    let folders: Vec<(PathBuf, String, bool, Option<StartupApprovedKey>)> = if let Some(custom) =
        &options.test_startup_folders
    {
        custom
            .iter()
            .map(|(dir, label, elev)| {
                let approved = options
                    .test_registry_root
                    .as_ref()
                    .map(|r| StartupApprovedKey {
                        hive: RegistryHive::Hkcu,
                        view: RegistryView::Native64,
                        key_path: format!(
                            "{}\\StartupApproved\\StartupFolder",
                            r.trim().trim_matches('\\')
                        ),
                    });
                (dir.clone(), label.clone(), *elev, approved)
            })
            .collect()
    } else {
        let mut list = Vec::new();
        if let Some(user_dir) = resolve_known_folder(&FOLDERID_Startup)
            .or_else(|| env_join("APPDATA", r"Microsoft\Windows\Start Menu\Programs\Startup"))
        {
            list.push((
                    user_dir,
                    "当前用户启动文件夹".to_owned(),
                    false,
                    Some(StartupApprovedKey {
                        hive: RegistryHive::Hkcu,
                        view: RegistryView::Native64,
                        key_path:
                            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder"
                                .to_owned(),
                    }),
                ));
        }
        if let Some(common_dir) = resolve_known_folder(&FOLDERID_CommonStartup).or_else(|| {
            env_join(
                "ProgramData",
                r"Microsoft\Windows\Start Menu\Programs\Startup",
            )
        }) {
            list.push((
                    common_dir,
                    "公共用户启动文件夹".to_owned(),
                    true,
                    Some(StartupApprovedKey {
                        hive: RegistryHive::Hklm,
                        view: RegistryView::Native64,
                        key_path:
                            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder"
                                .to_owned(),
                    }),
                ));
        }
        list
    };

    for (dir, label, needs_elevation, approved_key) in folders {
        let Ok(entries) = enumerate_dir(&dir) else {
            continue;
        };
        for entry in entries {
            if entry.is_dir || entry.name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            let full_path = dir.join(&entry.name);
            let is_lnk = entry
                .name
                .rsplit('.')
                .next()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("lnk"));

            let (command, target_path, target_exists) = if is_lnk {
                match resolve_lnk_info(&full_path) {
                    Ok(Some(info)) => {
                        let expanded_target = info
                            .target
                            .as_ref()
                            .map(|p| expand_env(&p.to_string_lossy()))
                            .unwrap_or_default();
                        let target_p = if expanded_target.trim().is_empty() {
                            None
                        } else {
                            Some(PathBuf::from(expanded_target.trim()))
                        };
                        let cmd = if info.arguments.trim().is_empty() {
                            format!("\"{}\"", expanded_target.trim())
                        } else {
                            format!("\"{}\" {}", expanded_target.trim(), info.arguments.trim())
                        };
                        let exists = target_p.as_ref().is_some_and(|p| p.exists());
                        (cmd, target_p, exists)
                    }
                    _ => (full_path.display().to_string(), None, false),
                }
            } else {
                (
                    full_path.display().to_string(),
                    Some(full_path.clone()),
                    full_path.exists(),
                )
            };

            let display_name = Path::new(&entry.name)
                .file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| entry.name.clone());

            let enabled = match &approved_key {
                Some(ak) => query_startup_approved_at(
                    &user_ctx,
                    ak.hive,
                    ak.view,
                    &ak.key_path,
                    &entry.name,
                )
                .map(|st| st.enabled)
                .unwrap_or(true),
                None => true,
            };

            let id = format!(
                "folder:{}",
                full_path.to_string_lossy().to_ascii_lowercase()
            );
            out.push(StartupItem {
                id,
                name: display_name,
                command,
                target_path,
                target_exists,
                publisher: None,
                signature_status: SignatureStatus::Unknown,
                associated_app_name: None,
                enabled,
                source_label: label.clone(),
                source_kind: StartupSourceKind::StartupFolder,
                location: LeftoverLocation::Path(full_path),
                needs_elevation,
                approved_key: approved_key.clone(),
                approved_value_name: if approved_key.is_some() {
                    Some(entry.name)
                } else {
                    None
                },
                delayed_auto_start: false,
            });
        }
    }
}

fn collect_scheduled_task_items(out: &mut Vec<StartupItem>) {
    let Ok((_com, service)) = connect_task_service() else {
        return;
    };
    let root_bstr = BSTR::from("\\");
    // SAFETY: `service` 已成功连接到本地 Task Scheduler。
    let Ok(root) = (unsafe { service.GetFolder(&root_bstr) }) else {
        return;
    };

    let mut stack = vec![root];
    let mut folders_visited = 0usize;
    let mut tasks_visited = 0usize;

    while let Some(folder) = stack.pop() {
        folders_visited += 1;
        if folders_visited > 256 || tasks_visited >= 2000 {
            break;
        }

        // SAFETY: `TASK_ENUM_HIDDEN` 为合法枚举标志。
        if let Ok(tasks) = unsafe { folder.GetTasks(TASK_ENUM_HIDDEN.0) }
            && let Ok(count) = unsafe { tasks.Count() }
        {
            for idx in 1..=count {
                if tasks_visited >= 2000 {
                    break;
                }
                tasks_visited += 1;
                let var_idx = variant_i32(idx);
                // SAFETY: `idx` 在 `1..=count` 有效范围内。
                let Ok(task) = (unsafe { tasks.get_Item(&var_idx) }) else {
                    continue;
                };
                if let Some(item) = inspect_startup_task(&task) {
                    out.push(item);
                }
            }
        }

        // SAFETY: 获取任务文件夹下属子文件夹集合。
        if let Ok(subfolders) = unsafe { folder.GetFolders(0) }
            && let Ok(fcount) = unsafe { subfolders.Count() }
        {
            for idx in 1..=fcount {
                let var_idx = variant_i32(idx);
                // SAFETY: `idx` 在 `1..=fcount` 有效范围内。
                if let Ok(sub) = unsafe { subfolders.get_Item(&var_idx) } {
                    stack.push(sub);
                }
            }
        }
    }
}

fn inspect_startup_task(task: &IRegisteredTask) -> Option<StartupItem> {
    // SAFETY: 读取只读 COM 属性 `Path`。
    let task_path = bstr_to_string(&unsafe { task.Path() }.ok()?);
    let trimmed_path = task_path.trim();
    if trimmed_path.is_empty() {
        return None;
    }

    // 过滤内置 `\Microsoft\Windows\*` 系统基础设施计划任务，防止列表充斥上百条操作系统后台任务
    let lower_task_path = trimmed_path.to_ascii_lowercase();
    if lower_task_path.starts_with(r"\microsoft\windows\") {
        return None;
    }

    // SAFETY: 读取只读 COM 属性 `Definition`。
    let def = unsafe { task.Definition() }.ok()?;
    // SAFETY: 读取只读 `ITriggerCollection`。
    let triggers = unsafe { def.Triggers() }.ok()?;
    let mut trig_count = 0i32;
    // SAFETY: `trig_count` 为有效的栈上输出变量。
    if unsafe { triggers.Count(&mut trig_count) }.is_err() || trig_count <= 0 {
        return None;
    }

    let mut has_boot = false;
    let mut has_logon = false;
    for idx in 1..=trig_count {
        // SAFETY: `get_Item` 使用 1-based 索引。
        let Ok(trig) = (unsafe { triggers.get_Item(idx) }) else {
            continue;
        };
        let mut ttype = TASK_TRIGGER_TYPE2(0);
        // SAFETY: `ttype` 为有效栈上枚举。
        if unsafe { trig.Type(&mut ttype) }.is_ok() {
            if ttype == TASK_TRIGGER_BOOT {
                has_boot = true;
            } else if ttype == TASK_TRIGGER_LOGON {
                has_logon = true;
            }
        }
    }

    if !has_boot && !has_logon {
        return None;
    }

    let mut command = String::new();
    let mut target_path = None;

    let mut action_count = 0i32;
    // SAFETY: 读取只读 `Actions` 集合。
    if let Ok(actions) = unsafe { def.Actions() }
        && unsafe { actions.Count(&mut action_count) }.is_ok()
    {
        for idx in 1..=action_count {
            // SAFETY: 1-based 索引 `idx` 有效。
            let Ok(action) = (unsafe { actions.get_Item(idx) }) else {
                continue;
            };
            let mut atype = TASK_ACTION_EXEC;
            // SAFETY: `atype` 为栈上可写变量。
            if unsafe { action.Type(&mut atype) }.is_err() || atype != TASK_ACTION_EXEC {
                continue;
            }
            let Ok(exec) = action.cast::<IExecAction>() else {
                continue;
            };
            let mut p_bstr = BSTR::default();
            let mut a_bstr = BSTR::default();
            // SAFETY: 传入有效栈上 `BSTR`。
            let _ = unsafe { exec.Path(&mut p_bstr) };
            // SAFETY: 同上。
            let _ = unsafe { exec.Arguments(&mut a_bstr) };
            let raw_exe = bstr_to_string(&p_bstr);
            let raw_args = bstr_to_string(&a_bstr);
            if !raw_exe.trim().is_empty() {
                command = if raw_args.trim().is_empty() {
                    raw_exe.trim().to_owned()
                } else {
                    format!("{} {}", raw_exe.trim(), raw_args.trim())
                };
                target_path = resolve_command_target_path(&raw_exe);
                break;
            }
        }
    }

    if command.is_empty() {
        // 回退 XML 解析，确保隐藏/特殊任务动作也能展示
        // SAFETY: 读取任务 XML 定义文本。
        if let Ok(xml_bstr) = unsafe { task.Xml() } {
            let xml = bstr_to_string(&xml_bstr);
            if let Some((exec_cmd, exec_args, _wd)) =
                parse_exec_actions_from_task_xml(&xml).into_iter().next()
            {
                command = if exec_args.trim().is_empty() {
                    exec_cmd.clone()
                } else {
                    format!("{} {}", exec_cmd, exec_args)
                };
                target_path = resolve_command_target_path(&exec_cmd);
            }
        }
    }

    if command.is_empty() {
        return None;
    }

    // SAFETY: 读取只读 COM 属性 `Enabled`。
    let enabled = unsafe { task.Enabled() }
        .map(|v| v.as_bool())
        .unwrap_or(true);

    // SAFETY: 读取任务名称属性。
    let task_name = unsafe { task.Name() }
        .map(|b| bstr_to_string(&b))
        .unwrap_or_else(|_| {
            trimmed_path
                .rsplit('\\')
                .next()
                .unwrap_or(trimmed_path)
                .to_owned()
        });

    let trigger_desc = match (has_boot, has_logon) {
        (true, true) => "计划任务（开机/登录）",
        (true, false) => "计划任务（开机自启）",
        (false, true) => "计划任务（登录自启）",
        (false, false) => "计划任务",
    };

    let target_exists = target_path.as_ref().is_some_and(|p| p.exists());

    Some(StartupItem {
        id: format!("task:{lower_task_path}"),
        name: task_name,
        command: command.clone(),
        target_path,
        target_exists,
        publisher: None,
        signature_status: SignatureStatus::Unknown,
        associated_app_name: None,
        enabled,
        source_label: trigger_desc.to_owned(),
        source_kind: StartupSourceKind::ScheduledTask,
        location: LeftoverLocation::ScheduledTask {
            task_path: trimmed_path.to_owned(),
            action_summary: command,
        },
        needs_elevation: true,
        approved_key: None,
        approved_value_name: None,
        delayed_auto_start: false,
    })
}

struct ServiceStartupConfig {
    start_type: u32,
    delayed_auto_start: bool,
    binary_path: String,
    display_name: String,
}

fn query_service_startup_config(svc: SC_HANDLE) -> Option<ServiceStartupConfig> {
    let mut bytes_needed = 0u32;
    // SAFETY: 首次传入空缓冲仅探测所需字节大小。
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

    // SAFETY: `QueryServiceConfigW` 成功填充 `QUERY_SERVICE_CONFIGW` 及尾部字符串池。
    let cfg = unsafe { &*cfg_ptr };
    let start_type = cfg.dwStartType.0;
    let binary_path = svc_pwstr_to_string(cfg.lpBinaryPathName);
    let display_name = svc_pwstr_to_string(cfg.lpDisplayName);

    let mut delayed_info = SERVICE_DELAYED_AUTO_START_INFO::default();
    let mut needed2 = 0u32;
    // SAFETY: `delayed_info` 为栈上可写结构，`u8` 切片长度精确匹配该结构体。
    let delayed_slice = unsafe {
        std::slice::from_raw_parts_mut(
            (&mut delayed_info as *mut SERVICE_DELAYED_AUTO_START_INFO).cast::<u8>(),
            std::mem::size_of::<SERVICE_DELAYED_AUTO_START_INFO>(),
        )
    };
    // SAFETY: 读取可选的延迟自动启动属性；失败时默认 false。
    let delayed_auto_start = unsafe {
        QueryServiceConfig2W(
            svc,
            SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
            Some(delayed_slice),
            &mut needed2,
        )
    }
    .is_ok()
        && delayed_info.fDelayedAutostart.as_bool();

    Some(ServiceStartupConfig {
        start_type,
        delayed_auto_start,
        binary_path,
        display_name,
    })
}

fn collect_auto_service_items(store: &StartupDisabledServicesStore) -> Vec<StartupItem> {
    // SAFETY: 仅请求只读服务枚举权限。
    let Ok(raw_scm) =
        (unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ENUMERATE_SERVICE) })
    else {
        return Vec::new();
    };
    let Some(scm) = ScHandleGuard::from_handle(raw_scm) else {
        return Vec::new();
    };

    let Ok(services) = enum_all_services(scm.raw()) else {
        return Vec::new();
    };
    let sys_root = default_system_root();
    let mut items = Vec::new();

    for svc in services {
        if is_driver_service_type(svc.service_type) {
            continue;
        }
        let svc_h = HSTRING::from(svc.service_name.as_str());
        // SAFETY: 只读查询单个服务配置。
        let Ok(raw_svc) = (unsafe { OpenServiceW(scm.raw(), &svc_h, SERVICE_QUERY_CONFIG) }) else {
            continue;
        };
        let Some(svc_guard) = ScHandleGuard::from_handle(raw_svc) else {
            continue;
        };
        let Some(cfg) = query_service_startup_config(svc_guard.raw()) else {
            continue;
        };

        let tracked_disabled = store.get(&svc.service_name);
        let is_auto = cfg.start_type == SERVICE_AUTO_START.0;
        if !is_auto && tracked_disabled.is_none() {
            continue;
        }

        let enabled = is_auto;
        let parsed = parse_service_image_path(&cfg.binary_path, &sys_root);
        let target_path = parsed.as_ref().and_then(|p| {
            if p.is_svchost {
                resolve_svchost_service_dll(&svc.service_name, &sys_root)
                    .or_else(|| Some(p.executable_path.clone()))
            } else {
                Some(p.executable_path.clone())
            }
        });

        let target_exists = target_path.as_ref().is_some_and(|p| p.exists());
        let display_name = if cfg.display_name.trim().is_empty() {
            svc.display_name.clone()
        } else {
            cfg.display_name.clone()
        };

        items.push(StartupItem {
            id: format!("svc:{}", svc.service_name.to_ascii_lowercase()),
            name: display_name.clone(),
            command: cfg.binary_path.clone(),
            target_path,
            target_exists,
            publisher: None,
            signature_status: SignatureStatus::Unknown,
            associated_app_name: None,
            enabled,
            source_label: if enabled {
                if cfg.delayed_auto_start {
                    "第三方系统服务（延迟自动）".to_owned()
                } else {
                    "第三方系统服务（自动）".to_owned()
                }
            } else {
                "第三方系统服务（已禁用自启）".to_owned()
            },
            source_kind: StartupSourceKind::AutoService,
            location: LeftoverLocation::Service {
                name: svc.service_name.clone(),
                display_name,
                service_type: svc.service_type,
                is_driver: false,
                binary_path: cfg.binary_path,
            },
            needs_elevation: true,
            approved_key: None,
            approved_value_name: None,
            delayed_auto_start: tracked_disabled
                .map(|r| r.original_delayed_auto_start)
                .unwrap_or(cfg.delayed_auto_start),
        });
    }

    items
}

/// 查询指定 `StartupApproved` 注册表键下的 12 字节状态值。
pub fn query_startup_approved_at(
    user_ctx: &UserContext,
    hive: RegistryHive,
    view: RegistryView,
    approved_key_path: &str,
    value_name: &str,
) -> Option<StartupApprovedState> {
    let key = open_reg_key_with_ctx(user_ctx, hive, view, approved_key_path, false, false).ok()?;
    let val_h = HSTRING::from(value_name);
    let mut reg_type = REG_VALUE_TYPE(0);
    let mut buf = [0u8; 64];
    let mut len = buf.len() as u32;
    // SAFETY: `key.as_raw()` 为有效只读 `HKEY`，`buf` 与 `len` 均为有效栈缓冲。
    let err = unsafe {
        RegQueryValueExW(
            HKEY(key.as_raw()),
            &val_h,
            None,
            Some(&mut reg_type as *mut _),
            Some(buf.as_mut_ptr()),
            Some(&mut len),
        )
    };
    if err.0 != 0 {
        return None;
    }
    let slice = buf.get(..(len as usize).min(buf.len()))?;
    parse_startup_approved_bytes(slice)
}

/// 在指定注册表视图与 `StartupApproved` 键写入 12 字节状态（`[0x02, 0..0]` 或 `[0x03, 0, 0, 0, <FILETIME LE>]`）。
///
/// 单元测试请传入 `HKCU\Software\FastUninstallerTest\<id>\StartupApproved\...` 与 `client = None`。
#[allow(clippy::too_many_arguments)]
pub fn set_startup_approved_at(
    user_ctx: &UserContext,
    hive: RegistryHive,
    view: RegistryView,
    approved_key_path: &str,
    value_name: &str,
    enabled: bool,
    dry_run: bool,
    client: Option<&ElevatedClient>,
) -> Result<(bool, [u8; STARTUP_APPROVED_BYTE_LEN]), StartupError> {
    if value_name.trim().is_empty() {
        return Err(StartupError::InvalidArgument(
            "StartupApproved 键值名不能为空".to_owned(),
        ));
    }
    let payload = if enabled {
        encode_startup_approved_enabled()
    } else {
        encode_startup_approved_disabled(current_windows_filetime_u64())
    };
    if dry_run {
        return Ok((false, payload));
    }

    match open_reg_key_with_ctx(user_ctx, hive, view, approved_key_path, true, true) {
        Ok(key) => {
            let val_h = HSTRING::from(value_name);
            // SAFETY: `key.as_raw()` 为有效可写 `HKEY`，`payload` 为存活的 12 字节切片。
            let err = unsafe {
                RegSetValueExW(HKEY(key.as_raw()), &val_h, None, REG_BINARY, Some(&payload))
            };
            if err.0 == 0 {
                Ok((false, payload))
            } else {
                let st_err = StartupError::from_win32_code("RegSetValueExW(StartupApproved)", err);
                if st_err.is_access_denied()
                    && let Some(c) = client
                {
                    let used = delegate_startup_approved_to_worker(
                        c,
                        hive,
                        view,
                        approved_key_path,
                        value_name,
                        enabled,
                        dry_run,
                    )?;
                    return Ok((used, payload));
                }
                Err(st_err)
            }
        }
        Err(err) => {
            let code = err.code().0 as u32;
            let is_denied = code == 5 || (code & 0xFFFF) == 5 || (code as i32) == -2147024891;
            if is_denied && let Some(c) = client {
                let used = delegate_startup_approved_to_worker(
                    c,
                    hive,
                    view,
                    approved_key_path,
                    value_name,
                    enabled,
                    dry_run,
                )?;
                return Ok((used, payload));
            }
            if is_denied {
                return Err(StartupError::ElevationRequired(format!(
                    "修改系统级 StartupApproved（{approved_key_path}）需要管理员权限"
                )));
            }
            Err(StartupError::from_win_error(
                "RegCreateKeyExW(StartupApproved)",
                err,
            ))
        }
    }
}

fn delegate_startup_approved_to_worker(
    client: &ElevatedClient,
    hive: RegistryHive,
    view: RegistryView,
    key_path: &str,
    value_name: &str,
    enabled: bool,
    dry_run: bool,
) -> Result<bool, StartupError> {
    let resp = client.call(Request::StartupSetApproved {
        hive,
        view,
        key_path: key_path.to_owned(),
        value_name: value_name.to_owned(),
        enabled,
        dry_run,
    })?;
    match resp {
        Response::StartupOpResult {
            succeeded: true, ..
        } => Ok(true),
        Response::StartupOpResult {
            succeeded: false,
            message,
        } => Err(StartupError::ElevationRequired(message)),
        Response::Error { message, .. } => Err(StartupError::ElevationRequired(message)),
        other => Err(StartupError::UnsupportedOperation(format!(
            "Worker 返回非预期启动项状态响应：{other:?}"
        ))),
    }
}

/// 切换启动项启用/禁用状态（使用默认服务禁用记录持久化路径）。
pub fn set_startup_item_enabled(
    item: &StartupItem,
    enabled: bool,
    dry_run: bool,
    client: Option<&ElevatedClient>,
) -> Result<StartupToggleOutcome, StartupError> {
    set_startup_item_enabled_with_store(
        item,
        enabled,
        dry_run,
        client,
        &StartupDisabledServicesStore::default_path(),
    )
}

/// 切换启动项启用/禁用状态（支持显式指定服务禁用状态文件，便于单测隔离）。
pub fn set_startup_item_enabled_with_store(
    item: &StartupItem,
    enabled: bool,
    dry_run: bool,
    client: Option<&ElevatedClient>,
    store_path: &Path,
) -> Result<StartupToggleOutcome, StartupError> {
    let user_ctx = UserContext::capture_current().unwrap_or_default();

    match item.source_kind {
        StartupSourceKind::RegistryRun | StartupSourceKind::StartupFolder => {
            let Some(approved_key) = &item.approved_key else {
                return Err(StartupError::UnsupportedOperation(
                    "RunOnce 属于一次性启动项，不支持 StartupApproved 启用/禁用切换；如需清理请使用“删除”（支持隔离区还原）".to_owned(),
                ));
            };
            let Some(val_name) = &item.approved_value_name else {
                return Err(StartupError::InvalidArgument(
                    "启动项缺少对应的 StartupApproved 值名".to_owned(),
                ));
            };

            let (used_elevation, _) = set_startup_approved_at(
                &user_ctx,
                approved_key.hive,
                approved_key.view,
                &approved_key.key_path,
                val_name,
                enabled,
                dry_run,
                client,
            )?;

            Ok(StartupToggleOutcome {
                id: item.id.clone(),
                enabled,
                dry_run,
                used_elevation,
                message: if dry_run {
                    format!(
                        "[演练] 拟将启动项「{}」切换为{}",
                        item.name,
                        if enabled { "启用" } else { "禁用" }
                    )
                } else {
                    format!(
                        "已将启动项「{}」{}",
                        item.name,
                        if enabled { "启用" } else { "禁用" }
                    )
                },
            })
        }
        StartupSourceKind::ScheduledTask => {
            let LeftoverLocation::ScheduledTask { task_path, .. } = &item.location else {
                return Err(StartupError::InvalidArgument(
                    "计划任务启动项缺少有效任务路径".to_owned(),
                ));
            };
            let used_elevation = set_scheduled_task_enabled(task_path, enabled, dry_run, client)?;
            Ok(StartupToggleOutcome {
                id: item.id.clone(),
                enabled,
                dry_run,
                used_elevation,
                message: if dry_run {
                    format!(
                        "[演练] 拟将计划任务「{}」{}",
                        task_path,
                        if enabled { "启用" } else { "禁用" }
                    )
                } else {
                    format!(
                        "已{}计划任务「{}」",
                        if enabled { "启用" } else { "禁用" },
                        task_path
                    )
                },
            })
        }
        StartupSourceKind::AutoService => {
            let LeftoverLocation::Service { name, .. } = &item.location else {
                return Err(StartupError::InvalidArgument(
                    "系统服务启动项缺少服务名".to_owned(),
                ));
            };
            let (clean_name, _) = validate_and_normalize_service_name(name)?;
            let mut store = StartupDisabledServicesStore::load_from(store_path);

            let (target_start_type, restore_delayed) = if enabled {
                if let Some(prev) = store.get(&clean_name) {
                    (prev.original_start_type, prev.original_delayed_auto_start)
                } else {
                    (SERVICE_AUTO_START.0, item.delayed_auto_start)
                }
            } else {
                (SERVICE_DEMAND_START.0, false)
            };

            let prev_cfg = query_service_config_by_name(&clean_name);
            let used_elevation = set_service_start_type_local_or_worker(
                &clean_name,
                target_start_type,
                restore_delayed,
                dry_run,
                client,
            )?;

            if !dry_run {
                if enabled {
                    let _ = store.take(&clean_name);
                } else {
                    let orig_type = prev_cfg
                        .as_ref()
                        .map(|c| c.start_type)
                        .unwrap_or(SERVICE_AUTO_START.0);
                    let orig_delayed = prev_cfg
                        .as_ref()
                        .map(|c| c.delayed_auto_start)
                        .unwrap_or(item.delayed_auto_start);
                    store.insert(StartupDisabledServiceRecord {
                        service_name: clean_name.clone(),
                        original_start_type: orig_type,
                        original_delayed_auto_start: orig_delayed,
                        disabled_at_epoch: current_unix_epoch_secs(),
                    });
                }
                store.save_to(store_path)?;
            }

            Ok(StartupToggleOutcome {
                id: item.id.clone(),
                enabled,
                dry_run,
                used_elevation,
                message: if dry_run {
                    format!(
                        "[演练] 拟将服务「{}」启动类型设置为{}",
                        clean_name,
                        if enabled { "自动" } else { "手动" }
                    )
                } else {
                    format!(
                        "已将服务「{}」设置为{}",
                        clean_name,
                        if enabled {
                            "自动启动"
                        } else {
                            "手动启动（已禁用自启）"
                        }
                    )
                },
            })
        }
    }
}

fn query_service_config_by_name(service_name: &str) -> Option<ServiceStartupConfig> {
    // SAFETY: 打开本地 SCM 连接。
    let raw_scm =
        unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }.ok()?;
    let scm = ScHandleGuard::from_handle(raw_scm)?;
    let svc_h = HSTRING::from(service_name);
    // SAFETY: 只读查询单个服务配置。
    let raw_svc = unsafe { OpenServiceW(scm.raw(), &svc_h, SERVICE_QUERY_CONFIG) }.ok()?;
    let svc = ScHandleGuard::from_handle(raw_svc)?;
    query_service_startup_config(svc.raw())
}

fn is_protected_system_startup_item(item: &StartupItem, sys_root: &Path) -> bool {
    match item.source_kind {
        StartupSourceKind::AutoService => is_microsoft_or_system_service(item, sys_root),
        StartupSourceKind::ScheduledTask => {
            if let LeftoverLocation::ScheduledTask { task_path, .. } = &item.location {
                split_task_path(task_path)
                    .map(|(folder, _)| is_protected_system_task_folder(&folder))
                    .unwrap_or(true)
            } else {
                false
            }
        }
        StartupSourceKind::RegistryRun => {
            let name_lower = item.name.trim().to_ascii_lowercase();
            if matches!(
                name_lower.as_str(),
                "securityhealth" | "windowsdefender" | "windows security" | "ctfmon"
            ) {
                return true;
            }
            if let Some(path) = &item.target_path
                && let Ok(norm) = normalize_path(path)
            {
                let s = norm.as_str().to_ascii_lowercase();
                let sys_lower = sys_root
                    .to_string_lossy()
                    .trim_end_matches('\\')
                    .to_ascii_lowercase();
                let in_system_bin = s.starts_with(&format!(r"{sys_lower}\system32\"))
                    || s.starts_with(&format!(r"{sys_lower}\syswow64\"))
                    || s.contains(r"\windows defender\")
                    || s.contains(r"\windows security\");
                if in_system_bin && item.signature_status != SignatureStatus::Unsigned {
                    return true;
                }
                if CoreWhitelist::new_builtin().check_path(&norm).is_some()
                    && item.signature_status != SignatureStatus::Unsigned
                {
                    return true;
                }
            }
            false
        }
        StartupSourceKind::StartupFolder => false,
    }
}

fn set_scheduled_task_enabled(
    task_path: &str,
    enabled: bool,
    dry_run: bool,
    client: Option<&ElevatedClient>,
) -> Result<bool, StartupError> {
    let trimmed = task_path.trim();
    if trimmed.is_empty() || !trimmed.starts_with('\\') {
        return Err(StartupError::InvalidArgument(format!(
            "计划任务路径必须以 \\ 开头：{task_path}"
        )));
    }
    let (folder, _) =
        split_task_path(trimmed).map_err(|e| StartupError::InvalidArgument(e.to_string()))?;
    if is_protected_system_task_folder(&folder) {
        return Err(StartupError::InvalidArgument(format!(
            "禁止修改受保护的 Windows 系统计划任务：{trimmed}"
        )));
    }
    if dry_run {
        return Ok(false);
    }

    match try_set_task_enabled_local(trimmed, enabled) {
        Ok(()) => Ok(false),
        Err(err) if err.is_access_denied() => {
            if let Some(c) = client {
                let resp = c.call(Request::StartupSetTaskEnabled {
                    task_path: trimmed.to_owned(),
                    enabled,
                    dry_run: false,
                })?;
                return match resp {
                    Response::StartupOpResult {
                        succeeded: true, ..
                    } => Ok(true),
                    Response::StartupOpResult {
                        succeeded: false,
                        message,
                    } => Err(StartupError::ElevationRequired(message)),
                    Response::Error { message, .. } => {
                        Err(StartupError::ElevationRequired(message))
                    }
                    other => Err(StartupError::UnsupportedOperation(format!(
                        "Worker 返回非预期计划任务响应：{other:?}"
                    ))),
                };
            }
            Err(StartupError::ElevationRequired(format!(
                "修改计划任务 {trimmed} 状态需要管理员权限"
            )))
        }
        Err(err) => Err(err),
    }
}

fn try_set_task_enabled_local(task_path: &str, enabled: bool) -> Result<(), StartupError> {
    let (_com, service) = connect_task_service().map_err(StartupError::InvalidArgument)?;
    let root_bstr = BSTR::from("\\");
    // SAFETY: `service` 已连接本地 Task Scheduler。
    let root: ITaskFolder =
        unsafe { service.GetFolder(&root_bstr) }.map_err(|e| StartupError::Com {
            context: "ITaskService::GetFolder(\\)",
            hr: e.code().0,
            message: e.message(),
        })?;
    let rel = task_path.trim_start_matches('\\');
    let path_bstr = BSTR::from(rel);
    // SAFETY: `rel` 为相对根文件夹的规范化任务路径。
    let task: IRegisteredTask = match unsafe { root.GetTask(&path_bstr) } {
        Ok(t) => t,
        Err(e) => {
            let hr_u32 = e.code().0 as u32;
            if is_task_not_found_hr(hr_u32) {
                return Err(StartupError::InvalidArgument(format!(
                    "未找到计划任务：{task_path}"
                )));
            }
            if is_access_denied_hr(hr_u32) {
                return Err(StartupError::Com {
                    context: "ITaskFolder::GetTask",
                    hr: e.code().0,
                    message: e.message(),
                });
            }
            return Err(StartupError::Com {
                context: "ITaskFolder::GetTask",
                hr: e.code().0,
                message: e.message(),
            });
        }
    };

    // SAFETY: 修改计划任务自身的启用/禁用标志。
    unsafe { task.SetEnabled(VARIANT_BOOL::from(enabled)) }.map_err(|e| StartupError::Com {
        context: "IRegisteredTask::put_Enabled",
        hr: e.code().0,
        message: e.message(),
    })?;
    let _ = VARIANT::default();
    Ok(())
}

fn set_service_start_type_local_or_worker(
    service_name: &str,
    start_type: u32,
    delayed_auto_start: bool,
    dry_run: bool,
    client: Option<&ElevatedClient>,
) -> Result<bool, StartupError> {
    if dry_run {
        return Ok(false);
    }

    match try_set_service_start_type_local(service_name, start_type, delayed_auto_start) {
        Ok(()) => Ok(false),
        Err(err) if err.is_access_denied() => {
            if let Some(c) = client {
                let resp = c.call(Request::StartupSetServiceStartType {
                    service_name: service_name.to_owned(),
                    start_type,
                    delayed_auto_start,
                    dry_run: false,
                })?;
                return match resp {
                    Response::StartupOpResult {
                        succeeded: true, ..
                    } => Ok(true),
                    Response::StartupOpResult {
                        succeeded: false,
                        message,
                    } => Err(StartupError::ElevationRequired(message)),
                    Response::Error { message, .. } => {
                        Err(StartupError::ElevationRequired(message))
                    }
                    other => Err(StartupError::UnsupportedOperation(format!(
                        "Worker 返回非预期服务配置响应：{other:?}"
                    ))),
                };
            }
            Err(StartupError::ElevationRequired(format!(
                "修改系统服务 {service_name} 启动方式需要管理员权限"
            )))
        }
        Err(err) => Err(err),
    }
}

fn try_set_service_start_type_local(
    service_name: &str,
    start_type: u32,
    delayed_auto_start: bool,
) -> Result<(), StartupError> {
    let (clean, _) = validate_and_normalize_service_name(service_name)?;
    validate_service_mutation_allowed(&clean, false)?;
    // SAFETY: 打开本地服务控制管理器用于连接。
    let raw_scm: SC_HANDLE =
        unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
            .map_err(|e| StartupError::from_win_error("OpenSCManagerW(connect)", e))?;
    let scm = ScHandleGuard::from_handle(raw_scm)
        .ok_or_else(|| StartupError::InvalidArgument("OpenSCManagerW 返回无效句柄".to_owned()))?;

    let svc_h = HSTRING::from(clean.as_str());
    // SAFETY: `scm.raw()` 为有效 SCM 句柄，仅请求 `SERVICE_CHANGE_CONFIG` 变更启动类型。
    let raw_svc: SC_HANDLE = unsafe { OpenServiceW(scm.raw(), &svc_h, SERVICE_CHANGE_CONFIG) }
        .map_err(|e| StartupError::from_win_error("OpenServiceW(SERVICE_CHANGE_CONFIG)", e))?;
    let svc = ScHandleGuard::from_handle(raw_svc)
        .ok_or_else(|| StartupError::InvalidArgument("OpenServiceW 返回无效句柄".to_owned()))?;

    // SAFETY: 仅更新 `dwStartType`，其余参数传 `SERVICE_NO_CHANGE` / `None`。
    unsafe {
        ChangeServiceConfigW(
            svc.raw(),
            ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
            SERVICE_START_TYPE(start_type),
            SERVICE_ERROR(SERVICE_NO_CHANGE),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
    }
    .map_err(|e| StartupError::from_win_error("ChangeServiceConfigW", e))?;

    if start_type == SERVICE_AUTO_START.0 {
        let mut info = SERVICE_DELAYED_AUTO_START_INFO {
            fDelayedAutostart: delayed_auto_start.into(),
        };
        // SAFETY: `info` 指向有效的 `SERVICE_DELAYED_AUTO_START_INFO` 栈结构。
        let _ = unsafe {
            ChangeServiceConfig2W(
                svc.raw(),
                SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
                Some((&mut info as *mut SERVICE_DELAYED_AUTO_START_INFO).cast()),
            )
        };
    }

    Ok(())
}

/// 供提权 Worker 调用：修改指定 `StartupApproved` 12 字节状态。
pub fn worker_exec_startup_set_approved(
    user_ctx: &UserContext,
    hive: RegistryHive,
    view: RegistryView,
    key_path: &str,
    value_name: &str,
    enabled: bool,
    dry_run: bool,
) -> Result<Response, StartupError> {
    if hive == RegistryHive::Hkcu {
        crate::ipc::pipe::validate_sid_str(&user_ctx.user_sid).map_err(|_| {
            StartupError::InvalidArgument(format!(
                "提权 Worker 写入 HKCU StartupApproved 必须提供合法用户 SID，已拒绝：{:?}",
                user_ctx.user_sid
            ))
        })?;
    }
    let norm_path = validate_and_normalize_reg_value_parent(hive, key_path)?;
    let lower = norm_path.to_ascii_lowercase();
    if !lower.ends_with(r"\explorer\startupapproved\run")
        && !lower.ends_with(r"\explorer\startupapproved\run32")
        && !lower.ends_with(r"\explorer\startupapproved\startupfolder")
    {
        return Err(StartupError::InvalidArgument(format!(
            "Worker 仅允许写入 StartupApproved 路径，已拒绝：{norm_path}"
        )));
    }
    let (_, payload) = set_startup_approved_at(
        user_ctx, hive, view, &norm_path, value_name, enabled, dry_run, None,
    )?;
    Ok(Response::StartupOpResult {
        succeeded: true,
        message: if dry_run {
            format!(
                "[演练] 拟写入 StartupApproved「{value_name}」（{:02x?}）",
                &payload[..4]
            )
        } else {
            format!("已更新 StartupApproved「{value_name}」状态")
        },
    })
}

/// 供提权 Worker 调用：启用或禁用计划任务。
pub fn worker_exec_startup_set_task_enabled(
    task_path: &str,
    enabled: bool,
    dry_run: bool,
) -> Result<Response, StartupError> {
    let _ = set_scheduled_task_enabled(task_path, enabled, dry_run, None)?;
    Ok(Response::StartupOpResult {
        succeeded: true,
        message: if dry_run {
            format!(
                "[演练] 拟{}计划任务 {task_path}",
                if enabled { "启用" } else { "禁用" }
            )
        } else {
            format!(
                "已{}计划任务 {task_path}",
                if enabled { "启用" } else { "禁用" }
            )
        },
    })
}

/// 供提权 Worker 调用：修改系统服务启动类型。
pub fn worker_exec_startup_set_service_start_type(
    service_name: &str,
    start_type: u32,
    delayed_auto_start: bool,
    dry_run: bool,
) -> Result<Response, StartupError> {
    if start_type != SERVICE_AUTO_START.0 && start_type != SERVICE_DEMAND_START.0 {
        return Err(StartupError::InvalidArgument(format!(
            "Worker 仅允许在自动启动(2)与手动启动(3)间切换服务，已拒绝：{start_type}"
        )));
    }
    let (clean, _) = validate_and_normalize_service_name(service_name)?;
    validate_service_mutation_allowed(&clean, false)?;
    if !dry_run {
        try_set_service_start_type_local(&clean, start_type, delayed_auto_start)?;
    }
    Ok(Response::StartupOpResult {
        succeeded: true,
        message: if dry_run {
            format!("[演练] 拟将服务 {clean} 启动类型设为 {start_type}")
        } else {
            format!("已将服务 {clean} 启动类型更新为 {start_type}")
        },
    })
}

/// 通过 P1-5 自管事务隔离区安全删除指定的启动项（支持撤销中心还原）。
pub fn delete_startup_items(
    items: &[StartupItem],
    dry_run: bool,
    client: Option<&ElevatedClient>,
) -> Result<StartupDeleteReport, StartupError> {
    let cleanup_opts = CleanupOptions {
        delete_mode: DeleteMode::Quarantine,
        dry_run,
        enable_elevated_fallback: client.is_some(),
        ..CleanupOptions::default()
    };
    delete_startup_items_with_options(
        items,
        &cleanup_opts,
        client,
        &StartupDisabledServicesStore::default_path(),
    )
}

/// 通过 P1-5 自管事务隔离区安全删除启动项（支持自定义隔离区目录与禁用服务存储路径）。
pub fn delete_startup_items_with_options(
    items: &[StartupItem],
    cleanup_opts: &CleanupOptions,
    client: Option<&ElevatedClient>,
    disabled_services_store_path: &Path,
) -> Result<StartupDeleteReport, StartupError> {
    let user_ctx = cleanup_opts
        .user_ctx
        .clone()
        .unwrap_or_else(|| UserContext::capture_current().unwrap_or_default());
    let blacklist = KnownFoldersBlacklist::from_user_context(&user_ctx);

    let mut report = StartupDeleteReport {
        deleted_count: 0,
        failed_items: Vec::new(),
        tx_reports: Vec::new(),
    };

    let mut approved: Vec<SafetyApproved<LeftoverItem>> = Vec::new();
    let mut service_names_to_untrack: Vec<String> = Vec::new();

    let virtual_app = InstalledApp {
        key_name: "startup_manager".to_owned(),
        name: "启动项管理器清理".to_owned(),
        scope: Some(Scope::User),
        ..InstalledApp::default()
    };
    let mut safety_ctx = SafetyContext::new(
        virtual_app.clone(),
        vec![virtual_app.clone()],
        Vec::new(),
        blacklist,
        CoreWhitelist::default(),
        user_ctx,
    );
    safety_ctx.is_elevated = is_current_process_elevated();

    let sys_root = default_system_root();

    for item in items {
        if is_protected_system_startup_item(item, &sys_root) {
            report.failed_items.push((
                item.id.clone(),
                format!("启动项「{}」属于受保护的系统核心组件，禁止删除", item.name),
            ));
            continue;
        }
        if item.source_kind == StartupSourceKind::StartupFolder
            && let LeftoverLocation::Path(p) = &item.location
            && let Err(err) =
                verify_path_against_guards(p, &safety_ctx.blacklist, &safety_ctx.whitelist)
        {
            report.failed_items.push((item.id.clone(), err.to_string()));
            continue;
        }

        let kind = match item.source_kind {
            StartupSourceKind::RegistryRun => LeftoverKind::RegValue,
            StartupSourceKind::StartupFolder => {
                if item.name.to_ascii_lowercase().ends_with(".lnk")
                    || matches!(&item.location, LeftoverLocation::Path(p) if p.extension().is_some_and(|e| e.eq_ignore_ascii_case("lnk")))
                {
                    LeftoverKind::Shortcut
                } else {
                    LeftoverKind::File
                }
            }
            StartupSourceKind::ScheduledTask => LeftoverKind::ScheduledTask,
            StartupSourceKind::AutoService => LeftoverKind::Service,
        };

        let size_bytes = match &item.location {
            LeftoverLocation::Path(p) => fs::metadata(p).map(|m| m.len()).unwrap_or(0),
            _ => 0,
        };

        let leftover = LeftoverItem {
            id: item.id.clone(),
            kind,
            location: item.location.clone(),
            size_bytes,
            evidence: Vec::new(),
            confidence: Confidence::High,
            data_nature: DataNature::ProgramResidue,
        };

        let verdict = evaluate_item(&leftover, &safety_ctx);
        match SafetyApproved::try_from_verdict(leftover, &verdict) {
            Ok(ok_item) => {
                if let LeftoverLocation::Service { name, .. } = &item.location {
                    service_names_to_untrack.push(name.clone());
                }
                approved.push(ok_item);
            }
            Err(err) => {
                report.failed_items.push((item.id.clone(), err.to_string()));
            }
        }
    }

    if approved.is_empty() {
        return Ok(report);
    }

    let plan_app = InstalledApp {
        name: if items.len() == 1 {
            format!("启动项 - {}", items[0].name)
        } else {
            format!("批量清理启动项（{} 项）", approved.len())
        },
        ..virtual_app
    };
    let plan = CleanupPlan::from_approved(plan_app, approved);
    let tx_report = execute_cleanup(plan, cleanup_opts, client)?;
    report.deleted_count += tx_report.succeeded_count;
    for it in &tx_report.manifest.items {
        if let Some(msg) = &it.error_message {
            report.failed_items.push((it.id.clone(), msg.clone()));
        }
    }

    if !cleanup_opts.dry_run && !service_names_to_untrack.is_empty() {
        let mut store = StartupDisabledServicesStore::load_from(disabled_services_store_path);
        let mut changed = false;
        for svc_name in service_names_to_untrack {
            if store.take(&svc_name).is_some() {
                changed = true;
            }
        }
        if changed {
            let _ = store.save_to(disabled_services_store_path);
        }
    }

    report.tx_reports.push(tx_report);
    Ok(report)
}

/// 从任意命令行文本（带引号、带参数、含环境变量、裸名如 `notepad.exe`）提取目标文件的绝对路径。
pub(crate) fn resolve_command_target_path(command: &str) -> Option<PathBuf> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return None;
    }

    let (exe_raw, _args) = split_command(trimmed);
    let candidate = if exe_raw.trim().is_empty() {
        trimmed
    } else {
        exe_raw.trim()
    };
    let expanded = expand_env(candidate.trim_matches('"'));
    let clean = expanded.trim();
    if clean.is_empty() {
        return None;
    }

    let path = Path::new(clean);
    if path.is_absolute() {
        return Some(path.to_path_buf());
    }

    resolve_bare_executable_in_system_or_path(clean)
}

pub(crate) fn resolve_bare_executable_in_system_or_path(name: &str) -> Option<PathBuf> {
    if name.contains('\\') || name.contains('/') {
        return None;
    }
    let sys_root = default_system_root();
    let probe_dirs = [
        sys_root.join("System32"),
        sys_root.join("SysWOW64"),
        sys_root,
    ];
    for dir in probe_dirs {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

pub(crate) fn resolve_known_folder(folder_id: &windows::core::GUID) -> Option<PathBuf> {
    // SAFETY: `folder_id` 为静态有效的 `KNOWNFOLDERID`，返回缓冲区由 `CoTaskMemFree` 释放。
    let raw: PWSTR = unsafe { SHGetKnownFolderPath(folder_id, KNOWN_FOLDER_FLAG(0), None) }.ok()?;
    let path_str = pwstr_to_string(raw);
    // SAFETY: `raw.0` 由 `SHGetKnownFolderPath` 通过 COM 任务分配器分配。
    unsafe {
        CoTaskMemFree(Some(raw.0.cast()));
    }
    if path_str.trim().is_empty() {
        None
    } else {
        Some(PathBuf::from(path_str))
    }
}

fn pwstr_to_string(ptr: PWSTR) -> String {
    if ptr.0.is_null() {
        return String::new();
    }
    // SAFETY: `ptr.0` 为以 `\0` 结尾的 Win32 UTF-16 字符串。
    unsafe { ptr.to_string() }.unwrap_or_default()
}

fn env_join(var: &str, suffix: &str) -> Option<PathBuf> {
    let val = std::env::var_os(var)?;
    let base = PathBuf::from(val);
    if base.as_os_str().is_empty() {
        None
    } else {
        Some(base.join(suffix))
    }
}

fn hive_tag(hive: RegistryHive) -> &'static str {
    match hive {
        RegistryHive::Hkcu => "hkcu",
        RegistryHive::Hklm => "hklm",
    }
}

fn view_tag(view: RegistryView) -> &'static str {
    match view {
        RegistryView::Native64 => "64",
        RegistryView::Wow6432 => "32",
        RegistryView::Default => "def",
    }
}

#[cfg(test)]
fn read_raw_startup_approved_bytes(
    user_ctx: &UserContext,
    hive: RegistryHive,
    view: RegistryView,
    key_path: &str,
    value_name: &str,
) -> Option<Vec<u8>> {
    let key = open_reg_key_with_ctx(user_ctx, hive, view, key_path, false, false).ok()?;
    let val_h = HSTRING::from(value_name);
    let mut reg_type = REG_VALUE_TYPE(0);
    let mut buf = vec![0u8; 64];
    let mut len = buf.len() as u32;
    // SAFETY: 测试读取原始字节切片。
    let err = unsafe {
        RegQueryValueExW(
            HKEY(key.as_raw()),
            &val_h,
            None,
            Some(&mut reg_type as *mut _),
            Some(buf.as_mut_ptr()),
            Some(&mut len),
        )
    };
    if err.0 != 0 {
        return None;
    }
    buf.truncate(len as usize);
    Some(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::leftovers::shortcuts::create_test_lnk;
    use crate::quarantine::{ConflictPolicy, RestoreOptions, restore_all_in};
    use std::sync::atomic::{AtomicU64, Ordering};
    use windows_registry::CURRENT_USER;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    struct IsolatedStartupTestEnv {
        reg_root: String,
        temp_dir: PathBuf,
    }

    impl IsolatedStartupTestEnv {
        fn new(prefix: &str) -> Self {
            let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let reg_root = format!(r"Software\FastUninstallerTest\Startup_{prefix}_{pid}_{id}");
            let temp_dir = std::env::temp_dir().join(format!("fu_startup_{prefix}_{pid}_{id}"));
            let _ = fs::remove_dir_all(&temp_dir);
            fs::create_dir_all(&temp_dir).expect("create isolated temp dir");
            Self { reg_root, temp_dir }
        }
    }

    impl Drop for IsolatedStartupTestEnv {
        fn drop(&mut self) {
            if let Ok(parent) = CURRENT_USER.open(r"Software\FastUninstallerTest")
                && let Some(leaf) = self.reg_root.rsplit('\\').next()
            {
                let _ = parent.remove_tree(leaf);
            }
            let _ = fs::remove_dir_all(&self.temp_dir);
        }
    }

    #[test]
    fn startup_approved_12_byte_encoding_and_roundtrip_under_isolated_hkcu() {
        let env = IsolatedStartupTestEnv::new("approved");
        let user_ctx = UserContext::capture_current().unwrap_or_default();

        // 1) 纯内存编码/解析核验
        let enabled_bytes = encode_startup_approved_enabled();
        assert_eq!(enabled_bytes, [0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let st_en = parse_startup_approved_bytes(&enabled_bytes).unwrap();
        assert!(st_en.enabled);
        assert_eq!(st_en.disabled_filetime, 0);

        let ft: u64 = 0x01DB_1234_5678_9ABC;
        let disabled_bytes = encode_startup_approved_disabled(ft);
        assert_eq!(&disabled_bytes[..4], &[0x03, 0, 0, 0]);
        assert_eq!(&disabled_bytes[4..12], &ft.to_le_bytes());
        let st_dis = parse_startup_approved_bytes(&disabled_bytes).unwrap();
        assert!(!st_dis.enabled);
        assert_eq!(st_dis.disabled_filetime, ft);

        // 奇数位 0x07 也应识别为禁用，偶数位 0x06 识别为启用
        assert!(
            !parse_startup_approved_bytes(&[0x07, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0])
                .unwrap()
                .enabled
        );
        assert!(
            parse_startup_approved_bytes(&[0x06, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
                .unwrap()
                .enabled
        );

        // 2) 在隔离测试根写 Run 键与 StartupApproved 禁用 -> 扫描 -> 启用 -> 扫描
        let run_key_path = format!(r"{}\Run", env.reg_root);
        let run_key = CURRENT_USER
            .create(&run_key_path)
            .expect("create isolated Run key");
        let target_exe = env.temp_dir.join("DemoHelper.exe");
        fs::write(&target_exe, b"MZ-demo").expect("write dummy exe");
        run_key
            .set_string(
                "DemoHelper",
                format!("\"{}\" --minimized", target_exe.display()),
            )
            .expect("set Run value");

        let opts = StartupScanOptions {
            include_registry_run: true,
            include_startup_folders: false,
            include_scheduled_tasks: false,
            include_auto_services: false,
            installed_apps: Vec::new(),
            disabled_services_store_path: None,
            test_registry_root: Some(env.reg_root.clone()),
            test_startup_folders: None,
        };

        let items = scan_startup_items(&opts);
        assert_eq!(items.len(), 1);
        assert!(items[0].enabled);
        assert!(items[0].target_exists);

        // dry_run 禁用不落盘
        let store_path = env.temp_dir.join("svc_store.json");
        let dry = set_startup_item_enabled_with_store(&items[0], false, true, None, &store_path)
            .expect("dry run disable");
        assert!(dry.dry_run);
        assert!(scan_startup_items(&opts)[0].enabled);

        // 真正禁用，验证写入 12 字节 [0x03, 0, 0, 0, <non-zero FILETIME>]
        let dis = set_startup_item_enabled_with_store(&items[0], false, false, None, &store_path)
            .expect("disable startup item");
        assert!(!dis.enabled);

        let approved_key_path = format!(r"{}\StartupApproved\Run", env.reg_root);
        let raw_dis = read_raw_startup_approved_bytes(
            &user_ctx,
            RegistryHive::Hkcu,
            RegistryView::Native64,
            &approved_key_path,
            "DemoHelper",
        )
        .expect("StartupApproved written");
        assert_eq!(raw_dis.len(), 12);
        assert_eq!(&raw_dis[..4], &[0x03, 0, 0, 0]);
        assert_ne!(&raw_dis[4..12], &[0u8; 8]);
        assert!(!scan_startup_items(&opts)[0].enabled);

        // 重新启用，验证写入 12 字节 [0x02, 0..0]
        let en = set_startup_item_enabled_with_store(&items[0], true, false, None, &store_path)
            .expect("enable startup item");
        assert!(en.enabled);
        let raw_en = read_raw_startup_approved_bytes(
            &user_ctx,
            RegistryHive::Hkcu,
            RegistryView::Native64,
            &approved_key_path,
            "DemoHelper",
        )
        .expect("StartupApproved re-enabled");
        assert_eq!(raw_en, vec![0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert!(scan_startup_items(&opts)[0].enabled);
    }

    #[test]
    fn startup_folder_lnk_enumeration_toggle_and_quarantine_restore() {
        let env = IsolatedStartupTestEnv::new("folder_quarantine");
        let startup_dir = env.temp_dir.join("StartupDir");
        let app_dir = env.temp_dir.join("DemoApp");
        let quarantine_dir = env.temp_dir.join("Quarantine");
        fs::create_dir_all(&startup_dir).unwrap();
        fs::create_dir_all(&app_dir).unwrap();

        let target_exe = app_dir.join("Widget.exe");
        fs::write(&target_exe, b"MZ-widget").unwrap();

        let lnk_path = startup_dir.join("DemoWidget.lnk");
        create_test_lnk(&lnk_path, &target_exe, None, Some("--tray")).expect("create test .lnk");

        let run_key_path = format!(r"{}\Run", env.reg_root);
        let run_key = CURRENT_USER.create(&run_key_path).unwrap();
        run_key
            .set_string("DemoRegEntry", target_exe.to_string_lossy().as_ref())
            .unwrap();

        let opts = StartupScanOptions {
            include_registry_run: true,
            include_startup_folders: true,
            include_scheduled_tasks: false,
            include_auto_services: false,
            installed_apps: Vec::new(),
            disabled_services_store_path: None,
            test_registry_root: Some(env.reg_root.clone()),
            test_startup_folders: Some(vec![(
                startup_dir.clone(),
                "测试启动文件夹".to_owned(),
                false,
            )]),
        };

        let items = scan_startup_items(&opts);
        assert_eq!(items.len(), 2);

        let lnk_item = items
            .iter()
            .find(|i| i.source_kind == StartupSourceKind::StartupFolder)
            .expect("lnk item found");
        assert_eq!(lnk_item.name, "DemoWidget");
        assert_eq!(lnk_item.target_path.as_deref(), Some(target_exe.as_path()));
        assert!(lnk_item.target_exists);
        assert_eq!(
            lnk_item.approved_value_name.as_deref(),
            Some("DemoWidget.lnk")
        );

        let cleanup_opts = CleanupOptions {
            quarantine_root: Some(quarantine_dir.clone()),
            delete_mode: DeleteMode::Quarantine,
            dry_run: false,
            enable_elevated_fallback: false,
            ..CleanupOptions::default()
        };
        let store_path = env.temp_dir.join("svc_store.json");
        let del_report =
            delete_startup_items_with_options(&items, &cleanup_opts, None, &store_path)
                .expect("quarantine delete startup items");
        assert_eq!(
            del_report.deleted_count, 2,
            "failures: {:?}",
            del_report.failed_items
        );
        assert!(!lnk_path.exists(), ".lnk 应已移入隔离区");
        assert!(scan_startup_items(&opts).is_empty());

        let tx_id = del_report.tx_reports[0].manifest.tx_id.clone();
        let restore_rep = restore_all_in(
            &quarantine_dir,
            &tx_id,
            &RestoreOptions {
                quarantine_root: Some(quarantine_dir.clone()),
                conflict_policy: ConflictPolicy::Overwrite,
                dry_run: false,
                simulate_cross_volume: false,
            },
            None,
        )
        .expect("restore startup items");
        assert_eq!(restore_rep.restored_count, 2);
        assert!(lnk_path.exists(), ".lnk 应已完整还原");
        assert_eq!(scan_startup_items(&opts).len(), 2);
    }

    #[test]
    fn disabled_services_store_roundtrip() {
        let env = IsolatedStartupTestEnv::new("svc_store");
        let path = env.temp_dir.join("disabled_services.json");

        let mut store = StartupDisabledServicesStore::default();
        store.insert(StartupDisabledServiceRecord {
            service_name: "DemoThirdPartySvc".to_owned(),
            original_start_type: 2,
            original_delayed_auto_start: true,
            disabled_at_epoch: 1700000000,
        });
        store.save_to(&path).unwrap();

        let mut loaded = StartupDisabledServicesStore::load_from(&path);
        let rec = loaded
            .get("demothirdpartysvc")
            .expect("case-insensitive lookup");
        assert_eq!(rec.original_start_type, 2);
        assert!(rec.original_delayed_auto_start);

        assert!(loaded.take("DemoThirdPartySvc").is_some());
        assert!(loaded.get("DemoThirdPartySvc").is_none());
    }

    #[test]
    fn worker_exec_startup_approved_requires_valid_sid_for_hkcu() {
        let bad_ctx = UserContext {
            user_sid: "   ".to_owned(),
            ..Default::default()
        };
        let res = worker_exec_startup_set_approved(
            &bad_ctx,
            RegistryHive::Hkcu,
            RegistryView::Native64,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
            "DemoApp",
            false,
            true,
        );
        assert!(
            matches!(res, Err(StartupError::InvalidArgument(_))),
            "HKCU 分支非法或空 SID 必须被拒绝: {res:?}"
        );
    }
}
