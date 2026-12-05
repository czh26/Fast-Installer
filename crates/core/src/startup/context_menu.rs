//! Explorer 右键菜单管理器：`HKCU`/`HKLM\Software\Classes` 静态菜单与 COM Shell 扩展枚举、
//! `@dll,-id` 多语言资源文本解析、非破坏性启用/禁用、断链隔离删除及 `SHChangeNotify` 刷新。

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use windows::Win32::System::Registry::{HKEY, REG_SZ, RegSetValueExW};
use windows::Win32::UI::Shell::{
    SHCNE_ASSOCCHANGED, SHCNF_IDLIST, SHChangeNotify, SHLoadIndirectString,
};
use windows::core::HSTRING;

use crate::cache::{SignatureCache, default_signature_cache_path, signature_cache_key_for_file};
use crate::enrich::verify_file_signature;
use crate::force_clean::locate_installed_app_by_path;
use crate::ipc::client::ElevatedClient;
use crate::ipc::protocol::{RegistryHive, RegistryView, Request, Response, UserContext};
use crate::ipc::validate_and_normalize_reg_path;
use crate::leftovers::services::default_system_root;
use crate::model::{
    Confidence, DataNature, InstalledApp, LeftoverItem, LeftoverKind, LeftoverLocation, Scope,
    SignatureStatus,
};
use crate::quarantine::reg_hive::{is_current_process_elevated, open_reg_key_with_ctx};
use crate::quarantine::{CleanupOptions, CleanupPlan, DeleteMode, TxReport, execute_cleanup};
use crate::safety::{
    CoreWhitelist, KnownFoldersBlacklist, SafetyApproved, SafetyContext, evaluate_item,
};
use crate::uninstall::{expand_env, split_command};

use super::StartupError;
use super::items::{resolve_bare_executable_in_system_or_path, resolve_command_target_path};

/// 合法且受支持枚举/管理的 Explorer 右键菜单相对 `Software\Classes` 的容器路径列表。
pub const CONTEXT_MENU_ALLOWED_CONTAINERS: &[(&str, ContextMenuKind, &str)] = &[
    (
        r"*\shell",
        ContextMenuKind::StaticShell,
        "所有文件右键菜单 (*)",
    ),
    (
        r"*\shellex\ContextMenuHandlers",
        ContextMenuKind::ComHandler,
        "所有文件 COM 扩展 (*)",
    ),
    (
        r"Directory\shell",
        ContextMenuKind::StaticShell,
        "文件夹右键菜单 (Directory)",
    ),
    (
        r"Directory\Background\shell",
        ContextMenuKind::StaticShell,
        "文件夹空白处右键菜单 (Background)",
    ),
    (
        r"Directory\shellex\ContextMenuHandlers",
        ContextMenuKind::ComHandler,
        "文件夹 COM 扩展 (Directory)",
    ),
    (
        r"Directory\Background\shellex\ContextMenuHandlers",
        ContextMenuKind::ComHandler,
        "文件夹空白处 COM 扩展 (Background)",
    ),
    (
        r"Drive\shell",
        ContextMenuKind::StaticShell,
        "磁盘驱动器右键菜单 (Drive)",
    ),
    (
        r"Folder\shell",
        ContextMenuKind::StaticShell,
        "系统 Folder 右键菜单",
    ),
    (
        r"AllFilesystemObjects\shellex\ContextMenuHandlers",
        ContextMenuKind::ComHandler,
        "全部文件系统对象 COM 扩展",
    ),
];

/// 系统级 COM Shell 扩展禁用注册表键（`HKLM` 与 Windows Shell 协议一致）。
pub const SHELL_EXTENSIONS_BLOCKED_KEY: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked";

/// 当前用户级 COM Shell 扩展禁用注册表键（`HKCU`）。
pub const HKCU_SHELL_EXTENSIONS_BLOCKED_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked";

/// 受保护的 Windows 内建核心静态右键菜单路径（相对 `Software\Classes\`，全小写）。
const PROTECTED_SYSTEM_STATIC_MENU_PATHS: &[&str] = &[
    r"folder\shell\open",
    r"folder\shell\explore",
    r"folder\shell\opennewtab",
    r"folder\shell\opennewwindow",
    r"folder\shell\opennewprocess",
    r"folder\shell\pintohome",
    r"*\shell\pintohomefile",
    r"*\shell\removeproperties",
    r"drive\shell\find",
    r"drive\shell\pintohome",
    r"drive\shell\manage-bde",
    r"drive\shell\encrypt-bde",
    r"drive\shell\unlock-bde",
    r"drive\shell\format",
    r"directory\shell\find",
    r"directory\shell\cmd",
    r"directory\shell\powershell",
];

/// 受保护的 Windows 内建核心 COM 右键菜单处理器 CLSID（全小写，含花括号）。
const PROTECTED_SYSTEM_COM_HANDLER_CLSIDS: &[&str] = &[
    "{d969a300-e7ff-11d0-a93b-00a0c90f2719}", // New (新建)
    "{7ba4c740-9e81-11cf-99d3-00aa004ae837}", // SendTo (发送到)
    "{09799afb-ad67-11d1-abcd-00c04fc30936}", // Open With (打开方式)
    "{f3d06e7c-1e45-4a26-847e-f9fcdee59be0}", // CopyAsPathMenu (复制文件地址)
    "{f81e9010-6ea4-11ce-a7ff-00aa003ca9f6}", // Sharing (共享)
    "{90aa3a4e-1cba-4233-b8bb-535773d48449}", // TaskbarPin (固定到任务栏)
    "{a2a9545d-a0c2-42b4-9708-a0b2badd77c8}", // StartMenuPin (固定到开始菜单)
    "{c2f03a33-21f5-47fa-b4bb-156362a2f239}", // ModernSharing
];

/// 受保护的 Windows 内建 COM Handler 键名（位于 `shellex\ContextMenuHandlers\` 下，全小写）。
const PROTECTED_SYSTEM_COM_HANDLER_NAMES: &[&str] = &[
    "new",
    "sendto",
    "open with",
    "copyaspathmenu",
    "sharing",
    "modernsharing",
    "encryptionmenu",
    "eppx",
    "workfolders",
];

/// 判断指定 CLSID 是否属于 Windows 内建核心右键菜单扩展。
pub fn is_protected_system_context_menu_clsid(clsid: &str) -> bool {
    let lower = clsid.trim().to_ascii_lowercase();
    PROTECTED_SYSTEM_COM_HANDLER_CLSIDS.contains(&lower.as_str())
}

/// 判断指定注册表路径（如 `SOFTWARE\Classes\Folder\shell\open`）是否属于受保护的 Windows 内建右键菜单键。
pub fn is_protected_system_context_menu_key(key_path: &str) -> bool {
    let lower = key_path.trim().trim_matches('\\').to_ascii_lowercase();
    let rel = if let Some(after) = lower.strip_prefix(r"software\classes\") {
        after
    } else if let Some(idx) = lower.find(r"\classes\") {
        &lower[idx + r"\classes\".len()..]
    } else {
        lower.as_str()
    };

    if PROTECTED_SYSTEM_STATIC_MENU_PATHS.contains(&rel) {
        return true;
    }

    if let Some((_, leaf)) = rel.rsplit_once(r"\shellex\contextmenuhandlers\")
        && (PROTECTED_SYSTEM_COM_HANDLER_NAMES.contains(&leaf)
            || PROTECTED_SYSTEM_COM_HANDLER_CLSIDS.contains(&leaf))
    {
        return true;
    }

    false
}

/// 判断右键菜单条目是否属于受保护的 Windows 核心外壳菜单项（禁止判定为断链、禁止禁用、禁止删除）。
pub fn is_protected_system_context_menu_item(item: &ContextMenuItem) -> bool {
    if let LeftoverLocation::Registry { key_path, .. } = &item.location
        && is_protected_system_context_menu_key(key_path)
    {
        return true;
    }
    if let Some(clsid) = &item.clsid
        && is_protected_system_context_menu_clsid(clsid)
    {
        return true;
    }
    if let Some(path) = &item.target_path
        && is_protected_system_menu_binary(path, item.signature_status, item.publisher.as_deref())
    {
        return true;
    }
    false
}

fn is_protected_system_menu_binary(
    path: &Path,
    signature_status: SignatureStatus,
    publisher: Option<&str>,
) -> bool {
    let sys_root = default_system_root();
    if let Ok(norm) = crate::safety::normalize_path(path) {
        let s = norm.as_str().to_ascii_lowercase();
        let sys_lower = sys_root
            .to_string_lossy()
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        if (s == sys_lower || s.starts_with(&format!(r"{sys_lower}\")))
            && signature_status != SignatureStatus::Unsigned
        {
            return true;
        }
        if CoreWhitelist::new_builtin().check_path(&norm).is_some()
            && signature_status != SignatureStatus::Unsigned
        {
            return true;
        }
    }
    signature_status == SignatureStatus::Valid
        && publisher.is_some_and(|p| p.to_ascii_lowercase().contains("microsoft"))
}

/// 静态右键菜单禁用标志值名称（`REG_SZ` 空串即生效）。
pub const LEGACY_DISABLE_VALUE_NAME: &str = "LegacyDisable";

/// 右键菜单条目技术类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ContextMenuKind {
    /// 经典静态 `shell\<Verb>` 动词菜单项。
    StaticShell,
    /// COM `shellex\ContextMenuHandlers\<Handler>` 扩展处理器。
    ComHandler,
}

impl ContextMenuKind {
    /// 返回简体中文类型说明。
    pub fn label(self) -> &'static str {
        match self {
            ContextMenuKind::StaticShell => "静态菜单 (shell)",
            ContextMenuKind::ComHandler => "COM 扩展 (shellex)",
        }
    }
}

/// 右键菜单作用域。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ContextMenuScope {
    /// 当前用户（`HKCU\Software\Classes`）。
    CurrentUser,
    /// 全机系统（`HKLM\Software\Classes`）。
    AllUsers,
}

impl ContextMenuScope {
    /// 返回简体中文作用域标签。
    pub fn label(self) -> &'static str {
        match self {
            ContextMenuScope::CurrentUser => "当前用户 (HKCU)",
            ContextMenuScope::AllUsers => "所有用户 (HKLM)",
        }
    }
}

/// 扫描右键菜单时的自定义根键隔离配置（生产传 `Default::default()`）。
#[derive(Debug, Clone, Default)]
pub struct ContextMenuScanRoot {
    /// 用于关联软件反查的已安装应用列表。
    pub installed_apps: Vec<InstalledApp>,
    /// 测试隔离：覆盖 `HKCU` 下测试用的根路径（例如 `Software\FastUninstallerTest\<id>`，
    /// 其下读取 `Classes\...`、`CLSID\...` 与 `Shell Extensions\Blocked`），生产环境为 `None`。
    pub test_hkcu_root: Option<String>,
}

/// 单条 Explorer 右键菜单扩展记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextMenuItem {
    /// 唯一标识。
    pub id: String,
    /// 菜单展示标签（已通过 `SHLoadIndirectString` 解析 `@dll,-id` 资源文本）。
    pub label: String,
    /// 注册表子键自身名称（动词名或 Handler 名）。
    pub key_name: String,
    /// 注册的原始命令或 COM CLSID 字符串。
    pub raw_target: String,
    /// 解析出的目标执行文件（`.exe`）或 COM 服务器 DLL（`InprocServer32` / `LocalServer32`）。
    pub target_path: Option<PathBuf>,
    /// 若为 COM 扩展或使用 `ExplorerCommandHandler`，记录其 `{GUID}`。
    pub clsid: Option<String>,
    /// 目标文件当前是否存在。
    pub target_exists: bool,
    /// 目标执行体/DLL 是否缺失或指向无效目标（断链残留，可安全隔离删除）。
    pub is_broken: bool,
    /// Authenticode 签名签署者。
    pub publisher: Option<String>,
    /// 数字签名校验状态。
    pub signature_status: SignatureStatus,
    /// 关联的已安装软件名称。
    pub associated_app_name: Option<String>,
    /// 当前是否启用。
    pub enabled: bool,
    /// 所属容器说明（如“所有文件右键菜单 (*)”）。
    pub container_label: String,
    /// 菜单类型（静态 `shell` vs COM `shellex`）。
    pub kind: ContextMenuKind,
    /// 作用域（HKCU / HKLM）。
    pub scope: ContextMenuScope,
    /// 底层可交由 P1-5 隔离区删除与还原的注册表键定位。
    pub location: LeftoverLocation,
    /// 若通过 `Shell Extensions\Blocked` 管理启用/禁用，记录对应 `Blocked` 键的定位信息（方便测试隔离与精准写入）。
    pub blocked_key_override: Option<(RegistryHive, RegistryView, String)>,
    /// 执行启用/禁用或删除是否需要管理员权限。
    pub needs_elevation: bool,
}

/// 右键菜单启用/禁用操作结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextMenuToggleOutcome {
    /// 目标菜单项 ID。
    pub id: String,
    /// 切换后的最新启用状态。
    pub enabled: bool,
    /// 是否为演练模式。
    pub dry_run: bool,
    /// 是否通过提权 Worker 执行。
    pub used_elevation: bool,
    /// 简体中文执行结果说明。
    pub message: String,
}

/// 右键菜单隔离删除报告。
#[derive(Debug, Clone)]
pub struct ContextMenuDeleteReport {
    /// 成功提交至 P1-5 事务隔离区的条目数。
    pub deleted_count: usize,
    /// 失败或被安全策略拦截的条目 `(id, reason)`。
    pub failed_items: Vec<(String, String)>,
    /// 生成的 P1-5 事务报告。
    pub tx_reports: Vec<TxReport>,
}

/// 调用 Windows `SHLoadIndirectString` 解析 `@dll,-id` 格式的多语言资源文本。
///
/// 若输入不是 `@` 开头，或 DLL/资源 ID 无效无法解析，则安全回退返回原始字符串（去首尾空白）。
pub fn resolve_indirect_string(raw: &str) -> String {
    let trimmed = raw.trim();
    if !trimmed.starts_with('@') {
        return trimmed.to_owned();
    }

    let source_h = HSTRING::from(trimmed);
    let mut out_buf = [0u16; 512];
    // SAFETY: `source_h` 为有效以 `\0` 结尾宽字符串，`out_buf` 为长度 512 的可写堆栈缓冲。
    let hr = unsafe { SHLoadIndirectString(&source_h, &mut out_buf, None) };
    if hr.is_ok() {
        let end = out_buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(out_buf.len());
        let resolved = String::from_utf16_lossy(&out_buf[..end]).trim().to_owned();
        if !resolved.is_empty() {
            return resolved;
        }
    }
    trimmed.to_owned()
}

/// 通知 Windows Explorer 文件关联与上下文菜单发生变更（触发 `SHChangeNotify(SHCNE_ASSOCCHANGED)`）。
pub fn notify_shell_context_menu_changed() {
    // SAFETY: `SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, None, None)` 为无状态只读广播通知。
    unsafe {
        SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, None, None);
    }
}

/// 枚举本机全部 `HKCU` 与 `HKLM` Explorer 右键菜单扩展项。
pub fn scan_context_menu_items(installed_apps: &[InstalledApp]) -> Vec<ContextMenuItem> {
    scan_context_menu_items_at(&ContextMenuScanRoot {
        installed_apps: installed_apps.to_vec(),
        test_hkcu_root: None,
    })
}

/// 支持隔离测试根的右键菜单枚举入口（生产请使用 [`scan_context_menu_items`]）。
pub fn scan_context_menu_items_at(config: &ContextMenuScanRoot) -> Vec<ContextMenuItem> {
    let user_ctx = UserContext::capture_current().unwrap_or_default();
    let mut items = Vec::new();

    if let Some(test_root) = &config.test_hkcu_root {
        let clean_root = test_root.trim().trim_matches('\\');
        let classes_prefix = format!(r"{clean_root}\Classes");
        let blocked_key = format!(r"{clean_root}\Shell Extensions\Blocked");
        let blocked_clsids = load_blocked_clsid_set(
            &user_ctx,
            RegistryHive::Hkcu,
            RegistryView::Native64,
            &blocked_key,
        );
        let test_clsid_roots = [(
            RegistryHive::Hkcu,
            RegistryView::Native64,
            format!(r"{classes_prefix}\CLSID"),
        )];

        for (container, kind, label) in CONTEXT_MENU_ALLOWED_CONTAINERS {
            let full_container = format!(r"{classes_prefix}\{container}");
            collect_container_items(
                &user_ctx,
                RegistryHive::Hkcu,
                RegistryView::Native64,
                ContextMenuScope::CurrentUser,
                &full_container,
                *kind,
                label,
                &blocked_clsids,
                Some((
                    RegistryHive::Hkcu,
                    RegistryView::Native64,
                    blocked_key.clone(),
                )),
                &test_clsid_roots,
                false,
                &mut items,
            );
        }
    } else {
        let mut blocked_clsids = load_blocked_clsid_set(
            &user_ctx,
            RegistryHive::Hklm,
            RegistryView::Native64,
            SHELL_EXTENSIONS_BLOCKED_KEY,
        );
        blocked_clsids.extend(load_blocked_clsid_set(
            &user_ctx,
            RegistryHive::Hkcu,
            RegistryView::Native64,
            r"Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked",
        ));

        let clsid_roots = [
            (
                RegistryHive::Hkcu,
                RegistryView::Native64,
                r"Software\Classes\CLSID".to_owned(),
            ),
            (
                RegistryHive::Hklm,
                RegistryView::Native64,
                r"SOFTWARE\Classes\CLSID".to_owned(),
            ),
            (
                RegistryHive::Hklm,
                RegistryView::Wow6432,
                r"SOFTWARE\Classes\CLSID".to_owned(),
            ),
        ];

        for (hive, scope, classes_base, needs_elev) in [
            (
                RegistryHive::Hkcu,
                ContextMenuScope::CurrentUser,
                r"Software\Classes",
                false,
            ),
            (
                RegistryHive::Hklm,
                ContextMenuScope::AllUsers,
                r"SOFTWARE\Classes",
                true,
            ),
        ] {
            for (container, kind, label) in CONTEXT_MENU_ALLOWED_CONTAINERS {
                let full_container = format!(r"{classes_base}\{container}");
                collect_container_items(
                    &user_ctx,
                    hive,
                    RegistryView::Native64,
                    scope,
                    &full_container,
                    *kind,
                    label,
                    &blocked_clsids,
                    None,
                    &clsid_roots,
                    needs_elev,
                    &mut items,
                );
            }
        }
    }

    enrich_context_menu_items(&mut items, &config.installed_apps);

    items.sort_by(|a, b| {
        b.is_broken
            .cmp(&a.is_broken)
            .then_with(|| a.container_label.cmp(&b.container_label))
            .then_with(|| {
                a.label
                    .to_ascii_lowercase()
                    .cmp(&b.label.to_ascii_lowercase())
            })
    });
    items
}

fn enrich_context_menu_items(items: &mut [ContextMenuItem], installed_apps: &[InstalledApp]) {
    let sig_cache_path = default_signature_cache_path();
    let mut sig_cache = SignatureCache::load(&sig_cache_path);

    let mut unique_targets = Vec::new();
    let mut seen = HashSet::new();
    for item in items.iter() {
        if item.target_exists
            && let Some(path) = &item.target_path
        {
            let lower = path.to_string_lossy().to_ascii_lowercase();
            if seen.insert(lower) {
                unique_targets.push(path.clone());
            }
        }
    }

    let mut sig_map: HashMap<String, (SignatureStatus, Option<String>)> = HashMap::new();
    let mut uncached = Vec::new();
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
            .map(|(lower, p, ck)| {
                let res = verify_file_signature(&p)
                    .map(|r| (r.status, r.signer))
                    .unwrap_or((SignatureStatus::Unknown, None));
                (lower, ck, res)
            })
            .collect();
        for (lower, ck, (status, signer)) in verified {
            if let Some(k) = ck {
                sig_cache.insert(k, status, signer.clone());
            }
            sig_map.insert(lower, (status, signer));
        }
        let _ = sig_cache.save_if_dirty(&sig_cache_path);
    }

    for item in items.iter_mut() {
        if let Some(path) = &item.target_path {
            let lower = path.to_string_lossy().to_ascii_lowercase();
            if let Some((status, signer)) = sig_map.get(&lower) {
                item.signature_status = *status;
                item.publisher = signer.clone();
            }
            if !installed_apps.is_empty()
                && let Some(m) = locate_installed_app_by_path(path, installed_apps)
            {
                item.associated_app_name = Some(m.app.display_name().to_owned());
            }
        }
        // 受保护的 Windows 内建外壳菜单项绝不标记为断链，防止被一键断链清理误删
        if is_protected_system_context_menu_item(item) {
            item.is_broken = false;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_container_items(
    user_ctx: &UserContext,
    hive: RegistryHive,
    view: RegistryView,
    scope: ContextMenuScope,
    container_key_path: &str,
    kind: ContextMenuKind,
    container_label: &str,
    blocked_clsids: &HashSet<String>,
    blocked_key_override: Option<(RegistryHive, RegistryView, String)>,
    clsid_roots: &[(RegistryHive, RegistryView, String)],
    container_needs_elevation: bool,
    out: &mut Vec<ContextMenuItem>,
) {
    let Ok(container) =
        open_reg_key_with_ctx(user_ctx, hive, view, container_key_path, false, false)
    else {
        return;
    };
    let Ok(subkeys) = container.keys() else {
        return;
    };

    for sub_name in subkeys {
        if sub_name.trim().is_empty() {
            continue;
        }
        let item_key_path = format!(r"{container_key_path}\{sub_name}");
        let Ok(item_key) =
            open_reg_key_with_ctx(user_ctx, hive, view, &item_key_path, false, false)
        else {
            continue;
        };

        match kind {
            ContextMenuKind::StaticShell => {
                let raw_label = item_key
                    .get_string("MUIVerb")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| {
                        item_key
                            .get_string("")
                            .ok()
                            .filter(|s| !s.trim().is_empty())
                    })
                    .unwrap_or_else(|| sub_name.clone());
                let label = clean_menu_mnemonic(&resolve_indirect_string(&raw_label));

                let enabled = item_key.get_value(LEGACY_DISABLE_VALUE_NAME).is_err();

                let command_key = open_reg_key_with_ctx(
                    user_ctx,
                    hive,
                    view,
                    &format!(r"{item_key_path}\command"),
                    false,
                    false,
                )
                .ok();
                let command_raw = command_key
                    .as_ref()
                    .and_then(|ck| ck.get_string("").ok())
                    .filter(|s| !s.trim().is_empty());
                let cmd_delegate_clsid = command_key
                    .as_ref()
                    .and_then(|ck| ck.get_string("DelegateExecute").ok())
                    .and_then(|s| normalize_guid_token(&s));

                let cmd_handler_clsid = item_key
                    .get_string("ExplorerCommandHandler")
                    .ok()
                    .and_then(|s| normalize_guid_token(&s));
                let delegate_clsid = item_key
                    .get_string("DelegateExecute")
                    .ok()
                    .and_then(|s| normalize_guid_token(&s))
                    .or(cmd_delegate_clsid)
                    .or_else(|| {
                        open_reg_key_with_ctx(
                            user_ctx,
                            hive,
                            view,
                            &format!(r"{item_key_path}\DropTarget"),
                            false,
                            false,
                        )
                        .ok()
                        .and_then(|dk| dk.get_string("Clsid").ok())
                        .and_then(|s| normalize_guid_token(&s))
                    });
                let has_subcommands = item_key.get_value("SubCommands").is_ok()
                    || item_key.get_value("ExtendedSubCommandsKey").is_ok()
                    || open_reg_key_with_ctx(
                        user_ctx,
                        hive,
                        view,
                        &format!(r"{item_key_path}\shell"),
                        false,
                        false,
                    )
                    .is_ok();

                let clsid = cmd_handler_clsid.or(delegate_clsid);
                let (raw_target, target_path, target_exists, mut is_broken) =
                    if let Some(cmd) = command_raw {
                        let tp = resolve_command_target_path(&cmd);
                        let mut exists = tp.as_ref().is_some_and(|p| p.exists());
                        let mut resolved_tp = tp;
                        if !exists
                            && let Some(cid) = &clsid
                            && let Some(com_bin) = resolve_clsid_binary(user_ctx, cid, clsid_roots)
                            && com_bin.exists()
                        {
                            exists = true;
                            resolved_tp = Some(com_bin);
                        }
                        (cmd, resolved_tp, exists, !exists)
                    } else if let Some(cid) = &clsid {
                        let resolved = resolve_clsid_binary(user_ctx, cid, clsid_roots);
                        let exists = resolved.as_ref().is_some_and(|p| p.exists());
                        (cid.clone(), resolved, exists, !exists)
                    } else if has_subcommands {
                        ("级联子菜单 (SubCommands)".to_owned(), None, true, false)
                    } else {
                        (
                            "（缺失 command / Handler 定义）".to_owned(),
                            None,
                            false,
                            true,
                        )
                    };
                if is_protected_system_context_menu_key(&item_key_path)
                    || clsid
                        .as_deref()
                        .is_some_and(is_protected_system_context_menu_clsid)
                {
                    is_broken = false;
                }

                let id = format!(
                    "cm:{}:{}:{}",
                    if hive == RegistryHive::Hkcu {
                        "hkcu"
                    } else {
                        "hklm"
                    },
                    view_tag_cm(view),
                    item_key_path.to_ascii_lowercase()
                );

                out.push(ContextMenuItem {
                    id,
                    label: if label.is_empty() {
                        sub_name.clone()
                    } else {
                        label
                    },
                    key_name: sub_name,
                    raw_target,
                    target_path,
                    clsid,
                    target_exists,
                    is_broken,
                    publisher: None,
                    signature_status: SignatureStatus::Unknown,
                    associated_app_name: None,
                    enabled,
                    container_label: container_label.to_owned(),
                    kind,
                    scope,
                    location: LeftoverLocation::Registry {
                        hive,
                        view,
                        key_path: item_key_path,
                        value_name: None,
                    },
                    blocked_key_override: None,
                    needs_elevation: container_needs_elevation,
                });
            }
            ContextMenuKind::ComHandler => {
                let default_val = item_key.get_string("").ok().unwrap_or_default();
                let clsid =
                    normalize_guid_token(&default_val).or_else(|| normalize_guid_token(&sub_name));

                let raw_label = if normalize_guid_token(&sub_name).is_some()
                    && !default_val.trim().is_empty()
                    && normalize_guid_token(&default_val).is_none()
                {
                    default_val.trim().to_owned()
                } else {
                    sub_name.clone()
                };
                let label = resolve_indirect_string(&raw_label);

                let (raw_target, target_path, target_exists, mut is_broken, enabled) =
                    if let Some(cid) = &clsid {
                        let resolved = resolve_clsid_binary(user_ctx, cid, clsid_roots);
                        let exists = resolved.as_ref().is_some_and(|p| p.exists());
                        let is_blocked = blocked_clsids.contains(&cid.to_ascii_lowercase());
                        let raw = resolved
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|| cid.clone());
                        (raw, resolved, exists, !exists, !is_blocked)
                    } else {
                        (default_val, None, false, true, true)
                    };
                if is_protected_system_context_menu_key(&item_key_path)
                    || clsid
                        .as_deref()
                        .is_some_and(is_protected_system_context_menu_clsid)
                {
                    is_broken = false;
                }

                let id = format!(
                    "cm:{}:{}:{}",
                    if hive == RegistryHive::Hkcu {
                        "hkcu"
                    } else {
                        "hklm"
                    },
                    view_tag_cm(view),
                    item_key_path.to_ascii_lowercase()
                );

                out.push(ContextMenuItem {
                    id,
                    label: if label.is_empty() {
                        sub_name.clone()
                    } else {
                        label
                    },
                    key_name: sub_name,
                    raw_target,
                    target_path,
                    clsid,
                    target_exists,
                    is_broken,
                    publisher: None,
                    signature_status: SignatureStatus::Unknown,
                    associated_app_name: None,
                    enabled,
                    container_label: container_label.to_owned(),
                    kind,
                    scope,
                    location: LeftoverLocation::Registry {
                        hive,
                        view,
                        key_path: item_key_path,
                        value_name: None,
                    },
                    blocked_key_override: blocked_key_override.clone(),
                    needs_elevation: container_needs_elevation,
                });
            }
        }
    }
}

fn load_blocked_clsid_set(
    user_ctx: &UserContext,
    hive: RegistryHive,
    view: RegistryView,
    key_path: &str,
) -> HashSet<String> {
    let mut set = HashSet::new();
    let Ok(key) = open_reg_key_with_ctx(user_ctx, hive, view, key_path, false, false) else {
        return set;
    };
    let Ok(values) = key.values() else {
        return set;
    };
    for (name, _) in values {
        if let Some(norm) = normalize_guid_token(&name) {
            set.insert(norm.to_ascii_lowercase());
        }
    }
    set
}

fn resolve_clsid_binary(
    user_ctx: &UserContext,
    clsid: &str,
    clsid_roots: &[(RegistryHive, RegistryView, String)],
) -> Option<PathBuf> {
    for (hive, view, root_path) in clsid_roots {
        for server_sub in ["InprocServer32", "LocalServer32"] {
            let full = format!(r"{root_path}\{clsid}\{server_sub}");
            let Ok(key) = open_reg_key_with_ctx(user_ctx, *hive, *view, &full, false, false) else {
                continue;
            };
            let Ok(raw_bin) = key.get_string("") else {
                continue;
            };
            if let Some(p) = parse_server_binary_path(&raw_bin) {
                return Some(p);
            }
        }
    }
    None
}

fn parse_server_binary_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let expanded = expand_env(trimmed);
    let candidate = expanded.trim();
    if candidate.is_empty() {
        return None;
    }
    let unquoted = candidate.trim_matches('"');
    let direct_path = Path::new(unquoted);
    if direct_path.is_absolute() {
        return Some(direct_path.to_path_buf());
    }
    let (exe_tok, _) = split_command(candidate);
    let clean_tok = expand_env(exe_tok.trim().trim_matches('"'));
    let p = Path::new(clean_tok.trim());
    if p.is_absolute() {
        return Some(p.to_path_buf());
    }
    if let Some(found) = resolve_bare_executable_in_system_or_path(clean_tok.trim()) {
        return Some(found);
    }
    let sys32 = default_system_root()
        .join("System32")
        .join(clean_tok.trim());
    Some(sys32)
}

fn normalize_guid_token(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() == 38 && trimmed.starts_with('{') && trimmed.ends_with('}') {
        let valid = trimmed[1..37].chars().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == '-'
            } else {
                c.is_ascii_hexdigit()
            }
        });
        if valid {
            return Some(trimmed.to_owned());
        }
    }
    None
}

fn clean_menu_mnemonic(label: &str) -> String {
    label
        .replace("&&", "\x00")
        .replace('&', "")
        .replace('\x00', "&")
        .trim()
        .to_owned()
}

fn view_tag_cm(view: RegistryView) -> &'static str {
    match view {
        RegistryView::Native64 => "64",
        RegistryView::Wow6432 => "32",
        RegistryView::Default => "def",
    }
}

/// 切换右键菜单条目启用/禁用状态（自动触发 `SHChangeNotify`，非测试隔离环境可传 `notify_shell = true`）。
pub fn set_context_menu_enabled(
    item: &ContextMenuItem,
    enabled: bool,
    dry_run: bool,
    client: Option<&ElevatedClient>,
) -> Result<ContextMenuToggleOutcome, StartupError> {
    set_context_menu_enabled_at(item, enabled, dry_run, true, client)
}

/// 切换右键菜单启用/禁用状态（支持显式控制是否调用 `SHChangeNotify`，单测传 `notify_shell = false`）。
pub fn set_context_menu_enabled_at(
    item: &ContextMenuItem,
    enabled: bool,
    dry_run: bool,
    notify_shell: bool,
    client: Option<&ElevatedClient>,
) -> Result<ContextMenuToggleOutcome, StartupError> {
    let user_ctx = UserContext::capture_current().unwrap_or_default();
    let LeftoverLocation::Registry {
        hive,
        view,
        key_path,
        ..
    } = &item.location
    else {
        return Err(StartupError::InvalidArgument(
            "右键菜单条目缺少注册表定位信息".to_owned(),
        ));
    };

    if !enabled && is_protected_system_context_menu_item(item) {
        return Err(StartupError::UnsupportedOperation(format!(
            "右键菜单「{}」属于受保护的 Windows 系统核心菜单项，禁止禁用",
            item.label
        )));
    }

    let used_elevation = match item.kind {
        ContextMenuKind::StaticShell => set_legacy_disable_local_or_worker(
            &user_ctx, *hive, *view, key_path, enabled, dry_run, client,
        )?,
        ContextMenuKind::ComHandler => {
            let Some(clsid) = &item.clsid else {
                return Err(StartupError::InvalidArgument(format!(
                    "COM 右键菜单「{}」缺少有效 CLSID，无法切换屏蔽状态",
                    item.label
                )));
            };
            let (blocked_hive, blocked_view, blocked_path) =
                item.blocked_key_override.clone().unwrap_or_else(|| {
                    if item.scope == ContextMenuScope::CurrentUser {
                        (
                            RegistryHive::Hkcu,
                            RegistryView::Native64,
                            HKCU_SHELL_EXTENSIONS_BLOCKED_KEY.to_owned(),
                        )
                    } else {
                        (
                            RegistryHive::Hklm,
                            RegistryView::Native64,
                            SHELL_EXTENSIONS_BLOCKED_KEY.to_owned(),
                        )
                    }
                });
            set_extension_blocked_local_or_worker(
                &user_ctx,
                blocked_hive,
                blocked_view,
                &blocked_path,
                clsid,
                enabled,
                dry_run,
                client,
            )?
        }
    };

    if !dry_run && notify_shell {
        notify_shell_context_menu_changed();
    }

    Ok(ContextMenuToggleOutcome {
        id: item.id.clone(),
        enabled,
        dry_run,
        used_elevation,
        message: if dry_run {
            format!(
                "[演练] 拟{}右键菜单「{}」",
                if enabled { "启用" } else { "禁用" },
                item.label
            )
        } else {
            format!(
                "已{}右键菜单「{}」",
                if enabled { "启用" } else { "禁用" },
                item.label
            )
        },
    })
}

fn set_legacy_disable_local_or_worker(
    user_ctx: &UserContext,
    hive: RegistryHive,
    view: RegistryView,
    key_path: &str,
    enabled: bool,
    dry_run: bool,
    client: Option<&ElevatedClient>,
) -> Result<bool, StartupError> {
    if dry_run {
        return Ok(false);
    }

    match try_set_legacy_disable_local(user_ctx, hive, view, key_path, enabled) {
        Ok(()) => Ok(false),
        Err(err) if err.is_access_denied() => {
            if let Some(c) = client {
                let resp = c.call(Request::ContextMenuSetLegacyDisable {
                    hive,
                    view,
                    key_path: key_path.to_owned(),
                    disabled: !enabled,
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
                        "Worker 返回非预期 LegacyDisable 响应：{other:?}"
                    ))),
                };
            }
            Err(StartupError::ElevationRequired(format!(
                "修改系统级右键菜单（{key_path}）需要管理员权限"
            )))
        }
        Err(err) => Err(err),
    }
}

fn try_set_legacy_disable_local(
    user_ctx: &UserContext,
    hive: RegistryHive,
    view: RegistryView,
    key_path: &str,
    enabled: bool,
) -> Result<(), StartupError> {
    let key = open_reg_key_with_ctx(user_ctx, hive, view, key_path, true, false)
        .map_err(|e| StartupError::from_win_error("RegOpenKeyExW(LegacyDisable)", e))?;
    if enabled {
        match key.remove_value(LEGACY_DISABLE_VALUE_NAME) {
            Ok(()) => Ok(()),
            Err(err)
                if err.code().0 as u32 == 0x8007_0002 || (err.code().0 as u32 & 0xFFFF) == 2 =>
            {
                Ok(())
            }
            Err(err) => Err(StartupError::from_win_error(
                "RegDeleteValueW(LegacyDisable)",
                err,
            )),
        }
    } else {
        let val_h = HSTRING::from(LEGACY_DISABLE_VALUE_NAME);
        let nul_utf16: [u8; 2] = [0, 0];
        // SAFETY: `key.as_raw()` 为有效可写 `HKEY`，`nul_utf16` 为标准 UTF-16 NUL 终结空串。
        let err =
            unsafe { RegSetValueExW(HKEY(key.as_raw()), &val_h, None, REG_SZ, Some(&nul_utf16)) };
        if err.0 == 0 {
            Ok(())
        } else {
            Err(StartupError::from_win32_code(
                "RegSetValueExW(LegacyDisable)",
                err,
            ))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn set_extension_blocked_local_or_worker(
    user_ctx: &UserContext,
    hive: RegistryHive,
    view: RegistryView,
    blocked_key_path: &str,
    clsid: &str,
    enabled: bool,
    dry_run: bool,
    client: Option<&ElevatedClient>,
) -> Result<bool, StartupError> {
    let Some(norm_clsid) = normalize_guid_token(clsid) else {
        return Err(StartupError::InvalidArgument(format!(
            "CLSID 格式无效：{clsid}"
        )));
    };
    if dry_run {
        return Ok(false);
    }

    match try_set_extension_blocked_local(
        user_ctx,
        hive,
        view,
        blocked_key_path,
        &norm_clsid,
        enabled,
    ) {
        Ok(()) => Ok(false),
        Err(err) if err.is_access_denied() => {
            if let Some(c) = client {
                let resp = c.call(Request::ContextMenuSetExtensionBlocked {
                    clsid: norm_clsid,
                    blocked: !enabled,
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
                        "Worker 返回非预期 Shell Extensions\\Blocked 响应：{other:?}"
                    ))),
                };
            }
            Err(StartupError::ElevationRequired(
                "修改 HKLM Shell Extensions\\Blocked 需要管理员权限".to_owned(),
            ))
        }
        Err(err) => Err(err),
    }
}

fn try_set_extension_blocked_local(
    user_ctx: &UserContext,
    hive: RegistryHive,
    view: RegistryView,
    blocked_key_path: &str,
    clsid: &str,
    enabled: bool,
) -> Result<(), StartupError> {
    if enabled {
        let key = match open_reg_key_with_ctx(user_ctx, hive, view, blocked_key_path, true, false) {
            Ok(k) => k,
            Err(err)
                if err.code().0 as u32 == 0x8007_0002 || (err.code().0 as u32 & 0xFFFF) == 2 =>
            {
                return Ok(());
            }
            Err(err) => {
                return Err(StartupError::from_win_error("RegOpenKeyExW(Blocked)", err));
            }
        };
        match key.remove_value(clsid) {
            Ok(()) => Ok(()),
            Err(err)
                if err.code().0 as u32 == 0x8007_0002 || (err.code().0 as u32 & 0xFFFF) == 2 =>
            {
                Ok(())
            }
            Err(err) => Err(StartupError::from_win_error(
                "RegDeleteValueW(Blocked)",
                err,
            )),
        }
    } else {
        let key = open_reg_key_with_ctx(user_ctx, hive, view, blocked_key_path, true, true)
            .map_err(|e| StartupError::from_win_error("RegCreateKeyExW(Blocked)", e))?;
        let val_h = HSTRING::from(clsid);
        let desc = "Disabled by FastUninstaller\0"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect::<Vec<u8>>();
        // SAFETY: `key.as_raw()` 为有效可写 `HKEY`，`desc` 为以 `\0` 结尾 UTF-16 字节序列。
        let err = unsafe { RegSetValueExW(HKEY(key.as_raw()), &val_h, None, REG_SZ, Some(&desc)) };
        if err.0 == 0 {
            Ok(())
        } else {
            Err(StartupError::from_win32_code(
                "RegSetValueExW(Blocked)",
                err,
            ))
        }
    }
}

/// 供提权 Worker 调用：修改指定静态右键菜单项的 `LegacyDisable` 标志。
pub fn worker_exec_context_menu_set_legacy_disable(
    user_ctx: &UserContext,
    hive: RegistryHive,
    view: RegistryView,
    key_path: &str,
    disabled: bool,
    dry_run: bool,
) -> Result<Response, StartupError> {
    if hive == RegistryHive::Hkcu {
        crate::ipc::pipe::validate_sid_str(&user_ctx.user_sid).map_err(|_| {
            StartupError::InvalidArgument(format!(
                "提权 Worker 修改 HKCU 右键菜单必须提供合法用户 SID，已拒绝：{:?}",
                user_ctx.user_sid
            ))
        })?;
    }
    let norm = validate_and_normalize_reg_path(hive, key_path)?;
    if !is_allowed_context_menu_item_key(&norm) {
        return Err(StartupError::InvalidArgument(format!(
            "Worker 仅允许修改标准右键菜单子项，已拒绝：{norm}"
        )));
    }
    if disabled && is_protected_system_context_menu_key(&norm) {
        return Err(StartupError::InvalidArgument(format!(
            "Worker 拒绝禁用受保护的 Windows 核心右键菜单键：{norm}"
        )));
    }
    let enabled = !disabled;
    if !dry_run {
        try_set_legacy_disable_local(user_ctx, hive, view, &norm, enabled)?;
        notify_shell_context_menu_changed();
    }
    Ok(Response::StartupOpResult {
        succeeded: true,
        message: if dry_run {
            format!(
                "[演练] 拟{}静态菜单 {norm}",
                if enabled { "启用" } else { "禁用" }
            )
        } else {
            format!("已{}静态菜单 {norm}", if enabled { "启用" } else { "禁用" })
        },
    })
}

/// 供提权 Worker 调用：在 `HKLM\...\Shell Extensions\Blocked` 写入或移除 COM 扩展 CLSID。
pub fn worker_exec_context_menu_set_extension_blocked(
    user_ctx: &UserContext,
    clsid: &str,
    blocked: bool,
    dry_run: bool,
) -> Result<Response, StartupError> {
    let Some(norm_clsid) = normalize_guid_token(clsid) else {
        return Err(StartupError::InvalidArgument(format!(
            "CLSID 格式无效：{clsid}"
        )));
    };
    if blocked && is_protected_system_context_menu_clsid(&norm_clsid) {
        return Err(StartupError::InvalidArgument(format!(
            "Worker 拒绝屏蔽受保护的 Windows 核心 COM 右键菜单扩展：{norm_clsid}"
        )));
    }
    let enabled = !blocked;
    if !dry_run {
        try_set_extension_blocked_local(
            user_ctx,
            RegistryHive::Hklm,
            RegistryView::Native64,
            SHELL_EXTENSIONS_BLOCKED_KEY,
            &norm_clsid,
            enabled,
        )?;
        notify_shell_context_menu_changed();
    }
    Ok(Response::StartupOpResult {
        succeeded: true,
        message: if dry_run {
            format!(
                "[演练] 拟{} COM 扩展 {norm_clsid}",
                if enabled { "解除屏蔽" } else { "屏蔽" }
            )
        } else {
            format!(
                "已{} COM 扩展 {norm_clsid}",
                if enabled { "解除屏蔽" } else { "屏蔽" }
            )
        },
    })
}

fn is_allowed_context_menu_item_key(norm_path: &str) -> bool {
    let lower = norm_path.to_ascii_lowercase();
    let Some(after_classes) = lower.strip_prefix(r"software\classes\") else {
        return false;
    };
    for (container, _, _) in CONTEXT_MENU_ALLOWED_CONTAINERS {
        let prefix = format!(r"{}\", container.to_ascii_lowercase());
        if let Some(leaf) = after_classes.strip_prefix(&prefix)
            && !leaf.is_empty()
            && !leaf.contains('\\')
        {
            return true;
        }
    }
    false
}

/// 将损坏或失效（或用户明确选定）的右键菜单项移入 P1-5 事务隔离区（支持撤销中心 100% 还原）。
pub fn delete_broken_context_menu_items(
    items: &[ContextMenuItem],
    dry_run: bool,
    client: Option<&ElevatedClient>,
) -> Result<ContextMenuDeleteReport, StartupError> {
    let cleanup_opts = CleanupOptions {
        delete_mode: DeleteMode::Quarantine,
        dry_run,
        enable_elevated_fallback: client.is_some(),
        ..CleanupOptions::default()
    };
    delete_broken_context_menu_items_with_options(items, &cleanup_opts, true, client)
}

/// 将选定的右键菜单项移入 P1-5 事务隔离区（支持自定义隔离区目录与是否通知 Shell）。
pub fn delete_broken_context_menu_items_with_options(
    items: &[ContextMenuItem],
    cleanup_opts: &CleanupOptions,
    notify_shell: bool,
    client: Option<&ElevatedClient>,
) -> Result<ContextMenuDeleteReport, StartupError> {
    let user_ctx = cleanup_opts
        .user_ctx
        .clone()
        .unwrap_or_else(|| UserContext::capture_current().unwrap_or_default());
    let blacklist = KnownFoldersBlacklist::from_user_context(&user_ctx);

    let mut report = ContextMenuDeleteReport {
        deleted_count: 0,
        failed_items: Vec::new(),
        tx_reports: Vec::new(),
    };

    let virtual_app = InstalledApp {
        key_name: "context_menu_manager".to_owned(),
        name: "右键菜单管理器清理".to_owned(),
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

    let mut approved: Vec<SafetyApproved<LeftoverItem>> = Vec::new();
    for item in items {
        if is_protected_system_context_menu_item(item) {
            report.failed_items.push((
                item.id.clone(),
                format!(
                    "右键菜单「{}」属于受保护的 Windows 核心菜单项，禁止删除",
                    item.label
                ),
            ));
            continue;
        }
        let leftover = LeftoverItem {
            id: item.id.clone(),
            kind: LeftoverKind::ContextMenu,
            location: item.location.clone(),
            size_bytes: 0,
            evidence: Vec::new(),
            confidence: Confidence::High,
            data_nature: DataNature::ProgramResidue,
        };
        let verdict = evaluate_item(&leftover, &safety_ctx);
        match SafetyApproved::try_from_verdict(leftover, &verdict) {
            Ok(ok_item) => approved.push(ok_item),
            Err(err) => report.failed_items.push((item.id.clone(), err.to_string())),
        }
    }

    if approved.is_empty() {
        return Ok(report);
    }

    let plan_app = InstalledApp {
        name: if items.len() == 1 {
            format!("右键菜单 - {}", items[0].label)
        } else {
            format!("批量清理右键菜单（{} 项）", approved.len())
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
    report.tx_reports.push(tx_report);

    if !cleanup_opts.dry_run && notify_shell && report.deleted_count > 0 {
        notify_shell_context_menu_changed();
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quarantine::{ConflictPolicy, RestoreOptions, restore_all_in};
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};
    use windows_registry::CURRENT_USER;

    static CM_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    struct IsolatedContextMenuTestEnv {
        reg_root: String,
        temp_dir: PathBuf,
    }

    impl IsolatedContextMenuTestEnv {
        fn new(prefix: &str) -> Self {
            let id = CM_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let reg_root = format!(r"Software\FastUninstallerTest\CM_{prefix}_{pid}_{id}");
            let temp_dir = std::env::temp_dir().join(format!("fu_cm_{prefix}_{pid}_{id}"));
            let _ = fs::remove_dir_all(&temp_dir);
            fs::create_dir_all(&temp_dir).expect("create isolated cm temp dir");
            Self { reg_root, temp_dir }
        }
    }

    impl Drop for IsolatedContextMenuTestEnv {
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
    fn sh_load_indirect_string_resolves_shell32_resource_and_handles_plain_text() {
        assert_eq!(resolve_indirect_string("纯文本标签"), "纯文本标签");

        // shell32.dll,-30312 在所有语言版 Windows 均内置资源字符串
        let resolved = resolve_indirect_string(r"@%SystemRoot%\system32\shell32.dll,-30312");
        assert!(!resolved.is_empty());
        assert!(!resolved.starts_with('@'), "实际解析结果为: {resolved}");
    }

    #[test]
    fn context_menu_static_legacy_disable_com_blocked_and_quarantine_delete_restore() {
        let env = IsolatedContextMenuTestEnv::new("full");
        let existing_exe = env.temp_dir.join("ExistingTool.exe");
        let missing_exe = env.temp_dir.join("DeletedTool.exe");
        let handler_dll = env.temp_dir.join("DemoHandler.dll");
        fs::write(&existing_exe, b"MZ-tool").unwrap();
        fs::write(&handler_dll, b"MZ-dll").unwrap();

        let static_valid_path = format!(r"{}\Classes\*\shell\ValidTool", env.reg_root);
        let static_valid = CURRENT_USER.create(&static_valid_path).unwrap();
        static_valid
            .set_string("MUIVerb", r"@%SystemRoot%\system32\shell32.dll,-30312")
            .unwrap();
        let static_valid_cmd = CURRENT_USER
            .create(format!(r"{static_valid_path}\command"))
            .unwrap();
        static_valid_cmd
            .set_string("", format!("\"{}\" \"%1\"", existing_exe.display()))
            .unwrap();

        let static_broken_path = format!(
            r"{}\Classes\Directory\Background\shell\BrokenTool",
            env.reg_root
        );
        let static_broken = CURRENT_USER.create(&static_broken_path).unwrap();
        static_broken.set_string("MUIVerb", "已失效插件").unwrap();
        let static_broken_cmd = CURRENT_USER
            .create(format!(r"{static_broken_path}\command"))
            .unwrap();
        static_broken_cmd
            .set_string("", format!("\"{}\"", missing_exe.display()))
            .unwrap();

        let demo_clsid = "{11112222-3333-4444-5555-666677778888}";
        let clsid_inproc = CURRENT_USER
            .create(format!(
                r"{}\Classes\CLSID\{demo_clsid}\InprocServer32",
                env.reg_root
            ))
            .unwrap();
        clsid_inproc
            .set_string("", handler_dll.to_string_lossy().as_ref())
            .unwrap();

        let com_key = CURRENT_USER
            .create(format!(
                r"{}\Classes\*\shellex\ContextMenuHandlers\DemoComExt",
                env.reg_root
            ))
            .unwrap();
        com_key.set_string("", demo_clsid).unwrap();

        let scan_cfg = ContextMenuScanRoot {
            installed_apps: Vec::new(),
            test_hkcu_root: Some(env.reg_root.clone()),
        };

        let items = scan_context_menu_items_at(&scan_cfg);
        assert_eq!(items.len(), 3);

        let valid_item = items
            .iter()
            .find(|i| i.key_name == "ValidTool")
            .expect("ValidTool found");
        assert!(!valid_item.label.starts_with('@'));
        assert!(valid_item.target_exists);
        assert!(!valid_item.is_broken);
        assert!(valid_item.enabled);

        let broken_item = items
            .iter()
            .find(|i| i.key_name == "BrokenTool")
            .expect("BrokenTool found");
        assert!(broken_item.is_broken);
        assert!(!broken_item.target_exists);

        let com_item = items
            .iter()
            .find(|i| i.key_name == "DemoComExt")
            .expect("DemoComExt found");
        assert!(com_item.target_exists);
        assert!(!com_item.is_broken);
        assert!(com_item.enabled);
        assert_eq!(com_item.clsid.as_deref(), Some(demo_clsid));

        set_context_menu_enabled_at(valid_item, false, false, false, None)
            .expect("disable static menu");
        let after_dis = scan_context_menu_items_at(&scan_cfg);
        assert!(
            !after_dis
                .iter()
                .find(|i| i.key_name == "ValidTool")
                .unwrap()
                .enabled
        );
        set_context_menu_enabled_at(valid_item, true, false, false, None)
            .expect("re-enable static menu");
        let after_en = scan_context_menu_items_at(&scan_cfg);
        assert!(
            after_en
                .iter()
                .find(|i| i.key_name == "ValidTool")
                .unwrap()
                .enabled
        );

        set_context_menu_enabled_at(com_item, false, false, false, None)
            .expect("block COM handler");
        let after_block = scan_context_menu_items_at(&scan_cfg);
        assert!(
            !after_block
                .iter()
                .find(|i| i.key_name == "DemoComExt")
                .unwrap()
                .enabled
        );
        set_context_menu_enabled_at(com_item, true, false, false, None)
            .expect("unblock COM handler");
        let after_unblock = scan_context_menu_items_at(&scan_cfg);
        assert!(
            after_unblock
                .iter()
                .find(|i| i.key_name == "DemoComExt")
                .unwrap()
                .enabled
        );

        let quarantine_dir = env.temp_dir.join("Quarantine");
        let cleanup_opts = CleanupOptions {
            quarantine_root: Some(quarantine_dir.clone()),
            delete_mode: DeleteMode::Quarantine,
            dry_run: false,
            enable_elevated_fallback: false,
            ..CleanupOptions::default()
        };
        let del_rep = delete_broken_context_menu_items_with_options(
            std::slice::from_ref(broken_item),
            &cleanup_opts,
            false,
            None,
        )
        .expect("quarantine delete broken context menu");
        assert_eq!(
            del_rep.deleted_count, 1,
            "errors: {:?}",
            del_rep.failed_items
        );
        assert_eq!(scan_context_menu_items_at(&scan_cfg).len(), 2);

        let tx_id = del_rep.tx_reports[0].manifest.tx_id.clone();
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
        .expect("restore broken context menu");
        assert_eq!(restore_rep.restored_count, 1);
        assert_eq!(scan_context_menu_items_at(&scan_cfg).len(), 3);
    }

    #[test]
    fn worker_exec_context_menu_legacy_disable_requires_valid_sid_for_hkcu() {
        let bad_ctx = UserContext {
            user_sid: String::new(),
            ..Default::default()
        };
        let res = worker_exec_context_menu_set_legacy_disable(
            &bad_ctx,
            RegistryHive::Hkcu,
            RegistryView::Native64,
            r"SOFTWARE\Classes\*\shell\DemoVerb",
            true,
            true,
        );
        assert!(
            matches!(res, Err(StartupError::InvalidArgument(_))),
            "HKCU 分支空 SID 必须被拒绝: {res:?}"
        );
    }
}
