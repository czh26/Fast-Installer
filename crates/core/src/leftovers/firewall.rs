//! Windows Defender 防火墙规则残留扫描、完整属性快照备份与还原模块。
//!
//! - 只读扫描：通过 `INetFwPolicy2::Rules` 枚举入站/出站规则，检查 `ApplicationName`
//!   是否指向被卸载软件的独占安装目录；
//! - 备份：删除前完整快照规则全部属性至 `.fw.json`；
//! - 还原：重建 `NetFwRule` COM 对象并按约束顺序恢复属性后调用 `INetFwRules::Add`。

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{E_ACCESSDENIED, ERROR_FILE_NOT_FOUND, S_OK, VARIANT_BOOL};
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, INetFwRule, INetFwRules, NET_FW_ACTION, NET_FW_ACTION_ALLOW,
    NET_FW_ACTION_BLOCK, NET_FW_RULE_DIR_IN, NET_FW_RULE_DIR_OUT, NET_FW_RULE_DIRECTION,
    NetFwPolicy2, NetFwRule,
};
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
use windows::Win32::System::Ole::IEnumVARIANT;
use windows::core::{BSTR, Interface};

use crate::ipc::client::ElevatedClient;
use crate::ipc::protocol::{Request, Response};
use crate::model::{Evidence, InstalledApp, LeftoverItem, LeftoverKind, LeftoverLocation};
use crate::quarantine::QuarantineError;
use crate::quarantine::tx::ConflictPolicy;

use super::com_util::{ComApartmentGuard, OwnedVariant, bstr_to_string};
use super::{
    MatchTerms, ScanContext, is_path_equal_or_under, is_unsafe_substring_anchor,
    make_leftover_item, normalize_path,
};

/// 单次防火墙扫描最多遍历规则条数，防止极端环境阻塞。
const MAX_FIREWALL_RULES: usize = 20_000;

/// 单次防火墙规则扫描输出。
#[derive(Debug, Default)]
pub(crate) struct FirewallScanOutput {
    pub items: Vec<LeftoverItem>,
    pub skipped_reasons: Vec<String>,
}

/// 隔离区中保存的防火墙规则完整属性快照（`.fw.json`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallRuleSnapshot {
    pub name: String,
    pub description: String,
    pub application_name: String,
    pub service_name: String,
    pub protocol: i32,
    pub local_ports: String,
    pub remote_ports: String,
    pub local_addresses: String,
    pub remote_addresses: String,
    pub icmp_types_and_codes: String,
    pub direction: i32,
    pub interface_types: String,
    pub enabled: bool,
    pub grouping: String,
    pub profiles: i32,
    pub edge_traversal: bool,
    pub action: i32,
}

/// 防火墙规则还原结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FirewallRestoreOutcome {
    Restored { method: String },
    Skipped { reason: String },
    Conflict { target: String, detail: String },
}

/// 只读枚举 `INetFwPolicy2::Rules` 匹配指向目标安装目录的防火墙规则。
pub(crate) fn scan_firewall(
    _app: &InstalledApp,
    terms: &MatchTerms,
    ctx: &ScanContext,
) -> FirewallScanOutput {
    let mut output = FirewallScanOutput::default();
    if !ctx.scan_system_objects {
        return output;
    }
    let Some(ref install_dir) = terms.normalized_install_location else {
        return output;
    };
    if is_unsafe_substring_anchor(install_dir) {
        return output;
    }

    match scan_firewall_com(install_dir) {
        Ok(items) => output.items = items,
        Err(msg) => output.skipped_reasons.push(msg),
    }
    output
}

fn open_fw_rules() -> Result<(ComApartmentGuard, INetFwPolicy2, INetFwRules), String> {
    let guard = ComApartmentGuard::init_sta()?;
    // SAFETY: 当前线程已初始化 COM 套间，`NetFwPolicy2` 为系统内置防火墙策略组件。
    let policy: INetFwPolicy2 =
        unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) }
            .map_err(|e| format!("创建 NetFwPolicy2 COM 对象失败：{e}"))?;
    // SAFETY: 读取防火墙规则集合接口。
    let rules: INetFwRules =
        unsafe { policy.Rules() }.map_err(|e| format!("读取防火墙 Rules 集合失败：{e}"))?;
    Ok((guard, policy, rules))
}

fn scan_firewall_com(install_dir: &Path) -> Result<Vec<LeftoverItem>, String> {
    let (_com, _policy, rules) = open_fw_rules()?;
    // SAFETY: 获取 COM 枚举器 `_NewEnum`。
    let unk = unsafe { rules._NewEnum() }.map_err(|e| format!("获取防火墙规则枚举器失败：{e}"))?;
    let enum_var: IEnumVARIANT = unk
        .cast()
        .map_err(|e| format!("转换防火墙枚举器为 IEnumVARIANT 失败：{e}"))?;

    let mut items = Vec::new();
    let mut count = 0usize;

    loop {
        if count >= MAX_FIREWALL_RULES {
            break;
        }
        let mut var_slot = [OwnedVariant::default()];
        let mut fetched = 0u32;
        // SAFETY: `var_slot` 为有效可写单元素数组，`OwnedVariant::drop` 确保退出作用域后调用 `VariantClear`。
        let hr = unsafe {
            let slice = std::slice::from_raw_parts_mut(&mut var_slot[0].0 as *mut _, 1);
            enum_var.Next(slice, &mut fetched)
        };
        if hr != S_OK || fetched == 0 {
            break;
        }
        count += 1;

        let Some(rule) = var_slot[0].cast_interface::<INetFwRule>() else {
            continue;
        };

        // SAFETY: 读取防火墙规则的只读 `ApplicationName` 属性。
        let Ok(app_bstr) = (unsafe { rule.ApplicationName() }) else {
            continue;
        };
        let app_raw = bstr_to_string(&app_bstr);
        if !rule_app_matches_install_dir(&app_raw, install_dir) {
            continue;
        }

        // SAFETY: 读取防火墙规则显示名称。
        let name = unsafe { rule.Name() }
            .map(|b| bstr_to_string(&b))
            .unwrap_or_default();
        if name.trim().is_empty() {
            continue;
        }
        // SAFETY: 读取防火墙规则方向、动作与协议号。
        let (dir_raw, act_raw, proto_raw) =
            unsafe { (rule.Direction(), rule.Action(), rule.Protocol()) };
        let dir_label = direction_label(dir_raw.unwrap_or(NET_FW_RULE_DIR_IN));
        let act_label = action_label(act_raw.unwrap_or(NET_FW_ACTION_ALLOW));
        let protocol = proto_raw.ok();

        items.push(make_leftover_item(
            LeftoverKind::FirewallRule,
            LeftoverLocation::FirewallRule {
                name: name.clone(),
                direction: dir_label.to_owned(),
                action: act_label.to_owned(),
                application_name: app_raw.clone(),
                protocol,
            },
            0,
            vec![Evidence::FirewallRuleInInstallDir {
                rule_name: name,
                app_path: app_raw,
            }],
        ));
    }

    Ok(items)
}

/// 纯函数：判断防火墙规则的 `ApplicationName`（可能含环境变量与引号）是否指向安装目录。
pub fn rule_app_matches_install_dir(app_name: &str, install_dir: &Path) -> bool {
    if is_unsafe_substring_anchor(install_dir) {
        return false;
    }
    let trimmed = app_name.trim().trim_matches('"').trim();
    if trimmed.is_empty() {
        return false;
    }
    let Some(norm_app) = normalize_path(trimmed) else {
        return false;
    };
    is_path_equal_or_under(&norm_app, install_dir)
}

fn direction_label(dir: NET_FW_RULE_DIRECTION) -> &'static str {
    if dir == NET_FW_RULE_DIR_OUT {
        "出站"
    } else if dir == NET_FW_RULE_DIR_IN {
        "入站"
    } else {
        "未知"
    }
}

fn action_label(act: NET_FW_ACTION) -> &'static str {
    if act == NET_FW_ACTION_BLOCK {
        "阻止"
    } else if act == NET_FW_ACTION_ALLOW {
        "允许"
    } else {
        "未知"
    }
}

/// 备份防火墙规则全部属性并从 Windows 防火墙精确移除单条匹配规则（无权限时按需经 Worker 执行）。
#[allow(clippy::too_many_arguments)]
pub(crate) fn backup_and_delete_firewall_rule(
    rule_name: &str,
    application_name: &str,
    direction: &str,
    protocol: Option<i32>,
    backup_dir: &Path,
    stem: &str,
    should_backup: bool,
    client: Option<&ElevatedClient>,
) -> Result<Option<PathBuf>, QuarantineError> {
    if rule_name.trim().is_empty() {
        return Err(QuarantineError::InvalidArgument(
            "防火墙规则名称不能为空".to_owned(),
        ));
    }

    match backup_and_delete_firewall_rule_local(
        rule_name,
        application_name,
        direction,
        protocol,
        should_backup,
    ) {
        Ok(opt_snap) => write_fw_snapshot_opt(backup_dir, stem, opt_snap),
        Err(QuarantineError::AccessDenied { .. }) => {
            let Some(c) = client else {
                return Err(QuarantineError::ElevationRequired(format!(
                    "删除防火墙规则 \"{rule_name}\" 需要管理员权限"
                )));
            };
            let resp = c
                .call(Request::BackupAndDeleteFirewallRule {
                    rule_name: rule_name.to_owned(),
                    application_name: application_name.to_owned(),
                    direction: direction.to_owned(),
                    protocol,
                    dry_run: false,
                })
                .map_err(crate::quarantine::map_ipc_err)?;
            match resp {
                Response::FirewallOpResult {
                    succeeded: true,
                    snapshot_json,
                    ..
                } => {
                    if should_backup && let Some(raw_json) = snapshot_json {
                        let snap: FirewallRuleSnapshot = serde_json::from_str(&raw_json)?;
                        write_fw_snapshot_opt(backup_dir, stem, Some(snap))
                    } else {
                        Ok(None)
                    }
                }
                Response::FirewallOpResult { message, .. } => Err(QuarantineError::Win32 {
                    context: "Worker BackupAndDeleteFirewallRule",
                    code: 5,
                    message,
                }),
                other => Err(QuarantineError::Win32 {
                    context: "Worker BackupAndDeleteFirewallRule",
                    code: 0,
                    message: format!("非预期防火墙 IPC 响应：{other:?}"),
                }),
            }
        }
        Err(err) => Err(err),
    }
}

fn write_fw_snapshot_opt(
    backup_dir: &Path,
    stem: &str,
    opt_snap: Option<FirewallRuleSnapshot>,
) -> Result<Option<PathBuf>, QuarantineError> {
    let Some(snap) = opt_snap else {
        return Ok(None);
    };
    std::fs::create_dir_all(crate::quarantine::to_win32_long_path(backup_dir))?;
    let path = backup_dir.join(format!("{stem}.fw.json"));
    std::fs::write(
        crate::quarantine::to_win32_long_path(&path),
        serde_json::to_vec_pretty(&snap)?,
    )?;
    Ok(Some(path))
}

/// 本地备份防火墙规则属性并精确移除匹配的唯一规则实例（返回 `Ok(None)` 表示精确匹配规则已不存在）。
///
/// 由于 `INetFwRules::Remove(name)` 仅按名称删除集合中排在首位的规则（同名不同应用会误删其它在装软件），
/// 本函数先枚举定位精确匹配 `Name + ApplicationName + Direction + Protocol` 的单条 COM 对象，
/// 将其临时改名为唯一随机名后再调用 `Remove(&temp_name)`，确保 100% 不伤及同名其它规则。
pub fn backup_and_delete_firewall_rule_local(
    rule_name: &str,
    application_name: &str,
    direction: &str,
    protocol: Option<i32>,
    capture_snapshot: bool,
) -> Result<Option<FirewallRuleSnapshot>, QuarantineError> {
    let (_com, _policy, rules) = open_fw_rules().map_err(|e| QuarantineError::Win32 {
        context: "NetFwPolicy2",
        code: 0,
        message: e,
    })?;

    let matched_rule =
        find_matching_rule_object(&rules, rule_name, application_name, direction, protocol)?;
    let Some(rule) = matched_rule else {
        return Ok(None);
    };

    let snapshot = if capture_snapshot {
        Some(capture_rule_snapshot(&rule))
    } else {
        None
    };

    // 先对该精确 COM 规则实例改名为一次性唯一标识再删除，杜绝误删其它软件的同名规则。
    let unique_tmp_name = format!(
        "__FU_DEL_{}_{}",
        std::process::id(),
        crate::quarantine::random_hex(8)
    );
    let tmp_bstr = BSTR::from(unique_tmp_name.as_str());
    let orig_bstr = BSTR::from(rule_name);

    // SAFETY: `rule` 为有效 `INetFwRule` 对象，通过 `SetName` 赋予唯一临时名称。
    if let Err(err) = unsafe { rule.SetName(&tmp_bstr) } {
        if is_fw_access_denied(err.code().0 as u32) {
            return Err(QuarantineError::AccessDenied {
                path: PathBuf::from(rule_name),
                message: err.message(),
            });
        }
        return Err(QuarantineError::from_win32_error(
            "INetFwRule::SetName(temp)",
            err,
        ));
    }

    // SAFETY: 调用 `INetFwRules::Remove` 仅删除已改名的唯一目标实例。
    match unsafe { rules.Remove(&tmp_bstr) } {
        Ok(()) => Ok(snapshot),
        Err(err) if is_fw_not_found(err.code().0 as u32) => Ok(None),
        Err(err) => {
            // 删除失败时尽力恢复原始规则名，不留下临时名残骸
            // SAFETY: 恢复原始名称。
            let _ = unsafe { rule.SetName(&orig_bstr) };
            if is_fw_access_denied(err.code().0 as u32) {
                Err(QuarantineError::AccessDenied {
                    path: PathBuf::from(rule_name),
                    message: err.message(),
                })
            } else {
                Err(QuarantineError::from_win32_error(
                    "INetFwRules::Remove",
                    err,
                ))
            }
        }
    }
}

fn find_matching_rule_object(
    rules: &INetFwRules,
    rule_name: &str,
    application_name: &str,
    direction: &str,
    protocol: Option<i32>,
) -> Result<Option<INetFwRule>, QuarantineError> {
    // 严格通过枚举精确匹配 Name + ApplicationName + Direction + Protocol（避免重名规则错删）
    // SAFETY: 读取 `INetFwRules` COM 集合的只读枚举器接口。
    if let Ok(unk) = unsafe { rules._NewEnum() }
        && let Ok(enum_var) = unk.cast::<IEnumVARIANT>()
    {
        for _ in 0..MAX_FIREWALL_RULES {
            let mut slot = [OwnedVariant::default()];
            let mut fetched = 0u32;
            // SAFETY: 读取单个规则对象到 `OwnedVariant` 中。
            let hr = unsafe {
                let slice = std::slice::from_raw_parts_mut(&mut slot[0].0 as *mut _, 1);
                enum_var.Next(slice, &mut fetched)
            };
            if hr != S_OK || fetched == 0 {
                break;
            }
            let Some(rule) = slot[0].cast_interface::<INetFwRule>() else {
                continue;
            };
            // SAFETY: 读取防火墙规则的只读 `Name` 属性。
            let cur_name = unsafe { rule.Name() }
                .map(|b| bstr_to_string(&b))
                .unwrap_or_default();
            if cur_name != rule_name {
                continue;
            }
            // SAFETY: 读取防火墙规则的只读 `ApplicationName`、`Direction` 与 `Protocol` 属性。
            let (app_res, dir_res, proto_res) =
                unsafe { (rule.ApplicationName(), rule.Direction(), rule.Protocol()) };
            let cur_app = app_res.map(|b| bstr_to_string(&b)).unwrap_or_default();
            let cur_dir = direction_label(dir_res.unwrap_or(NET_FW_RULE_DIR_IN));
            let cur_proto = proto_res.ok();
            let app_ok =
                application_name.is_empty() || cur_app.eq_ignore_ascii_case(application_name);
            let dir_ok = direction.is_empty() || cur_dir == direction;
            let proto_ok = protocol.is_none() || cur_proto == protocol;
            if app_ok && dir_ok && proto_ok {
                return Ok(Some(rule));
            }
        }
        return Ok(None);
    }

    // 仅在集合不支持枚举且未指定特定 ApplicationName 时才允许回退 `Item(name)`
    if !application_name.is_empty() {
        return Ok(None);
    }
    let name_bstr = BSTR::from(rule_name);
    // SAFETY: 按名称查找单条规则。
    match unsafe { rules.Item(&name_bstr) } {
        Ok(rule) => Ok(Some(rule)),
        Err(err) if is_fw_not_found(err.code().0 as u32) => Ok(None),
        Err(err) => Err(QuarantineError::from_win32_error("INetFwRules::Item", err)),
    }
}

fn capture_rule_snapshot(rule: &INetFwRule) -> FirewallRuleSnapshot {
    let bstr_or_empty = |res: windows::core::Result<BSTR>| -> String {
        res.map(|b| bstr_to_string(&b)).unwrap_or_default()
    };
    // SAFETY: 逐一读取只读 COM 属性。
    unsafe {
        FirewallRuleSnapshot {
            name: bstr_or_empty(rule.Name()),
            description: bstr_or_empty(rule.Description()),
            application_name: bstr_or_empty(rule.ApplicationName()),
            service_name: bstr_or_empty(rule.ServiceName()),
            protocol: rule.Protocol().unwrap_or(256),
            local_ports: bstr_or_empty(rule.LocalPorts()),
            remote_ports: bstr_or_empty(rule.RemotePorts()),
            local_addresses: bstr_or_empty(rule.LocalAddresses()),
            remote_addresses: bstr_or_empty(rule.RemoteAddresses()),
            icmp_types_and_codes: bstr_or_empty(rule.IcmpTypesAndCodes()),
            direction: rule.Direction().unwrap_or(NET_FW_RULE_DIR_IN).0,
            interface_types: bstr_or_empty(rule.InterfaceTypes()),
            enabled: rule.Enabled().map(|v| v.0 != 0).unwrap_or(true),
            grouping: bstr_or_empty(rule.Grouping()),
            profiles: rule.Profiles().unwrap_or(0x7FFF_FFFF),
            edge_traversal: rule.EdgeTraversal().map(|v| v.0 != 0).unwrap_or(false),
            action: rule.Action().unwrap_or(NET_FW_ACTION_ALLOW).0,
        }
    }
}

/// 检查指定名称的防火墙规则当前是否存在。
pub fn check_firewall_rule_exists_local(rule_name: &str) -> Result<bool, QuarantineError> {
    let (_com, _policy, rules) = open_fw_rules().map_err(|e| QuarantineError::Win32 {
        context: "NetFwPolicy2",
        code: 0,
        message: e,
    })?;
    let name_bstr = BSTR::from(rule_name);
    // SAFETY: 按名只读查询规则是否存在。
    match unsafe { rules.Item(&name_bstr) } {
        Ok(_) => Ok(true),
        Err(err) if is_fw_not_found(err.code().0 as u32) => Ok(false),
        Err(err) => Err(QuarantineError::from_win32_error("INetFwRules::Item", err)),
    }
}

/// 从隔离区 `.fw.json` 快照还原防火墙规则。
pub(crate) fn restore_firewall_rule_from_snapshot(
    snapshot_path: &Path,
    conflict_policy: ConflictPolicy,
    client: Option<&ElevatedClient>,
) -> Result<FirewallRestoreOutcome, QuarantineError> {
    let bytes = std::fs::read(crate::quarantine::to_win32_long_path(snapshot_path))?;
    let snap: FirewallRuleSnapshot = serde_json::from_slice(&bytes)?;

    let exists = check_firewall_rule_exists_local(&snap.name).unwrap_or(false);
    if exists {
        match conflict_policy {
            ConflictPolicy::Skip => {
                return Ok(FirewallRestoreOutcome::Skipped {
                    reason: format!("防火墙规则 {} 已存在，按跳过策略保留现有规则", snap.name),
                });
            }
            ConflictPolicy::Ask => {
                return Ok(FirewallRestoreOutcome::Conflict {
                    target: snap.name,
                    detail: "目标防火墙规则已被重新创建，需要确认是否覆盖".to_owned(),
                });
            }
            ConflictPolicy::Overwrite => {}
        }
    }

    let overwrite = conflict_policy == ConflictPolicy::Overwrite;
    match restore_firewall_rule_local(&snap, overwrite) {
        Ok(()) => Ok(FirewallRestoreOutcome::Restored {
            method: "INetFwRules::Add(完整属性还原)".to_owned(),
        }),
        Err(QuarantineError::AccessDenied { .. }) => {
            let Some(c) = client else {
                return Err(QuarantineError::ElevationRequired(format!(
                    "还原防火墙规则 \"{}\" 需要管理员权限",
                    snap.name
                )));
            };
            let snapshot_json = serde_json::to_string(&snap)?;
            let resp = c
                .call(Request::RestoreFirewallRule {
                    snapshot_json,
                    overwrite,
                    dry_run: false,
                })
                .map_err(crate::quarantine::map_ipc_err)?;
            match resp {
                Response::FirewallOpResult {
                    succeeded: true,
                    message,
                    ..
                } => Ok(FirewallRestoreOutcome::Restored {
                    method: format!("Worker INetFwRules::Add（{message}）"),
                }),
                Response::FirewallOpResult { message, .. } => Err(QuarantineError::Win32 {
                    context: "Worker RestoreFirewallRule",
                    code: 5,
                    message,
                }),
                other => Err(QuarantineError::Win32 {
                    context: "Worker RestoreFirewallRule",
                    code: 0,
                    message: format!("非预期防火墙还原 IPC 响应：{other:?}"),
                }),
            }
        }
        Err(err) => Err(err),
    }
}

/// 在本地进程内按快照重建并注册 `INetFwRule`。
pub fn restore_firewall_rule_local(
    snap: &FirewallRuleSnapshot,
    overwrite: bool,
) -> Result<(), QuarantineError> {
    let (_com, _policy, rules) = open_fw_rules().map_err(|e| QuarantineError::Win32 {
        context: "NetFwPolicy2",
        code: 0,
        message: e,
    })?;

    if overwrite {
        let name_b = BSTR::from(snap.name.as_str());
        // SAFETY: 若存在同名旧规则则先移除。
        let _ = unsafe { rules.Remove(&name_b) };
    }

    // SAFETY: 创建新的 `NetFwRule` COM 对象实例。
    let rule: INetFwRule = unsafe { CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER) }
        .map_err(|e| QuarantineError::from_win32_error("CoCreateInstance(NetFwRule)", e))?;

    // SAFETY: 依次写回快照属性；先写 Protocol，再按协议类型写 Ports / IcmpTypesAndCodes。
    unsafe {
        rule.SetName(&BSTR::from(snap.name.as_str()))
            .map_err(|e| map_fw_set_err("SetName", e))?;
        if !snap.description.is_empty() {
            let _ = rule.SetDescription(&BSTR::from(snap.description.as_str()));
        }
        if !snap.application_name.is_empty() {
            rule.SetApplicationName(&BSTR::from(snap.application_name.as_str()))
                .map_err(|e| map_fw_set_err("SetApplicationName", e))?;
        }
        if !snap.service_name.is_empty() {
            let _ = rule.SetServiceName(&BSTR::from(snap.service_name.as_str()));
        }
        rule.SetProtocol(snap.protocol)
            .map_err(|e| map_fw_set_err("SetProtocol", e))?;
        if (snap.protocol == 6 || snap.protocol == 17) && !snap.local_ports.is_empty() {
            let _ = rule.SetLocalPorts(&BSTR::from(snap.local_ports.as_str()));
        }
        if (snap.protocol == 6 || snap.protocol == 17) && !snap.remote_ports.is_empty() {
            let _ = rule.SetRemotePorts(&BSTR::from(snap.remote_ports.as_str()));
        }
        if !snap.local_addresses.is_empty() {
            let _ = rule.SetLocalAddresses(&BSTR::from(snap.local_addresses.as_str()));
        }
        if !snap.remote_addresses.is_empty() {
            let _ = rule.SetRemoteAddresses(&BSTR::from(snap.remote_addresses.as_str()));
        }
        if (snap.protocol == 1 || snap.protocol == 58) && !snap.icmp_types_and_codes.is_empty() {
            let _ = rule.SetIcmpTypesAndCodes(&BSTR::from(snap.icmp_types_and_codes.as_str()));
        }
        rule.SetDirection(NET_FW_RULE_DIRECTION(snap.direction))
            .map_err(|e| map_fw_set_err("SetDirection", e))?;
        if !snap.interface_types.is_empty() {
            let _ = rule.SetInterfaceTypes(&BSTR::from(snap.interface_types.as_str()));
        }
        rule.SetProfiles(snap.profiles)
            .map_err(|e| map_fw_set_err("SetProfiles", e))?;
        if !snap.grouping.is_empty() {
            let _ = rule.SetGrouping(&BSTR::from(snap.grouping.as_str()));
        }
        let _ = rule.SetEdgeTraversal(VARIANT_BOOL(if snap.edge_traversal { -1 } else { 0 }));
        rule.SetAction(NET_FW_ACTION(snap.action))
            .map_err(|e| map_fw_set_err("SetAction", e))?;
        rule.SetEnabled(VARIANT_BOOL(if snap.enabled { -1 } else { 0 }))
            .map_err(|e| map_fw_set_err("SetEnabled", e))?;

        rules.Add(&rule).map_err(|e| {
            if is_fw_access_denied(e.code().0 as u32) {
                QuarantineError::AccessDenied {
                    path: PathBuf::from(&snap.name),
                    message: e.message(),
                }
            } else {
                QuarantineError::from_win32_error("INetFwRules::Add", e)
            }
        })?;
    }

    Ok(())
}

fn map_fw_set_err(ctx: &'static str, err: windows::core::Error) -> QuarantineError {
    QuarantineError::from_win32_error(ctx, err)
}

fn is_fw_not_found(hr: u32) -> bool {
    (hr & 0xFFFF) == ERROR_FILE_NOT_FOUND.0
}

fn is_fw_access_denied(hr: u32) -> bool {
    hr == E_ACCESSDENIED.0 as u32 || (hr & 0xFFFF) == 5
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    #[test]
    fn firewall_app_path_matching_handles_quotes_and_env() {
        let dir = Path::new(r"C:\Program Files\AcmeApp");
        assert!(rule_app_matches_install_dir(
            r"C:\Program Files\AcmeApp\acme.exe",
            dir
        ));
        assert!(rule_app_matches_install_dir(
            r#""C:\Program Files\AcmeApp\bin\daemon.exe""#,
            dir
        ));
        assert!(rule_app_matches_install_dir(
            r"%ProgramFiles%\AcmeApp\acme.exe",
            dir
        ));
        assert!(!rule_app_matches_install_dir(
            r"C:\Program Files\AcmeApp2\acme.exe",
            dir
        ));
        assert!(!rule_app_matches_install_dir("", dir));
    }

    #[test]
    fn readonly_firewall_scan_benchmark_never_modifies_host() {
        let app = InstalledApp {
            key_name: "NonExistentBenchFwApp".into(),
            name: "NonExistentBenchFwApp".into(),
            install_location: r"C:\__FastUninstaller_NonExistent_Bench_Fw__".into(),
            ..Default::default()
        };
        let terms = crate::leftovers::match_terms(&app);
        let mut ctx = ScanContext::empty_for_test();
        ctx.scan_system_objects = true;

        let t0 = Instant::now();
        let out = scan_firewall(&app, &terms, &ctx);
        let elapsed = t0.elapsed();
        assert!(out.items.is_empty());
        println!(
            "[P2-2 基准] 防火墙规则全量只读枚举耗时：{:.2} ms（跳过原因：{:?}）",
            elapsed.as_secs_f64() * 1000.0,
            out.skipped_reasons
        );
    }
}
