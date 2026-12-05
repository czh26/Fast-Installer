//! 仅限 Debug 构建（`#[cfg(debug_assertions)]`）的人工管理员真机验证辅助模块。
//!
//! 用于在管理员权限下按需创建/清理名为 `FastUninstallerTest_*` 的假服务、假计划任务与假防火墙规则，
//! 便于人工端到端验证「扫描 → 隔离删除 → 撤销还原 → 清理测试对象」全链路。
//!
//! **安全铁律**：默认 `cargo test` 绝不会自动调用本模块在宿主创建任何真实系统对象；
//! 所有写入对象名称均强制以 `FastUninstallerTest_` 开头且处于停用/按需状态。

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::ERROR_SERVICE_EXISTS;
use windows::Win32::NetworkManagement::WindowsFirewall::{
    NET_FW_ACTION_BLOCK, NET_FW_RULE_DIR_OUT,
};
use windows::Win32::System::Services::{
    CreateServiceW, OpenSCManagerW, SC_MANAGER_CREATE_SERVICE, SERVICE_ALL_ACCESS,
    SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, SERVICE_WIN32_OWN_PROCESS,
};
use windows::core::{HSTRING, PCWSTR};

use crate::ipc::client::ElevatedClient;
use crate::ipc::protocol::{Request, Response};
use crate::quarantine::QuarantineError;
use crate::quarantine::reg_hive::is_current_process_elevated;
use crate::safety::{KnownFoldersBlacklist, normalize_path};

use super::firewall::{
    FirewallRuleSnapshot, backup_and_delete_firewall_rule_local, restore_firewall_rule_local,
};
use super::services::{ScHandleGuard, stop_and_delete_service_local};
use super::tasks::{backup_and_delete_task_local, restore_task_local};

/// 所有测试对象名称前缀。
pub const DEBUG_TEST_PREFIX: &str = "FastUninstallerTest_";
/// Debug 测试服务名。
pub const DEBUG_TEST_SERVICE_NAME: &str = "FastUninstallerTest_Svc";
/// Debug 测试计划任务路径。
pub const DEBUG_TEST_TASK_PATH: &str = r"\FastUninstallerTest_Task";
/// Debug 测试防火墙规则名。
pub const DEBUG_TEST_FW_RULE_NAME: &str = "FastUninstallerTest_FwRule";
/// Debug 测试占位可执行文件名。
pub const DEBUG_TEST_DUMMY_EXE: &str = "FastUninstallerTest_Dummy.exe";

/// 创建或清理 `FastUninstallerTest_*` 测试对象的执行报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DebugTestObjectsReport {
    pub install_dir: PathBuf,
    pub dummy_exe: PathBuf,
    pub created: Vec<String>,
    pub cleaned: Vec<String>,
    pub message: String,
}

/// 返回默认的测试临时安装目录（位于 `%TEMP%\FastUninstallerTest_Fixture`）。
pub fn default_debug_fixture_dir() -> PathBuf {
    std::env::temp_dir().join("FastUninstallerTest_Fixture")
}

/// 创建 `FastUninstallerTest_*` 测试对象（若当前进程未提权且传入 `client`，自动委托 Worker 执行）。
pub fn create_debug_test_objects(
    install_dir: &Path,
    client: Option<&ElevatedClient>,
) -> Result<DebugTestObjectsReport, QuarantineError> {
    if !is_current_process_elevated() {
        let Some(c) = client else {
            return Err(QuarantineError::ElevationRequired(
                "创建 FastUninstallerTest_* 系统测试对象需要管理员权限或提权 Worker".to_owned(),
            ));
        };
        let resp = c
            .call(Request::DebugSetupTestObjects {
                install_dir: install_dir.display().to_string(),
                cleanup_only: false,
            })
            .map_err(crate::quarantine::map_ipc_err)?;
        return match resp {
            Response::DebugTestObjectsResult {
                created,
                cleaned,
                message,
            } => Ok(DebugTestObjectsReport {
                install_dir: install_dir.to_path_buf(),
                dummy_exe: install_dir.join(DEBUG_TEST_DUMMY_EXE),
                created,
                cleaned,
                message,
            }),
            other => Err(QuarantineError::Win32 {
                context: "Worker DebugSetupTestObjects(create)",
                code: 0,
                message: format!("非预期 IPC 响应：{other:?}"),
            }),
        };
    }

    create_debug_test_objects_local(install_dir)
}

/// 清理 `FastUninstallerTest_*` 测试对象（若当前进程未提权且传入 `client`，自动委托 Worker 执行）。
pub fn cleanup_debug_test_objects(
    install_dir: Option<&Path>,
    client: Option<&ElevatedClient>,
) -> Result<DebugTestObjectsReport, QuarantineError> {
    let dir = install_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(default_debug_fixture_dir);

    if !is_current_process_elevated() {
        let Some(c) = client else {
            return Err(QuarantineError::ElevationRequired(
                "清理 FastUninstallerTest_* 系统测试对象需要管理员权限或提权 Worker".to_owned(),
            ));
        };
        let resp = c
            .call(Request::DebugSetupTestObjects {
                install_dir: dir.display().to_string(),
                cleanup_only: true,
            })
            .map_err(crate::quarantine::map_ipc_err)?;
        return match resp {
            Response::DebugTestObjectsResult {
                created,
                cleaned,
                message,
            } => Ok(DebugTestObjectsReport {
                install_dir: dir.clone(),
                dummy_exe: dir.join(DEBUG_TEST_DUMMY_EXE),
                created,
                cleaned,
                message,
            }),
            other => Err(QuarantineError::Win32 {
                context: "Worker DebugSetupTestObjects(cleanup)",
                code: 0,
                message: format!("非预期 IPC 响应：{other:?}"),
            }),
        };
    }

    cleanup_debug_test_objects_local(Some(&dir))
}

/// 本地（需已提权）创建 `FastUninstallerTest_*` 服务、计划任务、防火墙规则及占位 exe。
pub fn create_debug_test_objects_local(
    install_dir: &Path,
) -> Result<DebugTestObjectsReport, QuarantineError> {
    let norm = normalize_path(install_dir)?;
    let blacklist = KnownFoldersBlacklist::capture_current();
    if let Some(hit) = blacklist.check_path(&norm) {
        return Err(QuarantineError::Safety(
            crate::safety::SafetyError::RejectedByPolicy(format!(
                "测试目录不可位于受保护路径（{}）：{}",
                hit.label,
                norm.as_str()
            )),
        ));
    }

    fs::create_dir_all(norm.as_path())?;
    let dummy_exe = norm.as_path().join(DEBUG_TEST_DUMMY_EXE);
    if !dummy_exe.exists() {
        // 写入最小占位字节，仅供路径解析，绝不运行
        fs::write(&dummy_exe, b"MZ_FAST_UNINSTALLER_DEBUG_DUMMY")?;
    }
    let dummy_str = dummy_exe.display().to_string();

    let mut created = Vec::new();

    // 1. 创建停用/按需启动的测试服务 FastUninstallerTest_Svc
    create_dummy_service(DEBUG_TEST_SERVICE_NAME, &dummy_str)?;
    created.push(format!("Service:{DEBUG_TEST_SERVICE_NAME}"));

    // 2. 创建禁用状态的测试计划任务 \FastUninstallerTest_Task
    let task_xml = build_dummy_task_xml(&dummy_str);
    restore_task_local(DEBUG_TEST_TASK_PATH, &task_xml, true)?;
    created.push(format!("ScheduledTask:{DEBUG_TEST_TASK_PATH}"));

    // 3. 创建禁用状态的测试防火墙出站阻止规则 FastUninstallerTest_FwRule
    let fw_snap = FirewallRuleSnapshot {
        name: DEBUG_TEST_FW_RULE_NAME.to_owned(),
        description: "Fast Uninstaller Debug 手工验证测试规则（安全禁用）".to_owned(),
        application_name: dummy_str,
        service_name: String::new(),
        protocol: 6, // TCP
        local_ports: String::new(),
        remote_ports: "443".to_owned(),
        local_addresses: String::new(),
        remote_addresses: String::new(),
        icmp_types_and_codes: String::new(),
        direction: NET_FW_RULE_DIR_OUT.0,
        interface_types: "All".to_owned(),
        enabled: false,
        grouping: "FastUninstallerDebug".to_owned(),
        profiles: 0x7FFF_FFFF,
        edge_traversal: false,
        action: NET_FW_ACTION_BLOCK.0,
    };
    restore_firewall_rule_local(&fw_snap, true)?;
    created.push(format!("FirewallRule:{DEBUG_TEST_FW_RULE_NAME}"));

    Ok(DebugTestObjectsReport {
        install_dir: norm.to_path_buf(),
        dummy_exe,
        created,
        cleaned: Vec::new(),
        message:
            "已创建 FastUninstallerTest_* 测试服务、计划任务与防火墙规则（均处于禁用/未运行状态）"
                .to_owned(),
    })
}

/// 本地（需已提权）清理所有 `FastUninstallerTest_*` 测试对象。
pub fn cleanup_debug_test_objects_local(
    install_dir: Option<&Path>,
) -> Result<DebugTestObjectsReport, QuarantineError> {
    let dir = install_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(default_debug_fixture_dir);
    let dummy_exe = dir.join(DEBUG_TEST_DUMMY_EXE);
    let mut cleaned = Vec::new();

    if stop_and_delete_service_local(DEBUG_TEST_SERVICE_NAME, 5000).is_ok() {
        cleaned.push(format!("Service:{DEBUG_TEST_SERVICE_NAME}"));
    }
    if backup_and_delete_task_local(DEBUG_TEST_TASK_PATH, false).is_ok() {
        cleaned.push(format!("ScheduledTask:{DEBUG_TEST_TASK_PATH}"));
    }
    if backup_and_delete_firewall_rule_local(DEBUG_TEST_FW_RULE_NAME, "", "", None, false).is_ok() {
        cleaned.push(format!("FirewallRule:{DEBUG_TEST_FW_RULE_NAME}"));
    }

    if dir.exists() && dir.starts_with(std::env::temp_dir()) {
        let _ = fs::remove_dir_all(&dir);
        cleaned.push(format!("TempDir:{}", dir.display()));
    }

    Ok(DebugTestObjectsReport {
        install_dir: dir,
        dummy_exe,
        created: Vec::new(),
        cleaned,
        message: "已清理 FastUninstallerTest_* 测试服务、计划任务、防火墙规则与临时目录".to_owned(),
    })
}

fn create_dummy_service(name: &str, binary_path: &str) -> Result<(), QuarantineError> {
    // SAFETY: 连接 SCM 请求创建按需启动测试服务。
    let raw_scm =
        unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CREATE_SERVICE) }
            .map_err(|e| QuarantineError::from_win32_error("OpenSCManagerW(CREATE_SERVICE)", e))?;
    let scm = ScHandleGuard::from_handle(raw_scm).ok_or_else(|| QuarantineError::Win32 {
        context: "OpenSCManagerW(CREATE_SERVICE)",
        code: 0,
        message: "返回无效 SCM 句柄".to_owned(),
    })?;

    let name_h = HSTRING::from(name);
    let disp_h = HSTRING::from("Fast Uninstaller Debug Test Service");
    let bin_h = HSTRING::from(format!("\"{binary_path}\""));

    // SAFETY: 参数均为有效 `\0` 结尾宽字符串；服务为 `SERVICE_DEMAND_START`，不会自动启动。
    match unsafe {
        CreateServiceW(
            scm.raw(),
            &name_h,
            &disp_h,
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_DEMAND_START,
            SERVICE_ERROR_NORMAL,
            &bin_h,
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
        )
    } {
        Ok(h) => {
            let _guard = ScHandleGuard::from_handle(h);
            Ok(())
        }
        Err(err) if (err.code().0 as u32 & 0xFFFF) == ERROR_SERVICE_EXISTS.0 => Ok(()),
        Err(err) => Err(QuarantineError::from_win32_error("CreateServiceW", err)),
    }
}

fn build_dummy_task_xml(dummy_exe: &str) -> String {
    let escaped_exe = dummy_exe
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;");
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Fast Uninstaller Debug Test Scheduled Task (Disabled)</Description>
  </RegistrationInfo>
  <Settings>
    <Enabled>false</Enabled>
    <Hidden>false</Hidden>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>"{escaped_exe}"</Command>
      <Arguments>--debug-noop</Arguments>
    </Exec>
  </Actions>
</Task>"#
    )
}
