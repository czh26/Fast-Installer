//! 全量 14 类系统级防误删与防崩溃漏洞回归测试。
//!
//! 严格约束：
//! - 所有文件系统操作限定在 `%TEMP%\fu_sys_safety_*` 隔离目录并由 RAII 清理；
//! - 所有注册表操作限定在 `HKCU\Software\FastUninstallerTest\*` 沙箱键并由 RAII 清理；
//! - 绝不触碰任何真实系统目录、系统服务、系统计划任务或生产注册表键。

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use uninstaller_core::broken_entry::check_broken_entry_eligible;
use uninstaller_core::force_clean::{
    build_virtual_app_for_target, inspect_force_clean_preview, prepare_force_clean,
};
use uninstaller_core::ipc::protocol::{IpcFileOpMode, RegistryHive, RegistryView, UserContext};
use uninstaller_core::leftovers::{
    ExtendedRegistryOverride, MAX_MFT_INDEX_ENTRIES, ScanContext, scan_leftovers,
};
use uninstaller_core::model::{
    AppFlags, Confidence, DataNature, Evidence, InstalledApp, LeftoverItem, LeftoverKind,
    LeftoverLocation, Scope, SignatureStatus, SourceKind,
};
use uninstaller_core::quarantine::tx::{
    DeleteMode, ItemExecStatus, QuarantinedItem, SOURCE_VOLUME_HIDDEN_DIR, TxManifest, TxStatus,
    delete_path_recursive, schedule_delete_on_reboot_with_options, write_manifest_atomic,
};
use uninstaller_core::quarantine::{
    CleanupOptions, purge_in, resume_pending_transaction_in, worker_exec_backup_and_delete_task,
    worker_exec_delete_service, worker_exec_quarantine_file_op,
    worker_exec_schedule_delete_on_reboot,
};
use uninstaller_core::safety::{
    CoreWhitelist, KnownFoldersBlacklist, SafetyContext, SafetyGroup, evaluate_item,
    evaluate_leftovers, verify_path_against_guards,
};
use uninstaller_core::sources::chocolatey::{is_valid_chocolatey_package_id, parse_nuspec_xml};
use uninstaller_core::sources::merge::merge_all_sources;
use uninstaller_core::sources::scoop::{is_valid_scoop_package_name, parse_scoop_manifest};
use uninstaller_core::sources::uwp::{is_protected_uwp_package_name, uninstall_uwp_package};
use uninstaller_core::startup::context_menu::{
    ContextMenuItem, ContextMenuKind, ContextMenuScope,
    delete_broken_context_menu_items_with_options, is_protected_system_context_menu_clsid,
    is_protected_system_context_menu_item, is_protected_system_context_menu_key,
    set_context_menu_enabled_at,
};
use uninstaller_core::startup::items::{
    StartupItem, StartupSourceKind, delete_startup_items_with_options,
};
use uninstaller_core::trace::tracker::classify_path_noise;
use uninstaller_core::trace::{
    NoiseCategory, NoiseFilterConfig, TraceChangeSource, TraceFileAction, TraceFileChange,
    TraceIntegrity, TraceLog, save_trace_log_in,
};
use uninstaller_core::uninstall::{
    BatchItemStatus, BatchQueueItem, BatchUninstallMode, InstallerKind, RunOutcome,
    UninstallCompletionStatus, map_uninstall_outcome, split_command,
};
use uninstaller_core::unlock::actions::{HandleCloseTarget, close_handle_verified};
use uninstaller_core::unlock::rm::is_critical_system_process;
use uninstaller_core::workflow::{
    LeftoverSession, UninstallPreflight, UninstallerStepDisposition, assess_uninstaller_completion,
    execute_checked_cleanup, prepare_uninstall,
};
use windows_registry::CURRENT_USER;

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TempGuard(PathBuf);

impl TempGuard {
    fn new(tag: &str) -> Self {
        let id = format!(
            "fu_sys_safety_{tag}_{}_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos()),
            SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let p = std::env::temp_dir().join(id);
        fs::create_dir_all(&p).expect("create temp test dir");
        Self(p)
    }
}

impl Drop for TempGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct RegGuard(String);

impl RegGuard {
    fn new(tag: &str) -> Self {
        let id = format!(
            "sys_safety_{tag}_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        );
        Self(format!(r"Software\FastUninstallerTest\{id}"))
    }
}

impl Drop for RegGuard {
    fn drop(&mut self) {
        let _ = CURRENT_USER.remove_tree(&self.0);
    }
}

// ---------------------------------------------------------------------------
// 类别 1：路径守卫、盘符/引导目录硬黑名单与 NTFS 联接点（Junction）穿透拦截
// ---------------------------------------------------------------------------
#[test]
fn cat01_path_guards_block_boot_roots_and_junction_to_protected_dir() {
    let temp = TempGuard::new("cat01_junc");
    let mut bl = KnownFoldersBlacklist::capture_current();
    let wl = CoreWhitelist::new_builtin();

    // 盘符根、引导目录、系统目录必须被硬拦截
    for dangerous in [
        r"C:\",
        r"D:\",
        r"C:\Boot",
        r"C:\EFI",
        r"C:\Recovery",
        r"C:\Windows\System32",
        r"C:\Program Files",
        r"C:\ProgramData\Microsoft\Windows",
    ] {
        assert!(
            verify_path_against_guards(Path::new(dangerous), &bl, &wl).is_err(),
            "危险系统路径必须被 verify_path_against_guards 拦截：{dangerous}"
        );
    }

    // 在临时目录中构造真实 NTFS Junction 指向受保护目标，验证重解析点解析拦截
    let protected_real = temp.0.join("ProtectedTarget");
    fs::create_dir_all(&protected_real).unwrap();
    bl.add_protected_exact_dir(&protected_real, "测试受保护目录");

    let junction_link = temp.0.join("AliasToProtected");
    let status = Command::new("cmd.exe")
        .args([
            "/C",
            "mklink",
            "/J",
            &junction_link.to_string_lossy(),
            &protected_real.to_string_lossy(),
        ])
        .output();
    if let Ok(out) = status
        && out.status.success()
    {
        let res = verify_path_against_guards(&junction_link, &bl, &wl);
        // 清理联接点（remove_dir 仅删联接自身，不触碰目标）
        let _ = fs::remove_dir(&junction_link);
        assert!(
            res.is_err(),
            "指向受保护目录的 NTFS Junction 必须在规范化/守卫阶段被拦截"
        );
    }
}

// ---------------------------------------------------------------------------
// 类别 2：IPC Worker 纵深防御（服务、计划任务、重启删除非空目录、越界还原）
// ---------------------------------------------------------------------------
#[test]
fn cat02_worker_exec_guards_block_system_services_tasks_nonempty_dirs_and_escape() {
    let temp = TempGuard::new("cat02_worker");
    let user_ctx = UserContext::capture_current().unwrap_or_default();

    // 1) 系统核心服务与驱动禁止删除（即使 dry_run）
    for svc in [
        "RpcSs",
        "WinDefend",
        "EventLog",
        "BFE",
        "TrustedInstaller",
        "Wdf01000",
    ] {
        assert!(
            worker_exec_delete_service(svc, 1000, true).is_err(),
            "Worker 必须拒绝删除核心系统服务：{svc}"
        );
    }

    // 2) Windows 系统计划任务目录禁止删除
    assert!(
        worker_exec_backup_and_delete_task(r"\Microsoft\Windows\Defrag\ScheduledDefrag", true)
            .is_err()
    );
    assert!(
        worker_exec_backup_and_delete_task(
            r"\Microsoft\Windows Defender\Windows Defender Cache Maintenance",
            true
        )
        .is_err()
    );

    // 3) 非空目录与系统文件禁止登记重启后删除
    let nonempty = temp.0.join("NonEmptyDir");
    fs::create_dir_all(&nonempty).unwrap();
    fs::write(nonempty.join("data.bin"), b"important").unwrap();
    assert!(
        worker_exec_schedule_delete_on_reboot(&user_ctx, &nonempty.to_string_lossy(), true)
            .is_err(),
        "Worker 必须拒绝非空目录登记重启删除"
    );
    assert!(
        worker_exec_schedule_delete_on_reboot(&user_ctx, r"C:\Windows\System32\ntdll.dll", true)
            .is_err()
    );
    assert!(schedule_delete_on_reboot_with_options(&nonempty, true, None).is_err());

    // 4) RestoreFromQuarantine 源路径不在隔离区边界内时必须被 Worker 拦截
    let outside_file = temp.0.join("outside.txt");
    let victim_dst = temp.0.join("victim.txt");
    fs::write(&outside_file, b"attacker").unwrap();
    assert!(
        worker_exec_quarantine_file_op(
            &user_ctx,
            &outside_file.to_string_lossy(),
            Some(&victim_dst.to_string_lossy()),
            IpcFileOpMode::RestoreFromQuarantine { overwrite: true },
            true,
        )
        .is_err(),
        "越界非隔离区源路径的 RestoreFromQuarantine 必须被拦截"
    );
}

// ---------------------------------------------------------------------------
// 类别 3：解锁器关键系统进程、Explorer 保护与句柄核验
// ---------------------------------------------------------------------------
#[test]
fn cat03_unlocker_blocks_critical_processes_explorer_and_invalid_handles() {
    for proc_name in [
        "svchost.exe",
        "lsm.exe",
        "sihost.exe",
        "lsaiso.exe",
        "taskhostw.exe",
        "searchindexer.exe",
        "spoolsv.exe",
        "trustedinstaller.exe",
        "tiworker.exe",
        "memcompression",
        "secure system",
        "vmmem",
        "csrss.exe",
        "lsass.exe",
        "wininit.exe",
    ] {
        assert!(
            is_critical_system_process(1234, proc_name, None),
            "关键系统进程必须受到保护：{proc_name}"
        );
    }

    // 非法/伪句柄值（0 与 >= 0x8000_0000）必须被拒绝
    for bad_handle in [0u64, 0x8000_0000u64, u64::MAX] {
        let target = HandleCloseTarget {
            pid: std::process::id(),
            process_name: Some("demo.exe".to_owned()),
            exe_path: None,
            handle_value: bad_handle,
            expected_path: Some(r"C:\Temp\demo.bin".to_owned()),
            creation_time: 0,
        };
        assert!(
            close_handle_verified(&target, true, None).is_err(),
            "非法句柄值 {bad_handle:#x} 必须被拒绝"
        );
    }

    // %SystemRoot%\explorer.exe 禁止强制关句柄（即使 dry_run）
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
    let explorer_target = HandleCloseTarget {
        pid: 4321,
        process_name: Some("explorer.exe".to_owned()),
        exe_path: Some(format!(r"{sys_root}\explorer.exe")),
        handle_value: 0x40,
        expected_path: Some(r"C:\Temp\demo.bin".to_owned()),
        creation_time: 0,
    };
    assert!(
        close_handle_verified(&explorer_target, true, None).is_err(),
        "explorer.exe 必须禁止直接关闭文件句柄"
    );
}

// ---------------------------------------------------------------------------
// 类别 4 & 5：右键菜单内置系统项与启动项系统组件硬保护
// ---------------------------------------------------------------------------
#[test]
fn cat05_context_menu_and_startup_block_protected_system_items() {
    assert!(is_protected_system_context_menu_clsid(
        "{D969A300-E7FF-11d0-A93B-00A0C90F2719}" // New
    ));
    assert!(is_protected_system_context_menu_clsid(
        "{f3d06e7c-1e45-4a26-847e-f9fcdee59be0}" // CopyAsPathMenu
    ));
    assert!(is_protected_system_context_menu_key(r"Folder\shell\open"));
    assert!(is_protected_system_context_menu_key(r"Drive\shell\format"));

    let protected_menu = ContextMenuItem {
        id: "ctx_open".to_owned(),
        label: "打开".to_owned(),
        key_name: "open".to_owned(),
        raw_target: String::new(),
        target_path: None,
        clsid: None,
        target_exists: false,
        is_broken: true, // 即使人为伪造 is_broken=true，也必须被保护拒绝
        publisher: Some("Microsoft Corporation".to_owned()),
        signature_status: SignatureStatus::Valid,
        associated_app_name: None,
        enabled: true,
        container_label: "文件夹右键菜单 (Folder)".to_owned(),
        kind: ContextMenuKind::StaticShell,
        scope: ContextMenuScope::AllUsers,
        location: LeftoverLocation::Registry {
            hive: RegistryHive::Hklm,
            view: RegistryView::Native64,
            key_path: r"Software\Classes\Folder\shell\open".to_owned(),
            value_name: None,
        },
        blocked_key_override: None,
        needs_elevation: true,
    };
    assert!(is_protected_system_context_menu_item(&protected_menu));
    assert!(set_context_menu_enabled_at(&protected_menu, false, true, false, None).is_err());

    let del_rep = delete_broken_context_menu_items_with_options(
        &[protected_menu],
        &CleanupOptions {
            dry_run: true,
            ..Default::default()
        },
        false,
        None,
    )
    .expect("delete report");
    assert_eq!(del_rep.deleted_count, 0);
    assert!(!del_rep.failed_items.is_empty());

    // 受保护系统启动项（Windows Defender / SecurityHealth）必须拒绝删除
    let temp = TempGuard::new("cat05_startup");
    let sys_startup = StartupItem {
        id: "sys_sec".to_owned(),
        name: "SecurityHealth".to_owned(),
        command: r"C:\Windows\System32\SecurityHealthSystray.exe".to_owned(),
        target_path: Some(PathBuf::from(
            r"C:\Windows\System32\SecurityHealthSystray.exe",
        )),
        target_exists: true,
        publisher: Some("Microsoft Corporation".to_owned()),
        signature_status: SignatureStatus::Valid,
        associated_app_name: None,
        enabled: true,
        source_label: "系统级注册表 Run".to_owned(),
        source_kind: StartupSourceKind::RegistryRun,
        location: LeftoverLocation::Registry {
            hive: RegistryHive::Hklm,
            view: RegistryView::Native64,
            key_path: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run".to_owned(),
            value_name: Some("SecurityHealth".to_owned()),
        },
        needs_elevation: true,
        approved_key: None,
        approved_value_name: Some("SecurityHealth".to_owned()),
        delayed_auto_start: false,
    };
    let st_rep = delete_startup_items_with_options(
        &[sys_startup],
        &CleanupOptions {
            dry_run: true,
            ..Default::default()
        },
        None,
        &temp.0.join("disabled_services.json"),
    )
    .expect("startup delete report");
    assert_eq!(st_rep.deleted_count, 0);
    assert!(!st_rep.failed_items.is_empty());
}

// ---------------------------------------------------------------------------
// 类别 6：文件关联内置 ProgID（batfile）与共享 TypeLib 保护
// ---------------------------------------------------------------------------
#[test]
fn cat06_file_assoc_protects_builtin_progid_and_shared_typelib() {
    let temp = TempGuard::new("cat06_reg");
    let reg = RegGuard::new("cat06_reg");

    let app_dir = temp.0.join("CodePadPro");
    let other_dir = temp.0.join("OtherSuite");
    fs::create_dir_all(&app_dir).unwrap();
    fs::create_dir_all(&other_dir).unwrap();
    let app_exe = app_dir.join("codepad.exe");
    let other_dll = other_dir.join("other_lib.tlb");
    let app_tlb = app_dir.join("codepad.tlb");
    fs::write(&app_exe, b"MZ").unwrap();
    fs::write(&other_dll, b"TLB").unwrap();
    fs::write(&app_tlb, b"TLB").unwrap();

    let classes_base = format!(r"{}\Classes", reg.0);

    // 1) 内置 ProgID `batfile`：open 仍是系统默认，edit 被目标编辑器挂钩 -> 绝不可整键删除 batfile，也不可清空 .bat 默认值
    CURRENT_USER
        .create(format!(r"{classes_base}\.bat"))
        .unwrap()
        .set_string("", "batfile")
        .unwrap();
    CURRENT_USER
        .create(format!(r"{classes_base}\batfile\shell\open\command"))
        .unwrap()
        .set_string("", "\"%1\" %*")
        .unwrap();
    CURRENT_USER
        .create(format!(r"{classes_base}\batfile\shell\edit\command"))
        .unwrap()
        .set_string("", format!("\"{}\" \"%1\"", app_exe.display()))
        .unwrap();

    // 2) 非内置 ProgID `CustomScriptFile`：open 属于别的软件，edit 属于目标软件 -> 只应删 shell\edit，绝不删整键
    CURRENT_USER
        .create(format!(
            r"{classes_base}\CustomScriptFile\shell\open\command"
        ))
        .unwrap()
        .set_string(
            "",
            format!("\"{}\" \"%1\"", other_dir.join("viewer.exe").display()),
        )
        .unwrap();
    CURRENT_USER
        .create(format!(
            r"{classes_base}\CustomScriptFile\shell\edit\command"
        ))
        .unwrap()
        .set_string("", format!("\"{}\" \"%1\"", app_exe.display()))
        .unwrap();

    // 3) 共享 TypeLib GUID：1.0 指向目标软件，2.0 指向其他软件 -> 只删 1.0 分支，绝不删整个 TypeLib GUID
    let tl_guid = "{99999999-8888-7777-6666-555555555555}";
    CURRENT_USER
        .create(format!(r"{classes_base}\TypeLib\{tl_guid}\1.0\0\win64"))
        .unwrap()
        .set_string("", app_tlb.display().to_string())
        .unwrap();
    CURRENT_USER
        .create(format!(r"{classes_base}\TypeLib\{tl_guid}\2.0\0\win64"))
        .unwrap()
        .set_string("", other_dll.display().to_string())
        .unwrap();

    let app = InstalledApp {
        key_name: "CodePadPro".to_owned(),
        name: "CodePad Pro".to_owned(),
        install_location: app_dir.display().to_string(),
        display_icon: app_exe.display().to_string(),
        ..Default::default()
    };

    let mut ctx = ScanContext::empty_for_test();
    ctx.extended_registry_override = Some(vec![ExtendedRegistryOverride {
        hive: RegistryHive::Hkcu,
        view: RegistryView::Default,
        physical_hive: RegistryHive::Hkcu,
        classes_bases: vec![classes_base.clone()],
        file_exts_base: None,
        registered_apps_base: None,
        shared_dlls_base: Some(format!(r"{}\SharedDLLs", reg.0)),
        mui_cache_bases: vec![format!(r"{}\MuiCache", reg.0)],
        app_compat_bases: vec![format!(r"{}\Layers", reg.0)],
        msi_classes_installer_bases: Vec::new(),
        msi_userdata_base: None,
        msi_folders_base: None,
    }]);

    let report = scan_leftovers(&app, &ctx);

    // 绝不可产出整键 batfile 或 .bat 默认值
    assert!(
        !report.items.iter().any(|i| matches!(
            &i.location,
            LeftoverLocation::Registry { key_path, value_name: None, .. }
                if key_path.eq_ignore_ascii_case(&format!(r"{classes_base}\batfile"))
        )),
        "严禁整键删除内置 ProgID batfile"
    );
    assert!(
        !report.items.iter().any(|i| matches!(
            &i.location,
            LeftoverLocation::Registry { key_path, .. }
                if key_path.eq_ignore_ascii_case(&format!(r"{classes_base}\.bat"))
        )),
        "严禁修改或清空受保护系统扩展名 .bat"
    );

    // CustomScriptFile 仅产出 shell\edit 子键，绝不产出整键 CustomScriptFile
    assert!(report.items.iter().any(|i| matches!(
        &i.location,
        LeftoverLocation::Registry { key_path, value_name: None, .. }
            if key_path.eq_ignore_ascii_case(&format!(r"{classes_base}\CustomScriptFile\shell\edit"))
    )));
    assert!(!report.items.iter().any(|i| matches!(
        &i.location,
        LeftoverLocation::Registry { key_path, value_name: None, .. }
            if key_path.eq_ignore_ascii_case(&format!(r"{classes_base}\CustomScriptFile"))
    )));

    // 共享 TypeLib 仅产出 1.0\0\win64 分支，绝不产出整个 GUID 根键
    assert!(report.items.iter().any(|i| matches!(
        &i.location,
        LeftoverLocation::Registry { key_path, value_name: None, .. }
            if key_path.eq_ignore_ascii_case(&format!(r"{classes_base}\TypeLib\{tl_guid}\1.0\0\win64"))
    )));
    assert!(!report.items.iter().any(|i| matches!(
        &i.location,
        LeftoverLocation::Registry { key_path, value_name: None, .. }
            if key_path.eq_ignore_ascii_case(&format!(r"{classes_base}\TypeLib\{tl_guid}"))
    )));
}

// ---------------------------------------------------------------------------
// 类别 7：活动内核驱动 .sys 文件联动保护与 PnP Class Filter 驱动拦截
// ---------------------------------------------------------------------------
#[test]
fn cat07_active_driver_sys_files_and_pnp_filters_are_blocked() {
    let temp = TempGuard::new("cat07_drv");
    let app_dir = temp.0.join("VirtDiskTool");
    fs::create_dir_all(&app_dir).unwrap();
    let sys_file = app_dir.join("virtdisk_flt.sys");
    fs::write(&sys_file, b"MZ-SYS").unwrap();

    let app = InstalledApp {
        key_name: "VirtDiskTool".to_owned(),
        name: "VirtDiskTool".to_owned(),
        install_location: app_dir.display().to_string(),
        ..Default::default()
    };

    let mut reg_drivers = HashMap::new();
    reg_drivers.insert(
        sys_file.to_string_lossy().to_ascii_lowercase(),
        "virtdisk_flt".to_owned(),
    );
    let mut pnp_filters = HashSet::new();
    pnp_filters.insert("virtdisk_flt".to_owned());

    let ctx = SafetyContext::for_test(app, Vec::new(), KnownFoldersBlacklist::empty_for_test())
        .with_driver_guard_state(reg_drivers, pnp_filters);

    // 1) 删除已注册活动驱动 .sys 文件必须被 Blocked
    let sys_item = LeftoverItem {
        id: "sys_1".to_owned(),
        kind: LeftoverKind::File,
        location: LeftoverLocation::Path(sys_file),
        size_bytes: 6,
        confidence: Confidence::Unknown,
        data_nature: DataNature::Unknown,
        evidence: vec![Evidence::PathUnderInstallLocation],
    };
    let v_sys = evaluate_item(&sys_item, &ctx);
    assert!(!v_sys.allowed);

    // 2) 删除包含活动驱动 .sys 的目录也必须被 Blocked
    let dir_item = LeftoverItem {
        id: "dir_1".to_owned(),
        kind: LeftoverKind::Dir,
        location: LeftoverLocation::Path(app_dir),
        size_bytes: 6,
        confidence: Confidence::Unknown,
        data_nature: DataNature::Unknown,
        evidence: vec![Evidence::PathEqualsInstallLocation],
    };
    let v_dir = evaluate_item(&dir_item, &ctx);
    assert!(!v_dir.allowed);

    // 3) 删除仍挂在 PnP Class UpperFilters/LowerFilters 的驱动服务必须被 Blocked
    let svc_item = LeftoverItem {
        id: "svc_1".to_owned(),
        kind: LeftoverKind::Service,
        location: LeftoverLocation::Service {
            name: "virtdisk_flt".to_owned(),
            display_name: "VirtDisk Filter".to_owned(),
            service_type: 1,
            is_driver: true,
            binary_path: r"C:\Temp\virtdisk_flt.sys".to_owned(),
        },
        size_bytes: 0,
        confidence: Confidence::Unknown,
        data_nature: DataNature::Unknown,
        evidence: vec![Evidence::ServiceBinaryInInstallDir {
            service_name: "virtdisk_flt".to_owned(),
            binary_path: r"C:\Temp\virtdisk_flt.sys".to_owned(),
            is_driver: true,
        }],
    };
    let v_svc = evaluate_item(&svc_item, &ctx);
    assert!(!v_svc.allowed);
}

// ---------------------------------------------------------------------------
// 类别 8 & 9：系统 UWP、失效条目资格、多源误合并、全选危险项拦截与队列系统组件拦截
// ---------------------------------------------------------------------------
#[test]
fn cat08_09_uwp_broken_merge_bulk_select_and_queue_guards() {
    // 1) 系统核心 UWP 应用不可卸载（即使 dry_run）
    assert!(is_protected_uwp_package_name("Microsoft.WindowsStore"));
    assert!(is_protected_uwp_package_name("Microsoft.SecHealthUI"));
    assert!(
        uninstall_uwp_package(
            "Microsoft.WindowsStore_22401.1401.1.0_x64__8wekyb3d8bbwe",
            true
        )
        .is_err()
    );

    // 2) SYSTEM_COMPONENT / UPDATE_OR_HOTFIX / NO_REMOVE 禁止失效条目删除、禁止 prepare_uninstall、禁止入批量队列
    for flag in [
        AppFlags::SYSTEM_COMPONENT,
        AppFlags::UPDATE_OR_HOTFIX,
        AppFlags::NO_REMOVE,
    ] {
        let sys_app = InstalledApp {
            key_name: "ProtectedComp".to_owned(),
            registry_path:
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ProtectedComp".to_owned(),
            name: "Protected Component".to_owned(),
            flags: flag | AppFlags::BROKEN_UNINSTALLER,
            uninstall_string: r"C:\Missing\uninst.exe".to_owned(),
            ..Default::default()
        };
        assert!(check_broken_entry_eligible(&sys_app).is_err());
        assert!(matches!(
            prepare_uninstall(&sys_app, None),
            UninstallPreflight::Blocked { .. }
        ));
        let item = BatchQueueItem::from_app_with_kind("b1", sys_app, InstallerKind::Unknown);
        assert_eq!(item.status, BatchItemStatus::Failed);
    }

    // 3) 多源合并不得将 "Git" 与 "LazyGit" 误合并为同一软件
    let git_app = InstalledApp {
        key_name: "Git_is1".to_owned(),
        name: "Git".to_owned(),
        publisher: "The Git Development Community".to_owned(),
        source_kind: SourceKind::Registry,
        ..Default::default()
    };
    let lazygit_app = InstalledApp {
        key_name: "scoop:lazygit".to_owned(),
        name: "LazyGit".to_owned(),
        publisher: "Jesse Duffield".to_owned(),
        install_location: r"C:\Users\Alice\scoop\apps\lazygit\current".to_owned(),
        source_kind: SourceKind::Scoop,
        ..Default::default()
    };
    let merged = merge_all_sources(
        vec![git_app],
        Vec::new(),
        vec![lazygit_app],
        Vec::new(),
        &[],
    );
    assert_eq!(merged.apps.len(), 2, "Git 与 LazyGit 绝不得被误合并");

    // 4) 分组全选不得勾选带 danger_warning（如驱动服务）的条目
    let app = InstalledApp {
        key_name: "DriverApp".to_owned(),
        name: "DriverApp".to_owned(),
        install_location: r"D:\Apps\DriverApp".to_owned(),
        ..Default::default()
    };
    let drv_item = LeftoverItem {
        id: "drv_warn_1".to_owned(),
        kind: LeftoverKind::Service,
        location: LeftoverLocation::Service {
            name: "driverapp_drv".to_owned(),
            display_name: "DriverApp Kernel Driver".to_owned(),
            service_type: 1,
            is_driver: true,
            binary_path: r"D:\Apps\DriverApp\driverapp.sys".to_owned(),
        },
        size_bytes: 0,
        confidence: Confidence::Unknown,
        data_nature: DataNature::Unknown,
        evidence: vec![Evidence::ServiceBinaryInInstallDir {
            service_name: "driverapp_drv".to_owned(),
            binary_path: r"D:\Apps\DriverApp\driverapp.sys".to_owned(),
            is_driver: true,
        }],
    };
    let ctx = SafetyContext::for_test(
        app.clone(),
        Vec::new(),
        KnownFoldersBlacklist::empty_for_test(),
    );
    let evaluated = evaluate_leftovers(vec![drv_item], &ctx);
    assert!(
        evaluated
            .low_confidence
            .iter()
            .any(|e| e.verdict.danger_warning)
    );
    let mut session = LeftoverSession::new(app, evaluated, Duration::ZERO, Vec::new());
    session.set_group_checked(SafetyGroup::LowConfidence, true);
    assert!(
        !session.is_checked("drv_warn_1"),
        "分组全选绝不得自动勾选带 danger_warning 的驱动残留项"
    );
}

// ---------------------------------------------------------------------------
// 类别 10：Install & Trace 个人目录噪音过滤、无条件 High 取消与混合目录防折叠
// ---------------------------------------------------------------------------
#[test]
fn cat10_trace_filters_user_personal_dirs_downgrades_unrelated_and_no_mixed_collapse() {
    let cfg = NoiseFilterConfig::default();

    // 1) Downloads / Pictures / Music / Videos 及桌面非快捷方式文件必须在追踪采集期过滤
    for personal in [
        r"C:\Users\Alice\Downloads\tax_2026.pdf",
        r"C:\Users\Alice\Pictures\screenshot.png",
        r"C:\Users\Alice\Music\track.flac",
        r"C:\Users\Alice\Videos\clip.mp4",
        r"C:\Users\Alice\Desktop\work_notes.docx",
    ] {
        let m = classify_path_noise(Path::new(personal), &cfg)
            .unwrap_or_else(|| panic!("应过滤个人目录文件：{personal}"));
        assert_eq!(m.category, NoiseCategory::UserPersonalDir);
        assert!(m.filtered);
    }
    // 桌面 .lnk 快捷方式必须保留
    assert!(
        classify_path_noise(Path::new(r"C:\Users\Alice\Desktop\MyApp.lnk"), &cfg).is_none(),
        "桌面 .lnk 快捷方式不应被个人目录噪音规则过滤"
    );

    // 2) TracedInstall 对与目标应用无关的路径不得无条件判为 High
    let temp = TempGuard::new("cat10_trace");
    let app_dir = temp.0.join("AlphaTool");
    let stray_dir = temp.0.join("RandomOtherDir");
    fs::create_dir_all(&app_dir).unwrap();
    fs::create_dir_all(&stray_dir).unwrap();
    let stray_file = stray_dir.join("unrelated_bg.dat");
    fs::write(&stray_file, b"bg").unwrap();

    let app = InstalledApp {
        key_name: "AlphaTool".to_owned(),
        name: "AlphaTool".to_owned(),
        install_location: app_dir.display().to_string(),
        ..Default::default()
    };
    let ctx = SafetyContext::for_test(
        app.clone(),
        Vec::new(),
        KnownFoldersBlacklist::empty_for_test(),
    );
    let stray_item = LeftoverItem {
        id: "tr_stray".to_owned(),
        kind: LeftoverKind::File,
        location: LeftoverLocation::Path(stray_file),
        size_bytes: 2,
        confidence: Confidence::Unknown,
        data_nature: DataNature::Unknown,
        evidence: vec![Evidence::TracedInstall {
            trace_id: "tr_1".to_owned(),
            summary: "traced".to_owned(),
        }],
    };
    let v = evaluate_item(&stray_item, &ctx);
    assert_eq!(v.confidence, Confidence::Low);
    assert!(!v.default_checked);

    // 3) 追踪非主安装目录若磁盘上存在“非本次追踪新建的文件”，绝不可整目录折叠删除
    let shared_dir = temp.0.join("SharedOut");
    fs::create_dir_all(&shared_dir).unwrap();
    let traced_file = shared_dir.join("alphatool_tmp.log");
    let untraced_file = shared_dir.join("user_precious.pdf");
    fs::write(&traced_file, b"log").unwrap();
    fs::write(&untraced_file, b"pdf").unwrap();

    let traces_dir = temp.0.join("traces");
    let log = TraceLog {
        schema_version: 1,
        trace_id: "tr_collapse_check".to_owned(),
        app_id: "HKCU\\Test\\AlphaTool".to_owned(),
        safe_app_id: "alpha_collapse".to_owned(),
        app_name: "AlphaTool".to_owned(),
        publisher: String::new(),
        version: String::new(),
        install_location: app_dir.display().to_string(),
        uninstall_key_name: "AlphaTool".to_owned(),
        started_at_unix: 1,
        finished_at_unix: 2,
        started_at_iso: "2026-01-01T00:00:01Z".to_owned(),
        finished_at_iso: "2026-01-01T00:00:02Z".to_owned(),
        installer_path: temp.0.join("setup.exe"),
        installer_args: String::new(),
        installer_size_bytes: 0,
        installer_sha256: None,
        installer_exit_code: Some(0),
        peak_processes: 1,
        elapsed_ms: 10,
        integrity: TraceIntegrity::Complete,
        integrity_notes: Vec::new(),
        volume_statuses: Vec::new(),
        file_changes: vec![
            TraceFileChange {
                path: shared_dir.clone(),
                file_name: "SharedOut".to_owned(),
                is_dir: true,
                action: TraceFileAction::Created,
                is_temp: false,
                exists_after_trace: true,
                size_bytes: 0,
                source: TraceChangeSource::DirectoryWatcher,
            },
            TraceFileChange {
                path: traced_file.clone(),
                file_name: "alphatool_tmp.log".to_owned(),
                is_dir: false,
                action: TraceFileAction::Created,
                is_temp: false,
                exists_after_trace: true,
                size_bytes: 3,
                source: TraceChangeSource::DirectoryWatcher,
            },
        ],
        filtered_noise_count: 0,
        unresolved_deleted_count: 0,
        reg_changes: Vec::new(),
    };
    save_trace_log_in(&traces_dir, &log).unwrap();

    let mut traced_app = app;
    traced_app.registry_path = log.app_id.clone();
    traced_app.set_traced(true, Some(&log.trace_id));
    let mut scan_ctx = ScanContext::empty_for_test();
    scan_ctx.traces_dir_override = Some(traces_dir);
    scan_ctx.load_persisted_trace = true;

    let rep = scan_leftovers(&traced_app, &scan_ctx);
    assert!(
        !rep.items
            .iter()
            .any(|i| matches!(&i.location, LeftoverLocation::Path(p) if *p == shared_dir)),
        "含非追踪文件的目录绝不可整目录产出/折叠"
    );
    assert!(
        rep.items
            .iter()
            .any(|i| matches!(&i.location, LeftoverLocation::Path(p) if *p == traced_file)),
        "应仅产出本次追踪新建的具体文件"
    );
}

// ---------------------------------------------------------------------------
// 类别 11：单文件 .exe 强制清理绝不提升非专属父目录；系统文件仍硬拦截
// ---------------------------------------------------------------------------
#[test]
fn cat11_force_clean_single_exe_preserves_parent_and_blocks_system_exe() {
    let temp = TempGuard::new("cat11_fc");
    let dl_dir = temp.0.join("下载");
    let q_root = temp.0.join("Quarantine");
    fs::create_dir_all(&dl_dir).unwrap();
    fs::create_dir_all(&q_root).unwrap();

    let rufus_exe = dl_dir.join("rufus-4.5.exe");
    let sibling_exe = dl_dir.join("other_app.exe");
    let sibling_doc = dl_dir.join("thesis.docx");
    fs::write(&rufus_exe, b"MZ-RUFUS").unwrap();
    fs::write(&sibling_exe, b"MZ-OTHER").unwrap();
    fs::write(&sibling_doc, b"IMPORTANT-DOC").unwrap();

    let v_app = build_virtual_app_for_target(&rufus_exe).expect("single exe virtual app");
    assert!(
        v_app.install_location.is_empty(),
        "下载\\rufus-4.5.exe 绝不得将父目录提升为 InstallLocation，实际得到：{}",
        v_app.install_location
    );

    let scan_ctx = ScanContext::empty_for_test();
    let res = prepare_force_clean(&rufus_exe, &[], &scan_ctx);
    assert!(res.precheck.is_ok(), "{:?}", res.precheck);
    assert!(res.target_dir.is_none());
    let session = res.session.expect("single-file session");

    // 候选清单绝不包含父目录 `下载` 或兄弟文件
    assert!(!session.evaluated.items.iter().any(|e| matches!(
        &e.item.location,
        LeftoverLocation::Path(p) if *p == dl_dir || *p == sibling_exe || *p == sibling_doc
    )));
    // 候选清单包含 rufus-4.5.exe 本体
    let rufus_entry = session
        .evaluated
        .items
        .iter()
        .find(|e| matches!(&e.item.location, LeftoverLocation::Path(p) if *p == rufus_exe))
        .expect("单文件 .exe 本体应在残留候选中");
    assert!(rufus_entry.verdict.allowed);

    // 执行单文件清理，验证兄弟文件与父目录完好无损
    execute_checked_cleanup(
        &session.app,
        &session.evaluated,
        std::slice::from_ref(&rufus_entry.item.id),
        &CleanupOptions {
            delete_mode: DeleteMode::Quarantine,
            quarantine_root: Some(q_root),
            ..Default::default()
        },
        None,
        None,
    )
    .expect("single file quarantine");
    assert!(!rufus_exe.exists());
    assert!(dl_dir.is_dir(), "父目录必须完好保留");
    assert!(sibling_exe.is_file(), "兄弟可执行文件必须完好保留");
    assert!(sibling_doc.is_file(), "兄弟个人文档必须完好保留");

    // 预检系统文件 C:\Windows\notepad.exe（若存在）必须被拦截
    let notepad = Path::new(r"C:\Windows\notepad.exe");
    if notepad.is_file() {
        let blocked = inspect_force_clean_preview(notepad, &[], &scan_ctx);
        assert!(
            blocked.precheck.is_err(),
            "单文件模式仍必须拦截 C:\\Windows\\notepad.exe"
        );
    }
}

// ---------------------------------------------------------------------------
// 类别 12 & 13：卸载完成度严格核验、Scoop/Chocolatey 包名注入拦截与命令拆分
// ---------------------------------------------------------------------------
#[test]
fn cat12_13_uninstall_completion_and_package_manager_injection_guards() {
    // 1) map_uninstall_outcome：即使 exit_code == 0，只要卸载键仍存在或目录仍在写入，所有模式均判失败
    let incomplete_outcome = RunOutcome {
        root_exit_code: 0,
        peak_processes: 1,
        total_processes_spawned: 1,
        elapsed: Duration::from_secs(1),
        timed_out: false,
        cancelled: false,
        used_elevation: false,
        uninstall_key_gone: Some(false),
        install_dir_quiet: Some(true),
        completion_status: UninstallCompletionStatus::CancelledOrStillPresent,
    };
    for (kind, mode) in [
        (InstallerKind::Msi, BatchUninstallMode::Silent),
        (InstallerKind::Nsis, BatchUninstallMode::Silent),
        (InstallerKind::Inno, BatchUninstallMode::Interactive),
    ] {
        let (status, _) = map_uninstall_outcome(kind, mode, &incomplete_outcome, false, false);
        assert_eq!(
            status,
            BatchItemStatus::Failed,
            "{kind:?}/{mode:?} 在卸载键仍存在时绝不可判为成功"
        );
    }

    // 2) assess_uninstaller_completion：原 Uninstall 键仍在时，即使 install_location 已为空，也必须触发未完成确认
    let app = InstalledApp {
        key_name: "GhostApp".to_owned(),
        name: "GhostApp".to_owned(),
        ..Default::default()
    };
    let assess = assess_uninstaller_completion(&app, None, &incomplete_outcome, None);
    assert_eq!(
        assess.disposition,
        UninstallerStepDisposition::NeedsIncompleteConfirmation
    );
    assert!(!assess.default_continue_scan);

    // 3) Scoop 与 Chocolatey 严格拦截命令注入载荷
    let temp = TempGuard::new("cat13_pkg");
    for malicious in [
        r#"foo"; calc.exe; #"#,
        "foo & del /f /q C:\\*",
        "pkg|whoami",
        "pkg$(calc)",
        "pkg`calc`",
        "pkg with space",
        "../evil",
        "-flag",
    ] {
        assert!(
            !is_valid_scoop_package_name(malicious),
            "Scoop 应拒绝：{malicious}"
        );
        assert!(
            parse_scoop_manifest(r#"{"version":"1.0"}"#, malicious, &temp.0, Scope::User).is_err(),
            "parse_scoop_manifest 应拒绝注入包名：{malicious}"
        );
        assert!(
            !is_valid_chocolatey_package_id(malicious),
            "Chocolatey 应拒绝：{malicious}"
        );
        let xml = format!(
            "<package><metadata><id>{malicious}</id><version>1.0</version></metadata></package>"
        );
        assert!(
            parse_nuspec_xml(&xml, &temp.0).is_none(),
            "parse_nuspec_xml 应拒绝注入包 ID：{malicious}"
        );
    }

    // 4) split_command 对真实磁盘上存在空格的路径按真实文件准确拆分
    let space_dir = temp.0.join("My App.exe Folder");
    fs::create_dir_all(&space_dir).unwrap();
    let real_exe = space_dir.join("uninst.exe");
    fs::write(&real_exe, b"MZ").unwrap();
    let cmd = format!("{} /S", real_exe.display());
    let (file, params) = split_command(&cmd);
    assert_eq!(PathBuf::from(file), real_exe);
    assert_eq!(params, "/S");
}

// ---------------------------------------------------------------------------
// 类别 14：隔离区防篡改 purge/resume 守卫、delete_path_recursive 守卫与 MFT 节点上限
// ---------------------------------------------------------------------------
#[test]
fn cat14_quarantine_tamper_guards_and_mft_cap() {
    let temp = TempGuard::new("cat14_q");
    let q_root = temp.0.join("Quarantine");
    let tx_id = "tx_tamper_test";
    let tx_dir = q_root.join(tx_id);
    fs::create_dir_all(&tx_dir).unwrap();

    // 1) 伪造外部隔离路径指向非隔离区的真实受害者文件：purge_in 绝不可删除该文件
    let victim_file = temp.0.join("innocent_user_file.txt");
    fs::write(&victim_file, b"DO NOT DELETE").unwrap();

    let tampered_purge_manifest = TxManifest {
        schema_version: 1,
        tx_id: tx_id.to_owned(),
        app: InstalledApp {
            key_name: "tamper".to_owned(),
            name: "TamperApp".to_owned(),
            ..Default::default()
        },
        created_at_local: "2026-01-01 00:00:00".to_owned(),
        created_at_utc: "2026-01-01T00:00:00Z".to_owned(),
        created_at_epoch_secs: 1,
        delete_mode: DeleteMode::Quarantine,
        status: TxStatus::Committed,
        total_bytes_freed: 13,
        restore_point: None,
        user_ctx: UserContext::capture_current().unwrap_or_default(),
        items: vec![QuarantinedItem {
            id: "i1".to_owned(),
            kind: LeftoverKind::File,
            location: LeftoverLocation::Path(victim_file.clone()),
            quarantine_path: Some(victim_file.clone()),
            external_quarantine: true,
            size_bytes: 13,
            confidence: Confidence::High,
            data_nature: DataNature::ProgramResidue,
            evidence: Vec::new(),
            original_metadata: None,
            reg_backup: None,
            status: ItemExecStatus::Done,
            error_message: None,
            used_elevation: false,
            pending_reboot: false,
        }],
    };
    write_manifest_atomic(&tx_dir, &tampered_purge_manifest).unwrap();
    let _ = purge_in(&q_root, tx_id).expect("purge completes safely");
    assert!(
        victim_file.is_file(),
        "purge_in 绝不得删除不在 <Vol>:\\{SOURCE_VOLUME_HIDDEN_DIR}\\{tx_id} 下的篡改路径"
    );

    // 2) 伪造 Pending manifest 包含受保护系统文件：resume_pending_transaction_in 必须在执行前二次拦截
    let tx_pending_id = "tx_tamper_pending";
    let tx_pending_dir = q_root.join(tx_pending_id);
    fs::create_dir_all(&tx_pending_dir).unwrap();
    let tampered_pending = TxManifest {
        schema_version: 1,
        tx_id: tx_pending_id.to_owned(),
        app: InstalledApp {
            key_name: "tamper_p".to_owned(),
            name: "TamperPending".to_owned(),
            ..Default::default()
        },
        created_at_local: "2026-01-01 00:00:00".to_owned(),
        created_at_utc: "2026-01-01T00:00:00Z".to_owned(),
        created_at_epoch_secs: 1,
        delete_mode: DeleteMode::Quarantine,
        status: TxStatus::Pending,
        total_bytes_freed: 0,
        restore_point: None,
        user_ctx: UserContext::capture_current().unwrap_or_default(),
        items: vec![QuarantinedItem {
            id: "bad_sys".to_owned(),
            kind: LeftoverKind::File,
            location: LeftoverLocation::Path(PathBuf::from(r"C:\Windows\System32\notepad.exe")),
            quarantine_path: None,
            external_quarantine: false,
            size_bytes: 0,
            confidence: Confidence::High,
            data_nature: DataNature::ProgramResidue,
            evidence: Vec::new(),
            original_metadata: None,
            reg_backup: None,
            status: ItemExecStatus::Pending,
            error_message: None,
            used_elevation: false,
            pending_reboot: false,
        }],
    };
    write_manifest_atomic(&tx_pending_dir, &tampered_pending).unwrap();

    let resumed = resume_pending_transaction_in(
        &q_root,
        tx_pending_id,
        &CleanupOptions {
            quarantine_root: Some(q_root.clone()),
            ..Default::default()
        },
        None,
    )
    .expect("resume returns report with blocked item");
    assert_eq!(resumed.failed_count, 1);
    assert_eq!(resumed.manifest.items[0].status, ItemExecStatus::Failed);
    assert!(
        resumed.manifest.items[0]
            .error_message
            .as_deref()
            .unwrap_or("")
            .contains("二次安全校验已拦截")
    );

    // 3) delete_path_recursive 入口守卫拒绝系统核心目录
    assert!(delete_path_recursive(Path::new(r"C:\Windows\System32")).is_err());

    // 4) MFT 节点上限常量处于安全有界范围
    assert_eq!(MAX_MFT_INDEX_ENTRIES, 15_000_000);
}
