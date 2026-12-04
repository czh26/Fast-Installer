//! P2-2 系统级残留对象与深度注册表清理端到端集成测试。
//!
//! 安全红线：默认 `cargo test` 全部用例仅在 `std::env::temp_dir()` 与
//! `HKCU\Software\FastUninstallerTest\<unique>` 沙箱内运行并在 `Drop` 自动清理，
//! 绝不创建或修改宿主机真实服务、计划任务、防火墙规则、真实 PATH 或 HKLM/HKCR 键。
//! 面向真机的 `FastUninstallerTest_*` 管理员测试仅以 `#[ignore]` 标明供手工按需运行。

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use uninstaller_core::ipc::protocol::{RegistryHive, RegistryView, UserContext};
use uninstaller_core::leftovers::env_path::{
    EnvPathTarget, encode_utf16_reg_bytes, read_raw_registry_string_noexpand, scan_env_path_in,
};
use uninstaller_core::{
    AppFlags, CleanupOptions, CleanupPlan, Confidence, ConflictPolicy, DeleteMode, Evidence,
    ExtendedRegistryOverride, InstalledApp, KnownFoldersBlacklist, LeftoverItem, LeftoverKind,
    LeftoverLocation, RestoreOptions, SafetyContext, ScanContext, Scope, evaluate_and_partition,
    evaluate_item, execute_cleanup, match_terms, restore_all, scan_leftovers,
    standard_guid_to_packed,
};
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::System::Registry::{HKEY, REG_EXPAND_SZ, RegSetValueExW};
use windows::core::HSTRING;
use windows_registry::{CURRENT_USER, Key};

static SEQ: AtomicU64 = AtomicU64::new(0);
const TEST_REG_ROOT: &str = r"Software\FastUninstallerTest";

struct Sandbox {
    dir: PathBuf,
    quarantine_root: PathBuf,
    reg_id: String,
    reg_base: String,
    root_key: Key,
}

impl Sandbox {
    fn new(tag: &str) -> Self {
        let unique = format!(
            "p2_2_it_{tag}_{}_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
            SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let base_dir = std::env::temp_dir().join(&unique);
        let dir = base_dir.join("app");
        let quarantine_root = base_dir.join("quarantine");
        fs::create_dir_all(&dir).expect("创建临时应用目录失败");
        fs::create_dir_all(&quarantine_root).expect("创建临时隔离区失败");

        let root = CURRENT_USER
            .create(TEST_REG_ROOT)
            .expect("创建 HKCU 测试根键失败");
        let root_key = root.create(&unique).expect("创建 HKCU 沙箱子键失败");

        Self {
            dir,
            quarantine_root,
            reg_id: unique.clone(),
            reg_base: format!(r"{TEST_REG_ROOT}\{unique}"),
            root_key,
        }
    }

    fn base_dir(&self) -> PathBuf {
        self.dir.parent().unwrap_or(&self.dir).to_path_buf()
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        if let Ok(root) = CURRENT_USER.open(TEST_REG_ROOT) {
            let _ = root.remove_tree(&self.reg_id);
        }
        let _ = fs::remove_dir_all(self.base_dir());
    }
}

fn write_reg_expand_sz(key: &Key, value_name: &str, text: &str) {
    let val_h = HSTRING::from(value_name);
    let bytes = encode_utf16_reg_bytes(text);
    // SAFETY: `key.as_raw()` 为有效可写 `HKEY`，`bytes` 为 `\0` 结尾 UTF-16LE 缓冲区。
    let err = unsafe {
        RegSetValueExW(
            HKEY(key.as_raw()),
            &val_h,
            None,
            REG_EXPAND_SZ,
            Some(&bytes),
        )
    };
    assert_eq!(err, ERROR_SUCCESS, "写入 REG_EXPAND_SZ 失败：{err:?}");
}

#[test]
fn end_to_end_env_path_reg_expand_sz_cleanup_and_restore() {
    let sb = Sandbox::new("env_path");
    let bin_dir = sb.dir.join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let app_exe = bin_dir.join("envdemo.exe");
    fs::write(&app_exe, b"MZ").unwrap();

    let env_key = sb.root_key.create("Environment").unwrap();
    let env_key_path = format!(r"{}\Environment", sb.reg_base);
    let target_seg = bin_dir.display().to_string();
    let original_path = format!(r"%SystemRoot%\system32;{target_seg};%USERPROFILE%\bin");
    write_reg_expand_sz(&env_key, "Path", &original_path);

    let app = InstalledApp {
        key_name: "EnvDemo".into(),
        scope: Some(Scope::User),
        name: "EnvDemo".into(),
        publisher: "EnvCorp".into(),
        install_location: sb.dir.display().to_string(),
        ..Default::default()
    };
    let user_ctx = UserContext::capture_current().unwrap();
    let terms = match_terms(&app);
    let targets = vec![EnvPathTarget {
        hive: RegistryHive::Hkcu,
        key_path: env_key_path.clone(),
        value_name: "Path".to_owned(),
    }];

    let scan_out = scan_env_path_in(&targets, &terms, &user_ctx, false);
    assert_eq!(scan_out.items.len(), 1, "只应命中安装目录下的 PATH 分段");

    // 验证系统级 %SystemRoot%\system32 分段一定会被安全引擎拦下
    let safety_ctx = SafetyContext::for_test(
        app.clone(),
        Vec::new(),
        KnownFoldersBlacklist::empty_for_test(),
    );
    let sys_seg_item = LeftoverItem {
        id: "sys_seg".into(),
        kind: LeftoverKind::EnvPathSegment,
        location: LeftoverLocation::EnvPathSegment {
            hive: RegistryHive::Hkcu,
            key_path: env_key_path.clone(),
            value_name: "Path".to_owned(),
            segment: r"%SystemRoot%\system32".to_owned(),
        },
        size_bytes: 0,
        evidence: vec![Evidence::EnvPathPointsToInstallDir {
            segment: r"%SystemRoot%\system32".to_owned(),
            missing_on_disk: false,
        }],
        confidence: Default::default(),
        data_nature: Default::default(),
    };
    assert!(
        !evaluate_item(&sys_seg_item, &safety_ctx).allowed,
        "禁止移除 %SystemRoot%\\system32 系统 PATH 段"
    );

    let (evaluated, approved) = evaluate_and_partition(scan_out.items, &safety_ctx);
    assert_eq!(evaluated.high_program_residue.len(), 1);
    assert_eq!(approved.len(), 1);

    let plan = CleanupPlan::from_approved(app, approved);
    let tx_report = execute_cleanup(
        plan,
        &CleanupOptions {
            quarantine_root: Some(sb.quarantine_root.clone()),
            delete_mode: DeleteMode::Quarantine,
            ..Default::default()
        },
        None,
    )
    .expect("清理 EnvPath 失败");
    assert_eq!(
        tx_report
            .manifest
            .items
            .iter()
            .filter(|i| i.status == uninstaller_core::ItemExecStatus::Done)
            .count(),
        1
    );

    // 核心断言：使用 RRF_NOEXPAND 读取，确认类型仍为 REG_EXPAND_SZ 且未展开变量原样保留
    let (_, ty_after, _, val_after) = read_raw_registry_string_noexpand(&env_key, "Path")
        .unwrap()
        .expect("Path 值必须仍在");
    assert_eq!(ty_after, REG_EXPAND_SZ.0, "必须严格保留 REG_EXPAND_SZ 类型");
    assert_eq!(val_after, r"%SystemRoot%\system32;%USERPROFILE%\bin");

    // 还原后应精确插回原位
    let restore_rep = restore_all(
        &tx_report.manifest.tx_id,
        &RestoreOptions {
            quarantine_root: Some(sb.quarantine_root.clone()),
            conflict_policy: ConflictPolicy::Ask,
            ..Default::default()
        },
        None,
    )
    .expect("还原 EnvPath 失败");
    assert_eq!(restore_rep.restored_count, 1);
    assert!(restore_rep.conflicts.is_empty());

    let (_, ty_restored, _, val_restored) = read_raw_registry_string_noexpand(&env_key, "Path")
        .unwrap()
        .unwrap();
    assert_eq!(ty_restored, REG_EXPAND_SZ.0);
    assert_eq!(val_restored, original_path);
}

#[test]
fn end_to_end_shared_dlls_decrement_and_restore() {
    let sb = Sandbox::new("shared_dlls");
    let shared_dll = sb.dir.join("shared_multi.dll");
    let solo_dll = sb.dir.join("solo_single.dll");
    fs::write(&shared_dll, b"dll1").unwrap();
    fs::write(&solo_dll, b"dll2").unwrap();

    let sdll_key = sb.root_key.create("SharedDLLs").unwrap();
    let shared_str = shared_dll.display().to_string();
    let solo_str = solo_dll.display().to_string();
    sdll_key.set_u32(&shared_str, 3).unwrap();
    sdll_key.set_u32(&solo_str, 1).unwrap();

    let app = InstalledApp {
        key_name: "SharedDemo".into(),
        scope: Some(Scope::MachineX64),
        name: "SharedDemo".into(),
        publisher: "DemoCorp".into(),
        install_location: sb.dir.display().to_string(),
        ..Default::default()
    };

    let mut scan_ctx = ScanContext::capture_current(vec![app.clone()]).unwrap();
    scan_ctx.scan_system_objects = true;
    scan_ctx.registry_roots_override = Some(Vec::new());
    scan_ctx.extended_registry_override = Some(vec![ExtendedRegistryOverride {
        hive: RegistryHive::Hkcu,
        view: RegistryView::Native64,
        physical_hive: RegistryHive::Hkcu,
        shared_dlls_base: Some(format!(r"{}\SharedDLLs", sb.reg_base)),
        ..Default::default()
    }]);

    let scan_rep = scan_leftovers(&app, &scan_ctx);
    let safety_ctx = SafetyContext::for_test(
        app.clone(),
        Vec::new(),
        KnownFoldersBlacklist::empty_for_test(),
    );
    let (evaluated, approved) = evaluate_and_partition(scan_rep.items, &safety_ctx);

    let has_decrement = evaluated
        .high_program_residue
        .iter()
        .any(|e| e.item.kind == LeftoverKind::SharedDllDecrement);
    let has_solo_del = evaluated.high_program_residue.iter().any(|e| {
        e.item.kind == LeftoverKind::RegValue
            && matches!(&e.item.location, LeftoverLocation::Registry { value_name: Some(v), .. } if v == &solo_str)
    });
    assert!(has_decrement, "引用计数 > 1 必须产出 SharedDllDecrement");
    assert!(has_solo_del, "引用计数 == 1 且在独占目录应产出单值删除");

    // 仅抽取这两条 Registry/SharedDll 条目做事务清理与还原
    let only_sdll_approved: Vec<_> = approved
        .into_iter()
        .filter(|a| {
            matches!(
                a.inner().location,
                LeftoverLocation::SharedDllRef { .. } | LeftoverLocation::Registry { .. }
            )
        })
        .collect();
    assert_eq!(only_sdll_approved.len(), 2);

    let plan = CleanupPlan::from_approved(app, only_sdll_approved);
    let tx_rep = execute_cleanup(
        plan,
        &CleanupOptions {
            quarantine_root: Some(sb.quarantine_root.clone()),
            delete_mode: DeleteMode::Quarantine,
            ..Default::default()
        },
        None,
    )
    .expect("执行 SharedDLLs 清理失败");
    assert_eq!(
        tx_rep
            .manifest
            .items
            .iter()
            .filter(|i| i.status == uninstaller_core::ItemExecStatus::Done)
            .count(),
        2
    );

    assert_eq!(
        sdll_key
            .get_u32(&shared_str)
            .expect("shared.dll 计数键值绝不可被删"),
        2,
        "count=3 清理后必须安全减一为 2"
    );
    assert!(
        sdll_key.get_u32(&solo_str).is_err(),
        "count=1 的独占值应当被删除"
    );

    // 在 Ask 策略下还原，应无伪冲突并精确恢复为 3 和 1
    let restore_rep = restore_all(
        &tx_rep.manifest.tx_id,
        &RestoreOptions {
            quarantine_root: Some(sb.quarantine_root.clone()),
            conflict_policy: ConflictPolicy::Ask,
            ..Default::default()
        },
        None,
    )
    .expect("还原 SharedDLLs 失败");
    assert_eq!(restore_rep.restored_count, 2);
    assert!(restore_rep.conflicts.is_empty());
    assert_eq!(sdll_key.get_u32(&shared_str).unwrap(), 3);
    assert_eq!(sdll_key.get_u32(&solo_str).unwrap(), 1);
}

#[test]
fn end_to_end_file_assoc_context_com_msi_mui_and_restore() {
    let sb = Sandbox::new("deep_reg");
    let app_exe = sb.dir.join("deepdemo.exe");
    let com_dll = sb.dir.join("deepext.dll");
    fs::write(&app_exe, b"MZ").unwrap();
    fs::write(&com_dll, b"MZ").unwrap();
    let app_exe_str = app_exe.display().to_string();
    let com_dll_str = com_dll.display().to_string();

    // 1. 构造 FileAssoc 沙箱（含 .customdemo + Content Type + OpenWithProgids + ProgID）
    let classes_key = sb.root_key.create("Classes").unwrap();
    let dot_ext_key = classes_key.create(".customdemo").unwrap();
    dot_ext_key.set_string("", "DeepDemo.doc").unwrap();
    dot_ext_key
        .set_string("Content Type", "application/x-deepdemo")
        .unwrap();
    let owp_key = dot_ext_key.create("OpenWithProgids").unwrap();
    owp_key.set_string("DeepDemo.doc", "").unwrap();
    owp_key.set_string("KeepOtherApp.doc", "").unwrap();

    let prog_cmd = classes_key
        .create(r"DeepDemo.doc\shell\open\command")
        .unwrap();
    prog_cmd
        .set_string("", format!("\"{app_exe_str}\" \"%1\""))
        .unwrap();

    // 2. 右键菜单 ContextMenu 静态动词
    let ctx_cmd = classes_key
        .create(r"*\shell\DeepDemoAction\command")
        .unwrap();
    ctx_cmd
        .set_string("", format!("\"{app_exe_str}\" \"%1\""))
        .unwrap();

    // 3. COM CLSID
    let clsid_str = "{11111111-2222-3333-4444-555555555555}";
    let clsid_inproc = classes_key
        .create(format!(r"CLSID\{clsid_str}\InprocServer32"))
        .unwrap();
    clsid_inproc.set_string("", &com_dll_str).unwrap();

    // 4. MSI Packed GUID（先转换后写入 Products + UserData）
    let std_guid = "{12345678-90AB-CDEF-0123-456789ABCDEF}";
    let packed = standard_guid_to_packed(std_guid).unwrap();
    let inst_prod = sb
        .root_key
        .create(format!(r"Installer\Products\{packed}"))
        .unwrap();
    inst_prod.set_string("ProductName", "DeepDemo").unwrap();
    let ud_prod = sb
        .root_key
        .create(format!(r"UserData\S-1-5-21-test\Products\{packed}"))
        .unwrap();
    ud_prod
        .set_string("InstallSource", sb.dir.display().to_string())
        .unwrap();

    // 5. MUICache + AppCompat Store
    let mui_key = sb.root_key.create("MUICache").unwrap();
    mui_key
        .set_string(format!("{app_exe_str}.FriendlyAppName"), "DeepDemo App")
        .unwrap();
    let compat_key = sb.root_key.create("CompatStore").unwrap();
    compat_key.set_u32(&app_exe_str, 1).unwrap();

    let app = InstalledApp {
        key_name: std_guid.into(),
        scope: Some(Scope::MachineX64),
        name: "DeepDemo".into(),
        publisher: "DeepCorp".into(),
        is_msi: true,
        flags: AppFlags::WINDOWS_INSTALLER,
        install_location: sb.dir.display().to_string(),
        ..Default::default()
    };

    let mut scan_ctx = ScanContext::capture_current(vec![app.clone()]).unwrap();
    scan_ctx.scan_system_objects = true;
    scan_ctx.msi_uninstaller_finished = true;
    scan_ctx.registry_roots_override = Some(Vec::new());
    scan_ctx.extended_registry_override = Some(vec![ExtendedRegistryOverride {
        hive: RegistryHive::Hkcu,
        view: RegistryView::Native64,
        physical_hive: RegistryHive::Hkcu,
        classes_bases: vec![format!(r"{}\Classes", sb.reg_base)],
        mui_cache_bases: vec![format!(r"{}\MUICache", sb.reg_base)],
        app_compat_bases: vec![format!(r"{}\CompatStore", sb.reg_base)],
        msi_classes_installer_bases: vec![format!(r"{}\Installer", sb.reg_base)],
        msi_userdata_base: Some(format!(r"{}\UserData", sb.reg_base)),
        ..Default::default()
    }]);

    let scan_rep = scan_leftovers(&app, &scan_ctx);
    let safety_ctx = SafetyContext::for_test(
        app.clone(),
        Vec::new(),
        KnownFoldersBlacklist::empty_for_test(),
    );
    let (evaluated, approved) = evaluate_and_partition(scan_rep.items, &safety_ctx);

    let reg_approved: Vec<_> = approved
        .into_iter()
        .filter(|a| matches!(a.inner().location, LeftoverLocation::Registry { .. }))
        .collect();

    // 确认至少覆盖 FileAssoc / ContextMenu / ComObject / MsiResidue / MuiAndCompat 全部 5 类
    for expected_kind in [
        LeftoverKind::FileAssoc,
        LeftoverKind::ContextMenu,
        LeftoverKind::ComObject,
        LeftoverKind::MsiResidue,
        LeftoverKind::MuiAndCompat,
    ] {
        assert!(
            evaluated
                .high_program_residue
                .iter()
                .any(|e| e.item.kind == expected_kind),
            "缺少预期的高置信残留类别：{expected_kind:?}"
        );
    }

    let count_before = reg_approved.len();
    let plan = CleanupPlan::from_approved(app, reg_approved);
    let tx_rep = execute_cleanup(
        plan,
        &CleanupOptions {
            quarantine_root: Some(sb.quarantine_root.clone()),
            delete_mode: DeleteMode::Quarantine,
            ..Default::default()
        },
        None,
    )
    .expect("清理深度注册表对象失败");
    assert_eq!(
        tx_rep
            .manifest
            .items
            .iter()
            .filter(|i| i.status == uninstaller_core::ItemExecStatus::Done)
            .count(),
        count_before
    );

    // 铁律断言：`.customdemo` 主键与 `KeepOtherApp.doc` 必须完整保留！
    let dot_after = classes_key
        .open(".customdemo")
        .expect(".customdemo 键绝不可被删除");
    assert_eq!(
        dot_after.get_string("Content Type").unwrap(),
        "application/x-deepdemo"
    );
    assert!(
        dot_after.get_string("").is_err(),
        ".customdemo 默认关联 DeepDemo.doc 应当已被移除"
    );
    let owp_after = dot_after.open("OpenWithProgids").unwrap();
    assert!(owp_after.get_string("KeepOtherApp.doc").is_ok());
    assert!(owp_after.get_string("DeepDemo.doc").is_err());

    // 其关联 ProgID / ContextMenu / COM / MSI / MUI / Compat 均已清除
    assert!(classes_key.open("DeepDemo.doc").is_err());
    assert!(classes_key.open(r"*\shell\DeepDemoAction").is_err());
    assert!(classes_key.open(format!(r"CLSID\{clsid_str}")).is_err());
    assert!(
        sb.root_key
            .open(format!(r"Installer\Products\{packed}"))
            .is_err()
    );
    assert!(
        sb.root_key
            .open(format!(r"UserData\S-1-5-21-test\Products\{packed}"))
            .is_err()
    );
    assert!(
        mui_key
            .get_string(format!("{app_exe_str}.FriendlyAppName"))
            .is_err()
    );
    assert!(compat_key.get_u32(&app_exe_str).is_err());

    // 完整一键还原
    let restore_rep = restore_all(
        &tx_rep.manifest.tx_id,
        &RestoreOptions {
            quarantine_root: Some(sb.quarantine_root.clone()),
            conflict_policy: ConflictPolicy::Ask,
            ..Default::default()
        },
        None,
    )
    .expect("还原深度注册表对象失败");
    assert_eq!(restore_rep.restored_count, count_before);
    assert!(classes_key.open("DeepDemo.doc").is_ok());
    assert!(classes_key.open(r"*\shell\DeepDemoAction").is_ok());
    assert!(classes_key.open(format!(r"CLSID\{clsid_str}")).is_ok());
    assert_eq!(dot_after.get_string("").unwrap(), "DeepDemo.doc");
    assert!(owp_after.get_string("DeepDemo.doc").is_ok());
    assert!(
        sb.root_key
            .open(format!(r"Installer\Products\{packed}"))
            .is_ok()
    );
    assert!(
        sb.root_key
            .open(format!(r"UserData\S-1-5-21-test\Products\{packed}"))
            .is_ok()
    );
    assert!(
        mui_key
            .get_string(format!("{app_exe_str}.FriendlyAppName"))
            .is_ok()
    );
    assert_eq!(compat_key.get_u32(&app_exe_str).unwrap(), 1);
}

#[test]
fn driver_service_forced_low_confidence_unchecked_with_bsod_warning() {
    let sb = Sandbox::new("drv_safety");
    let app = InstalledApp {
        key_name: "DriverApp".into(),
        scope: Some(Scope::MachineX64),
        name: "DriverApp".into(),
        publisher: "DriverCorp".into(),
        install_location: sb.dir.display().to_string(),
        ..Default::default()
    };
    let safety_ctx =
        SafetyContext::for_test(app, Vec::new(), KnownFoldersBlacklist::empty_for_test());

    for (svc_type, kind_name) in [(1u32, "KernelDrv"), (2u32, "FsFilterDrv")] {
        let item = LeftoverItem {
            id: format!("drv_{svc_type}"),
            kind: LeftoverKind::Service,
            location: LeftoverLocation::Service {
                name: format!("FastTest_{kind_name}"),
                display_name: format!("FastTest {kind_name}"),
                service_type: svc_type,
                is_driver: true,
                binary_path: sb.dir.join("driver.sys").display().to_string(),
            },
            size_bytes: 0,
            evidence: vec![Evidence::ServiceBinaryInInstallDir {
                service_name: format!("FastTest_{kind_name}"),
                binary_path: sb.dir.join("driver.sys").display().to_string(),
                is_driver: true,
            }],
            confidence: Confidence::High,
            data_nature: Default::default(),
        };
        let v = evaluate_item(&item, &safety_ctx);
        assert!(v.allowed);
        assert_eq!(v.confidence, Confidence::Low);
        assert!(!v.default_checked);
        assert!(
            v.reasons
                .iter()
                .any(|r| r.contains("蓝屏") || r.contains("BSOD")),
            "{:?}",
            v.reasons
        );
    }
}

/// 仅限管理员环境下人工按需执行的 `FastUninstallerTest_*` 真实对象端到端验证（默认 `cargo test` 忽略）。
#[cfg(debug_assertions)]
#[test]
#[ignore = "需要管理员权限，会临时创建与清理名为 FastUninstallerTest_* 的真实系统服务/计划任务/防火墙规则"]
fn debug_admin_roundtrip_fast_uninstaller_test_objects() {
    use uninstaller_core::leftovers::debug_fixtures::{
        cleanup_debug_test_objects_local, create_debug_test_objects_local,
        default_debug_fixture_dir,
    };

    struct CleanupGuard(PathBuf);
    impl Drop for CleanupGuard {
        fn drop(&mut self) {
            let _ = cleanup_debug_test_objects_local(Some(&self.0));
        }
    }

    let fixture_dir = default_debug_fixture_dir();
    let _guard = CleanupGuard(fixture_dir.clone());
    let created = create_debug_test_objects_local(&fixture_dir).expect("创建管理员测试对象失败");
    assert!(
        !created.created.is_empty(),
        "应创建 FastUninstallerTest_* 测试对象"
    );

    let app = InstalledApp {
        key_name: "FastUninstallerTest".into(),
        scope: Some(Scope::MachineX64),
        name: "FastUninstallerTest".into(),
        publisher: "FastUninstaller".into(),
        install_location: fixture_dir.display().to_string(),
        ..Default::default()
    };
    let mut scan_ctx = ScanContext::capture_current(vec![app.clone()]).unwrap();
    scan_ctx.scan_system_objects = true;
    scan_ctx.registry_roots_override = Some(Vec::new());
    scan_ctx.extended_registry_override = Some(Vec::new());

    let report = scan_leftovers(&app, &scan_ctx);
    assert!(report.items.iter().any(|i| i.kind == LeftoverKind::Service));
    assert!(
        report
            .items
            .iter()
            .any(|i| i.kind == LeftoverKind::ScheduledTask)
    );
    assert!(
        report
            .items
            .iter()
            .any(|i| i.kind == LeftoverKind::FirewallRule)
    );
}
