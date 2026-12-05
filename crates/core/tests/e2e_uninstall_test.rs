use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use uninstaller_core::ipc::protocol::{RegistryHive, RegistryView, UserContext};
use uninstaller_core::leftovers::{RegistryRootOverride, ScanContext, ShortcutSearchDir};
use uninstaller_core::logger::{LogEntry, LogOutcome, LogStep, OperationLogger};
use uninstaller_core::model::{
    AppFlags, Confidence, DataNature, Evidence, InstalledApp, LeftoverItem, LeftoverKind,
    LeftoverLocation, Scope,
};
use uninstaller_core::quarantine::{
    CleanupOptions, ConflictPolicy, DeleteMode, ItemExecStatus, RestoreOptions, TxStatus,
    restore_all_in,
};
use uninstaller_core::safety::{KnownFoldersBlacklist, SafetyContext, evaluate_leftovers};
use uninstaller_core::uninstall::RunOptions;
use uninstaller_core::workflow::{
    UninstallPreflight, UninstallerStepDisposition, execute_checked_cleanup, prepare_uninstall,
    run_uninstaller_and_assess, scan_and_evaluate, schedule_reboot_deletes_for_tx,
};
use windows::Win32::Foundation::{ERROR_SUCCESS, RPC_E_CHANGED_MODE, S_FALSE, S_OK};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
    CoUninitialize, IPersistFile,
};
use windows::Win32::System::Registry::{HKEY, REG_BINARY, REG_VALUE_TYPE, RegSetValueExW};
use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
use windows::core::{HSTRING, Interface};
use windows_registry::CURRENT_USER;

const TEST_REG_ROOT: &str = r"Software\FastUninstallerTest";
static E2E_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempSandbox {
    root: PathBuf,
}

impl TempSandbox {
    fn new(tag: &str) -> Self {
        let seq = E2E_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir_name = format!(
            "fu_e2e_{tag}_{}_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
            seq
        );
        let root = std::env::temp_dir().join(dir_name);
        fs::create_dir_all(&root).expect("创建端到端隔离沙箱目录失败");
        Self { root }
    }
}

impl Drop for TempSandbox {
    fn drop(&mut self) {
        let _ = uninstaller_core::quarantine::tx::delete_path_recursive(&self.root);
    }
}

struct TestRegGuard {
    case_name: String,
}

impl TestRegGuard {
    fn new(tag: &str) -> Self {
        let seq = E2E_SEQ.fetch_add(1, Ordering::Relaxed);
        let case_name = format!(
            "e2e_{tag}_{}_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
            seq
        );
        let root = CURRENT_USER
            .create(TEST_REG_ROOT)
            .expect("创建 HKCU 测试根键失败");
        let _ = root.create(&case_name).expect("创建 HKCU 测试用例键失败");
        Self { case_name }
    }

    fn base_rel(&self) -> String {
        format!(r"{TEST_REG_ROOT}\{}", self.case_name)
    }
}

impl Drop for TestRegGuard {
    fn drop(&mut self) {
        if let Ok(root) = CURRENT_USER.options().read().write().open(TEST_REG_ROOT) {
            let _ = root.remove_tree(&self.case_name);
            if root.keys().map(|mut k| k.next().is_none()).unwrap_or(false) {
                let _ = CURRENT_USER.remove_tree(TEST_REG_ROOT);
            }
        }
    }
}

struct ComStaGuard {
    should_uninit: bool,
}

impl ComStaGuard {
    fn init() -> Result<Self, String> {
        // SAFETY: 独立线程初始化 STA COM 套间。
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        if hr == S_OK || hr == S_FALSE {
            Ok(Self {
                should_uninit: true,
            })
        } else if hr == RPC_E_CHANGED_MODE {
            Ok(Self {
                should_uninit: false,
            })
        } else {
            Err(format!("CoInitializeEx 失败：{hr:?}"))
        }
    }
}

impl Drop for ComStaGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            // SAFETY: 与 `CoInitializeEx` 成对释放 COM 套间。
            unsafe {
                CoUninitialize();
            }
        }
    }
}

fn create_test_shortcut_lnk(
    lnk_path: &Path,
    target_exe: &Path,
    working_dir: &Path,
) -> Result<(), String> {
    if let Some(parent) = lnk_path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let lnk = lnk_path.to_path_buf();
    let target = target_exe.to_path_buf();
    let wd = working_dir.to_path_buf();

    std::thread::spawn(move || -> Result<(), String> {
        let _com = ComStaGuard::init()?;
        // SAFETY: STA COM 已初始化。
        let link: IShellLinkW = unsafe { CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER) }
            .map_err(|e| format!("CoCreateInstance(ShellLink) 失败：{e}"))?;
        let target_h = HSTRING::from(target.as_os_str());
        // SAFETY: `target_h` 为有效空终止宽串。
        unsafe { link.SetPath(&target_h) }.map_err(|e| format!("SetPath 失败：{e}"))?;
        let wd_h = HSTRING::from(wd.as_os_str());
        // SAFETY: `wd_h` 为有效空终止宽串。
        unsafe { link.SetWorkingDirectory(&wd_h) }
            .map_err(|e| format!("SetWorkingDirectory 失败：{e}"))?;
        let persist: IPersistFile = link
            .cast()
            .map_err(|e| format!("查询 IPersistFile 失败：{e}"))?;
        let lnk_h = HSTRING::from(lnk.as_os_str());
        // SAFETY: `lnk_h` 为有效路径串。
        unsafe { persist.Save(&lnk_h, true) }.map_err(|e| format!("保存快捷方式失败：{e}"))
    })
    .join()
    .map_err(|_| "快捷方式创建线程异常退出".to_owned())?
}

fn set_reg_binary(key: &windows_registry::Key, name: &str, data: &[u8]) {
    let val_h = HSTRING::from(name);
    // SAFETY: `key.as_raw()` 为有效已打开注册表句柄，`data` 为只读连续字节切片。
    let status = unsafe {
        RegSetValueExW(
            HKEY(key.as_raw()),
            &val_h,
            None,
            REG_VALUE_TYPE(REG_BINARY.0),
            Some(data),
        )
    };
    assert_eq!(status, ERROR_SUCCESS, "写入 REG_BINARY 测试值失败");
}

fn snapshot_hkcu_values(subkey: &str) -> BTreeMap<String, (u32, Vec<u8>)> {
    let key = CURRENT_USER.open(subkey).expect("打开 HKCU 测试键失败");
    let mut map = BTreeMap::new();
    for (name, val) in key.values().expect("枚举值失败") {
        map.insert(name, (u32::from(val.ty()), val.to_vec()));
    }
    map
}

#[test]
fn full_e2e_uninstall_scan_safety_quarantine_logger_and_byte_exact_undo() {
    let sandbox = TempSandbox::new("full_loop");
    let reg_guard = TestRegGuard::new("full_loop");

    // 1. 构造完全隔离于 temp_dir 的目录环境（严禁触碰真实软件或 HKLM）
    let program_files = sandbox.root.join("ProgramFiles");
    let roaming_appdata = sandbox.root.join("RoamingAppData");
    let local_appdata = sandbox.root.join("LocalAppData");
    let local_appdata_low = sandbox.root.join("LocalAppDataLow");
    let program_data = sandbox.root.join("ProgramData");
    let user_profile = sandbox.root.join("UserProfile");
    let documents = user_profile.join("Documents");
    let desktop = user_profile.join("Desktop");
    let start_menu = roaming_appdata
        .join("Microsoft")
        .join("Windows")
        .join("Start Menu");
    let start_programs = start_menu.join("Programs");
    let temp_dir = sandbox.root.join("Temp");
    let quarantine_root = sandbox.root.join("QuarantineRoot");
    let log_dir = sandbox.root.join("Logs");

    for dir in [
        &program_files,
        &roaming_appdata,
        &local_appdata,
        &local_appdata_low,
        &program_data,
        &documents,
        &desktop,
        &start_programs,
        &temp_dir,
        &quarantine_root,
        &log_dir,
    ] {
        fs::create_dir_all(dir).unwrap();
    }

    // 2. 构造目标模拟软件 "NebulaEditor" 与同厂商共享软件 "AuroraCalc"
    let install_dir = program_files.join("NebulaEditor");
    let plugins_dir = install_dir.join("plugins");
    fs::create_dir_all(&plugins_dir).unwrap();

    let exe_bytes = b"MZ_MOCK_NEBULA_EDITOR_BINARY_V2_4_1\x00\x01\x02\xfe\xff";
    let plugin_bytes = b"NEBULA_CORE_PLUGIN_DATA_BLOCK_9876543210\x00\x7f\x80\xff";
    let uninst_cmd_bytes = b"@echo off\r\nrem simulated uninstaller exiting immediately without deleting key\r\nexit /b 0\r\n";

    let main_exe = install_dir.join("nebulaeditor.exe");
    let plugin_dat = plugins_dir.join("core.dat");
    let uninst_cmd = install_dir.join("uninst.cmd");
    fs::write(&main_exe, exe_bytes).unwrap();
    fs::write(&plugin_dat, plugin_bytes).unwrap();
    fs::write(&uninst_cmd, uninst_cmd_bytes).unwrap();

    // 假 AppData（程序残留）
    let appdata_dir = roaming_appdata.join("NebulaEditor");
    let appdata_cache_dir = appdata_dir.join("cache");
    fs::create_dir_all(&appdata_cache_dir).unwrap();
    let appdata_cache_bytes = b"APP_CACHE_INDEX_BLOB_\x11\x22\x33\x44\x55";
    let appdata_cache_file = appdata_cache_dir.join("index.bin");
    fs::write(&appdata_cache_file, appdata_cache_bytes).unwrap();

    // 个人存档子目录（Saved Games / saves/ -> 必须判定为 PersonalData 且默认不勾选）
    let personal_save_dir = local_appdata.join("Saved Games").join("NebulaEditor");
    let personal_saves_sub = personal_save_dir.join("saves");
    fs::create_dir_all(&personal_saves_sub).unwrap();
    let personal_save_bytes = b"PRECIOUS_USER_CAMPAIGN_SAVE_SLOT_01";
    let personal_save_file = personal_saves_sub.join("campaign_01.sav");
    fs::write(&personal_save_file, personal_save_bytes).unwrap();

    // 与另一个假软件 "AuroraCalc" 共享的厂商父目录（无 NebulaEditor 子目录，应被 Blocked）
    let shared_publisher_dir = roaming_appdata.join("AuroraSoft");
    let sibling_appdata = shared_publisher_dir.join("AuroraCalc");
    fs::create_dir_all(&sibling_appdata).unwrap();
    let sibling_appdata_bytes = b"[AuroraCalc]\nkeep=true\n";
    let sibling_appdata_file = sibling_appdata.join("calc.ini");
    fs::write(&sibling_appdata_file, sibling_appdata_bytes).unwrap();

    let sibling_install_dir = program_files.join("AuroraSoft").join("AuroraCalc");
    fs::create_dir_all(&sibling_install_dir).unwrap();
    fs::write(sibling_install_dir.join("auroracalc.exe"), b"MZ_CALC").unwrap();

    // 假开始菜单 .lnk 快捷方式
    let shortcut_lnk = start_programs.join("NebulaEditor").join("NebulaEditor.lnk");
    create_test_shortcut_lnk(&shortcut_lnk, &main_exe, &install_dir)
        .expect("创建模拟开始菜单快捷方式失败");
    let original_lnk_bytes = fs::read(&shortcut_lnk).unwrap();

    // 3. 构造 HKCU\Software\FastUninstallerTest\<unique> 下测试注册表键与二进制/整数/字符串值
    let base_rel = reg_guard.base_rel();
    let uninstall_base_rel = format!(r"{base_rel}\Uninstall");
    let software_base_rel = format!(r"{base_rel}\Software");
    let app_paths_base_rel = format!(r"{base_rel}\AppPaths");
    let run_base_rel = format!(r"{base_rel}\Run");

    let target_uninstall_rel = format!(r"{uninstall_base_rel}\NebulaEditor");
    let target_software_rel = format!(r"{software_base_rel}\AuroraSoft\NebulaEditor");
    let sibling_software_rel = format!(r"{software_base_rel}\AuroraSoft\AuroraCalc");

    let uninstall_cmd_str = format!("cmd.exe /c \"{}\"", uninst_cmd.display());
    let binary_blob = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x42, 0x00, 0x99];
    let custom_flags: u32 = 0x1234_ABCD;
    let feature_mask: u64 = 0x0102_0304_0506_0708;

    {
        let uk = CURRENT_USER
            .options()
            .read()
            .write()
            .create()
            .open(&target_uninstall_rel)
            .unwrap();
        uk.set_string("DisplayName", "NebulaEditor").unwrap();
        uk.set_string("DisplayVersion", "2.4.1").unwrap();
        uk.set_string("Publisher", "AuroraSoft").unwrap();
        uk.set_string("InstallLocation", install_dir.display().to_string())
            .unwrap();
        uk.set_string("UninstallString", &uninstall_cmd_str)
            .unwrap();
        uk.set_u32("CustomFlags", custom_flags).unwrap();
        set_reg_binary(&uk, "BinaryBlob", &binary_blob);

        let sk = CURRENT_USER
            .options()
            .read()
            .write()
            .create()
            .open(&target_software_rel)
            .unwrap();
        sk.set_string("InstallPath", install_dir.display().to_string())
            .unwrap();
        sk.set_u64("FeatureMask", feature_mask).unwrap();

        let sibling_k = CURRENT_USER
            .options()
            .read()
            .write()
            .create()
            .open(&sibling_software_rel)
            .unwrap();
        sibling_k.set_string("KeepSibling", "must_survive").unwrap();
    }

    let expected_uninstall_vals = snapshot_hkcu_values(&target_uninstall_rel);
    let expected_software_vals = snapshot_hkcu_values(&target_software_rel);
    let expected_sibling_vals = snapshot_hkcu_values(&sibling_software_rel);

    let target_app = InstalledApp {
        key_name: "NebulaEditor".to_owned(),
        scope: Some(Scope::User),
        registry_path: format!(r"HKCU\{target_uninstall_rel}"),
        name: "NebulaEditor".to_owned(),
        publisher: "AuroraSoft".to_owned(),
        version: "2.4.1".to_owned(),
        install_location: install_dir.display().to_string(),
        display_icon: main_exe.display().to_string(),
        uninstall_string: uninstall_cmd_str,
        ..Default::default()
    };

    let sibling_app = InstalledApp {
        key_name: "AuroraCalc".to_owned(),
        scope: Some(Scope::User),
        registry_path: format!(r"HKCU\{uninstall_base_rel}\AuroraCalc"),
        name: "AuroraCalc".to_owned(),
        publisher: "AuroraSoft".to_owned(),
        version: "1.0.0".to_owned(),
        install_location: sibling_install_dir.display().to_string(),
        ..Default::default()
    };

    let logger = OperationLogger::new(&log_dir);

    // 4. 阶段 1：卸载前评估 -> 运行立即退出的假卸载器 -> 未完成判定
    let preflight = prepare_uninstall(&target_app, Some(&logger));
    let spec = match preflight {
        UninstallPreflight::Standard {
            spec,
            precheck_paths,
        } => {
            assert!(
                precheck_paths.iter().any(|p| p == &install_dir),
                "预检路径列表应包含目标安装目录"
            );
            spec
        }
        other => panic!("期望返回 UninstallPreflight::Standard，实际为：{other:?}"),
    };

    let (outcome, assessment) = run_uninstaller_and_assess(
        &target_app,
        &spec,
        &RunOptions::default(),
        None,
        Some(&logger),
    )
    .expect("执行假卸载脚本并判定完成度失败");
    assert_eq!(outcome.root_exit_code, 0);
    assert!(!outcome.cancelled);
    assert_eq!(
        assessment.disposition,
        UninstallerStepDisposition::NeedsIncompleteConfirmation,
        "当原 Uninstall 键与安装目录均仍在时，必须判定为卸载似乎未完成"
    );
    assert!(!assessment.default_continue_scan);
    assert!(
        assessment
            .prompt_message
            .contains("卸载似乎未完成，是否仍要扫描残留？")
    );

    // 5. 阶段 2：用户手动确认继续 -> 残留扫描 + 安全引擎裁决
    let scan_ctx = ScanContext {
        user_ctx: UserContext {
            user_sid: "S-1-5-21-0-0-0-1001".to_owned(),
            appdata: roaming_appdata.display().to_string(),
            local_appdata: local_appdata.display().to_string(),
            local_appdata_low: local_appdata_low.display().to_string(),
            user_profile: user_profile.display().to_string(),
            documents: documents.display().to_string(),
            desktop: desktop.display().to_string(),
            start_menu: start_menu.display().to_string(),
            ..Default::default()
        },
        roaming_appdata: Some(roaming_appdata.clone()),
        local_appdata: Some(local_appdata.clone()),
        local_appdata_low: Some(local_appdata_low.clone()),
        program_data: Some(program_data.clone()),
        program_files: Some(program_files.clone()),
        program_files_x86: None,
        common_files: None,
        common_files_x86: None,
        temp_dir: Some(temp_dir.clone()),
        user_profile: Some(user_profile.clone()),
        shortcut_dirs: vec![
            ShortcutSearchDir::recursive(&start_programs, 4),
            ShortcutSearchDir::shallow(&desktop),
        ],
        registry_roots_override: Some(vec![RegistryRootOverride {
            hive: RegistryHive::Hkcu,
            view: RegistryView::Native64,
            physical_hive: RegistryHive::Hkcu,
            software_base: software_base_rel.clone(),
            uninstall_base: uninstall_base_rel.clone(),
            app_paths_base: app_paths_base_rel,
            run_bases: vec![run_base_rel],
        }]),
        extended_registry_override: None,
        scan_system_objects: false,
        msi_uninstaller_finished: false,
        is_elevated: false,
        installed_apps: vec![target_app.clone(), sibling_app],
        trace_log: None,
        traces_dir_override: None,
        load_persisted_trace: false,
    };
    let safety_ctx = SafetyContext::from_scan_context(&target_app, &scan_ctx);

    let mut session = scan_and_evaluate(&target_app, &scan_ctx, &safety_ctx, Some(&logger));

    // 5a. 验证个人存档在 PersonalData 组，且默认不勾选
    let personal_entry = session
        .evaluated
        .personal_data
        .iter()
        .find(|e| match &e.item.location {
            LeftoverLocation::Path(p) => p == &personal_save_dir,
            _ => false,
        })
        .expect("应扫描到 Saved Games\\NebulaEditor 并归类为 PersonalData");
    assert!(!personal_entry.verdict.default_checked);
    assert!(!session.is_checked(&personal_entry.item.id));

    // 5b. 验证共享父目录 AuroraSoft 被 Blocked，且强制无法通过交互会话勾选
    let blocked_entry = session
        .evaluated
        .blocked
        .iter()
        .find(|e| match &e.item.location {
            LeftoverLocation::Path(p) => p == &shared_publisher_dir,
            _ => false,
        })
        .expect("同厂商共享父目录 AuroraSoft 必须被安全引擎列入 Blocked");
    assert!(!blocked_entry.verdict.allowed);
    let blocked_id = blocked_entry.item.id.clone();
    assert!(!session.set_checked(&blocked_id, true));
    assert!(!session.is_checked(&blocked_id));

    // 5c. 验证高置信程序残留全部进入 HighProgramResidue 且默认勾选
    let has_high_path = |expected: &Path| {
        session.evaluated.high_program_residue.iter().any(|e| {
            e.verdict.default_checked
                && matches!(&e.item.location, LeftoverLocation::Path(p) if p == expected)
        })
    };
    let has_high_reg = |expected_key: &str| {
        session.evaluated.high_program_residue.iter().any(|e| {
            e.verdict.default_checked
                && matches!(
                    &e.item.location,
                    LeftoverLocation::Registry { key_path, value_name: None, .. }
                        if key_path.eq_ignore_ascii_case(expected_key)
                )
        })
    };

    assert!(
        has_high_path(&install_dir),
        "假安装目录应为默认勾选高置信残留"
    );
    assert!(
        has_high_path(&appdata_dir),
        "假 AppData 目录应为默认勾选高置信残留"
    );
    assert!(
        has_high_path(&shortcut_lnk),
        "假开始菜单快捷方式应为默认勾选高置信残留"
    );
    assert!(
        has_high_reg(&target_uninstall_rel),
        "HKCU 测试 Uninstall 键应为默认勾选高置信残留"
    );
    assert!(
        has_high_reg(&target_software_rel),
        "HKCU Software\\AuroraSoft\\NebulaEditor 应为默认勾选高置信残留"
    );

    let stats = session.selection_stats();
    assert!(stats.selected_count >= 5);
    assert_eq!(stats.personal_selected_count, 0);
    assert!(
        stats
            .format_footer_text(DeleteMode::Quarantine)
            .starts_with("将移入隔离区：")
    );

    // 6. 阶段 3：CleanupPlan::from_approved -> execute_cleanup -> 验证隔离结果 + 日志 + 受保护项存活
    let exec_res = session
        .execute_cleanup(
            &CleanupOptions {
                quarantine_root: Some(quarantine_root.clone()),
                delete_mode: DeleteMode::Quarantine,
                enable_elevated_fallback: false,
                ..Default::default()
            },
            None,
            Some(&logger),
        )
        .expect("执行隔离清理事务失败");

    assert_eq!(exec_res.report.failed_count, 0);
    assert_eq!(exec_res.report.manifest.status, TxStatus::Committed);
    let tx_id = exec_res.report.manifest.tx_id.clone();

    // 已勾选高置信残留已移入隔离区，原位置已消失
    assert!(!install_dir.exists());
    assert!(!appdata_dir.exists());
    assert!(!shortcut_lnk.exists());
    assert!(CURRENT_USER.open(&target_uninstall_rel).is_err());
    assert!(CURRENT_USER.open(&target_software_rel).is_err());

    // 未勾选的个人存档与被阻止的共享父目录/兄弟键 100% 存活无损
    assert_eq!(fs::read(&personal_save_file).unwrap(), personal_save_bytes);
    assert_eq!(
        fs::read(&sibling_appdata_file).unwrap(),
        sibling_appdata_bytes
    );
    assert_eq!(
        snapshot_hkcu_values(&sibling_software_rel),
        expected_sibling_vals
    );

    // 验证按日操作日志写入完整
    let log_path = exec_res.log_file.clone().expect("应当生成按日操作日志文件");
    assert!(log_path.is_file());
    let log_text = fs::read_to_string(&log_path).unwrap();
    assert!(log_text.contains("NebulaEditor"));
    assert!(log_text.contains(&tx_id));
    assert!(log_text.contains("隔离清理"));

    // 7. 阶段 4：撤销中心 restore_all_in 整单还原 + 逐字节核对文件与注册表全部键值
    let restore_report = restore_all_in(
        &quarantine_root,
        &tx_id,
        &RestoreOptions {
            quarantine_root: Some(quarantine_root.clone()),
            conflict_policy: ConflictPolicy::Ask,
            ..Default::default()
        },
        None,
    )
    .expect("调用 restore_all_in 整单还原失败");

    assert_eq!(restore_report.failed_count, 0);
    assert!(!restore_report.aborted_due_to_conflicts);
    assert_eq!(restore_report.tx_status, TxStatus::RolledBack);

    logger
        .log_entry(&LogEntry {
            app_name: "NebulaEditor",
            step: LogStep::UndoRestore,
            outcome: LogOutcome::Success,
            tx_id: Some(&tx_id),
            detail: "测试整单还原完成",
        })
        .unwrap();

    // 逐字节比对所有已还原文件
    assert_eq!(fs::read(&main_exe).unwrap(), exe_bytes);
    assert_eq!(fs::read(&plugin_dat).unwrap(), plugin_bytes);
    assert_eq!(fs::read(&uninst_cmd).unwrap(), uninst_cmd_bytes);
    assert_eq!(fs::read(&appdata_cache_file).unwrap(), appdata_cache_bytes);
    assert_eq!(fs::read(&shortcut_lnk).unwrap(), original_lnk_bytes);

    // 逐值比对还原后的 HKCU 注册表键与各类值（SZ / DWORD / BINARY / QWORD）
    assert_eq!(
        snapshot_hkcu_values(&target_uninstall_rel),
        expected_uninstall_vals
    );
    assert_eq!(
        snapshot_hkcu_values(&target_software_rel),
        expected_software_vals
    );
    assert_eq!(
        snapshot_hkcu_values(&sibling_software_rel),
        expected_sibling_vals
    );

    eprintln!(
        "[P1-6 E2E] NebulaEditor 闭环通过: high={}, personal={}, medium={}, low={}, blocked={}, tx_id={}, freed={}B, log={}",
        session.evaluated.high_program_residue.len(),
        session.evaluated.personal_data.len(),
        session.evaluated.medium_suspected.len(),
        session.evaluated.low_confidence.len(),
        session.evaluated.blocked.len(),
        tx_id,
        exec_res.report.manifest.total_bytes_freed,
        log_path.display()
    );
}

#[test]
fn broken_uninstaller_prompts_risk_and_allows_forced_scan() {
    let sandbox = TempSandbox::new("broken_force");
    let reg_guard = TestRegGuard::new("broken_force");
    let program_files = sandbox.root.join("ProgramFiles");
    let ghost_dir = program_files.join("GhostApp");
    let q_root = sandbox.root.join("QuarantineRoot");
    let log_dir = sandbox.root.join("Logs");
    fs::create_dir_all(&ghost_dir).unwrap();
    fs::create_dir_all(&q_root).unwrap();
    fs::create_dir_all(&log_dir).unwrap();

    let payload_file = ghost_dir.join("ghost_cache.dat");
    let payload_bytes = b"ORPHAN_GHOST_APP_PAYLOAD";
    fs::write(&payload_file, payload_bytes).unwrap();

    let base_rel = reg_guard.base_rel();
    let uninstall_base_rel = format!(r"{base_rel}\Uninstall");
    let software_base_rel = format!(r"{base_rel}\Software");
    let ghost_uninstall_rel = format!(r"{uninstall_base_rel}\GhostApp");
    {
        let uk = CURRENT_USER
            .options()
            .read()
            .write()
            .create()
            .open(&ghost_uninstall_rel)
            .unwrap();
        uk.set_string("DisplayName", "GhostApp").unwrap();
        uk.set_string("Publisher", "GhostVendor").unwrap();
        uk.set_string("InstallLocation", ghost_dir.display().to_string())
            .unwrap();
    }
    let logger = OperationLogger::new(&log_dir);

    let missing_exe = ghost_dir.join("uninst.exe");
    let app = InstalledApp {
        key_name: "GhostApp".to_owned(),
        scope: Some(Scope::User),
        registry_path: format!(r"HKCU\{ghost_uninstall_rel}"),
        name: "GhostApp".to_owned(),
        publisher: "GhostVendor".to_owned(),
        install_location: ghost_dir.display().to_string(),
        uninstall_string: format!("\"{}\"", missing_exe.display()),
        flags: AppFlags::BROKEN_UNINSTALLER,
        ..Default::default()
    };

    let preflight = prepare_uninstall(&app, Some(&logger));
    match preflight {
        UninstallPreflight::BrokenUninstaller { prompt } => {
            assert_eq!(prompt.app_name, "GhostApp");
            assert!(prompt.risk_warning.contains("强制扫描残留"));
            assert!(prompt.reason.contains("BROKEN_UNINSTALLER"));
        }
        other => panic!("期望返回 BrokenUninstaller 引导状态，实际为：{other:?}"),
    }

    // 跳过失效卸载器直接强制扫描并隔离清理，随后验证可完整还原
    let scan_ctx = ScanContext {
        user_ctx: UserContext {
            user_sid: "S-1-5-21-0-0-0-1001".to_owned(),
            appdata: sandbox.root.join("AppData").display().to_string(),
            local_appdata: sandbox.root.join("LocalAppData").display().to_string(),
            local_appdata_low: sandbox.root.join("LocalAppDataLow").display().to_string(),
            user_profile: sandbox.root.display().to_string(),
            documents: sandbox.root.join("Documents").display().to_string(),
            desktop: sandbox.root.join("Desktop").display().to_string(),
            start_menu: sandbox.root.join("StartMenu").display().to_string(),
            ..Default::default()
        },
        program_files: Some(program_files),
        registry_roots_override: Some(vec![RegistryRootOverride {
            hive: RegistryHive::Hkcu,
            view: RegistryView::Native64,
            physical_hive: RegistryHive::Hkcu,
            software_base: software_base_rel,
            uninstall_base: uninstall_base_rel,
            app_paths_base: format!(r"{base_rel}\AppPaths"),
            run_bases: vec![format!(r"{base_rel}\Run")],
        }]),
        installed_apps: vec![app.clone()],
        ..Default::default()
    };
    let safety_ctx = SafetyContext::from_scan_context(&app, &scan_ctx);
    let session = scan_and_evaluate(&app, &scan_ctx, &safety_ctx, Some(&logger));
    assert!(
        session.selection_stats().selected_count >= 2,
        "强制扫描应命中残留目录与测试 Uninstall 键"
    );

    let exec_res = session
        .execute_cleanup(
            &CleanupOptions {
                quarantine_root: Some(q_root.clone()),
                delete_mode: DeleteMode::Quarantine,
                enable_elevated_fallback: false,
                ..Default::default()
            },
            None,
            Some(&logger),
        )
        .expect("强制清理事务应成功");
    assert!(!ghost_dir.exists());
    assert!(CURRENT_USER.open(&ghost_uninstall_rel).is_err());

    let restore = restore_all_in(
        &q_root,
        &exec_res.report.manifest.tx_id,
        &RestoreOptions {
            quarantine_root: Some(q_root.clone()),
            ..Default::default()
        },
        None,
    )
    .expect("强制清理后还原失败");
    assert_eq!(restore.failed_count, 0);
    assert_eq!(fs::read(&payload_file).unwrap(), payload_bytes);
    assert!(CURRENT_USER.open(&ghost_uninstall_rel).is_ok());
}

#[test]
fn locked_cleanup_failure_schedules_dry_run_reboot_delete() {
    let sandbox = TempSandbox::new("locked_reboot");
    let q_root = sandbox.root.join("QuarantineRoot");
    let log_dir = sandbox.root.join("Logs");
    let app_dir = sandbox.root.join("LockedDemoApp");
    fs::create_dir_all(&q_root).unwrap();
    fs::create_dir_all(&log_dir).unwrap();
    fs::create_dir_all(&app_dir).unwrap();

    let locked_file = app_dir.join("locked.dll");
    let clean_file = app_dir.join("readme.txt");
    fs::write(&locked_file, b"LOCKED_DLL_BYTES").unwrap();
    fs::write(&clean_file, b"CLEAN_TEXT_BYTES").unwrap();

    let app = InstalledApp {
        key_name: "LockedDemoApp".to_owned(),
        name: "LockedDemoApp".to_owned(),
        install_location: app_dir.display().to_string(),
        ..Default::default()
    };

    let mut blacklist = KnownFoldersBlacklist::default();
    blacklist.add_protected_exact_dir(&sandbox.root, "隔离测试临时根目录");
    let ctx = SafetyContext::for_test(app.clone(), Vec::new(), blacklist);

    let items = vec![
        LeftoverItem {
            id: "ok_clean".to_owned(),
            kind: LeftoverKind::File,
            location: LeftoverLocation::Path(clean_file.clone()),
            size_bytes: 16,
            evidence: vec![Evidence::PathUnderInstallLocation],
            confidence: Confidence::High,
            data_nature: DataNature::ProgramResidue,
        },
        LeftoverItem {
            id: "fail_locked".to_owned(),
            kind: LeftoverKind::File,
            location: LeftoverLocation::Path(locked_file.clone()),
            size_bytes: 16,
            evidence: vec![Evidence::PathUnderInstallLocation],
            confidence: Confidence::High,
            data_nature: DataNature::ProgramResidue,
        },
    ];
    let evaluated = evaluate_leftovers(items, &ctx);
    let selected_ids = vec!["ok_clean".to_owned(), "fail_locked".to_owned()];

    // 以 share_mode(0) 独占锁定 locked_file，强制触发 ERROR_SHARING_VIOLATION
    let lock_handle = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(&locked_file)
        .expect("锁定测试文件失败");

    let logger = OperationLogger::new(&log_dir);
    let exec_res = execute_checked_cleanup(
        &app,
        &evaluated,
        &selected_ids,
        &CleanupOptions {
            quarantine_root: Some(q_root.clone()),
            delete_mode: DeleteMode::Quarantine,
            enable_elevated_fallback: false,
            ..Default::default()
        },
        None,
        Some(&logger),
    )
    .expect("部分失败清理事务应返回 TxReport 与 failed_items");

    assert_eq!(exec_res.report.manifest.status, TxStatus::PartiallyFailed);
    assert_eq!(exec_res.report.succeeded_count, 1);
    assert_eq!(exec_res.report.failed_count, 1);
    assert_eq!(
        exec_res.report.manifest.items[0].status,
        ItemExecStatus::Done
    );
    assert_eq!(
        exec_res.report.manifest.items[1].status,
        ItemExecStatus::Failed
    );
    assert!(
        exec_res.has_reboot_candidates(),
        "锁定失败项应允许登记重启后删除"
    );

    // 演练模式调用 schedule_reboot_deletes_for_tx（不修改真实机器 HKLM PendingFileRenameOperations）
    let candidate_paths = exec_res.reboot_candidate_paths();
    let sched = schedule_reboot_deletes_for_tx(
        "LockedDemoApp",
        Some(&q_root),
        &exec_res.report.manifest.tx_id,
        &candidate_paths,
        true,
        None,
        Some(&logger),
    )
    .expect("演练调度重启后删除应成功");
    assert_eq!(sched.dry_run_paths, vec![locked_file.clone()]);
    assert!(sched.failed.is_empty());

    // 在 TempSandbox::drop 前显式释放锁句柄，确保临时目录 100% 清理干净
    drop(lock_handle);
}
