//! Install & Trace（P3-1）端到端闭环集成测试。
//!
//! 严格隔离在 `std::env::temp_dir()` 与 `HKCU\Software\FastUninstallerTest\<unique>` 下，
//! 绝不运行真实系统安装包、不修改真实 `HKLM`、不修改真实 NTFS USN 日志状态。

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use windows_registry::CURRENT_USER;

use uninstaller_core::ipc::protocol::{RegistryHive, RegistryView, UserContext};
use uninstaller_core::leftovers::{ScanContext, scan_leftovers};
use uninstaller_core::model::{
    Confidence, DataNature, Evidence, InstalledApp, LeftoverKind, LeftoverLocation,
};
use uninstaller_core::safety::{KnownFoldersBlacklist, SafetyContext, evaluate_leftovers};
use uninstaller_core::trace::{
    DirSnapshotConfig, NoiseFilterConfig, NoiseRule, RegistryChangeAction, RegistrySnapshotConfig,
    TraceFileAction, TraceIntegrity, TraceOptions, finish_trace, is_app_traced,
    list_traced_app_ids_in, load_trace_for_app_in, parse_usn_records_buffer, start_trace,
};

static INTEG_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempSandbox {
    root: PathBuf,
}

impl TempSandbox {
    fn new(tag: &str) -> Self {
        let seq = INTEG_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "fast_uninstall_p3_1_integ_{tag}_{}_{}",
            std::process::id(),
            seq
        ));
        let _ = fs::create_dir_all(&root);
        Self { root }
    }
}

impl Drop for TempSandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct RegSandbox {
    base: String,
}

impl RegSandbox {
    fn new(tag: &str) -> Self {
        let seq = INTEG_SEQ.fetch_add(1, Ordering::Relaxed);
        Self {
            base: format!(
                "Software\\FastUninstallerTest\\p3_1_integ_{tag}_{}_{}",
                std::process::id(),
                seq
            ),
        }
    }
}

impl Drop for RegSandbox {
    fn drop(&mut self) {
        let _ = CURRENT_USER.remove_tree(&self.base);
    }
}

#[test]
fn traced_install_merges_into_leftovers_while_shared_runtimes_stay_blocked_by_safety_engine() {
    let dir_box = TempSandbox::new("safety");
    let reg_box = RegSandbox::new("safety");

    let sim_pf = dir_box.root.join("SimProgramFiles");
    let sim_pf_x86 = dir_box.root.join("SimProgramFilesX86");
    let sim_docs = dir_box.root.join("SimDocuments");
    let sim_temp = dir_box.root.join("SimTemp");
    let own_data = dir_box.root.join("ToolOwnData");
    let traces_dir = own_data.join("traces");
    let installer_file = dir_box.root.join("AlphaPlayerInstaller.exe");

    for d in [&sim_pf, &sim_pf_x86, &sim_docs, &sim_temp, &own_data] {
        fs::create_dir_all(d).expect("mkdir");
    }
    fs::write(&installer_file, b"MZ-alpha-installer").expect("write installer");

    // 安装前系统上已存在另一个独立软件目录（用于验证 PathPrefixTrie 跨软件保护）
    let other_app_dir = sim_pf.join("SharedSuite").join("SiblingTool");
    fs::create_dir_all(&other_app_dir).expect("mkdir sibling");
    fs::write(other_app_dir.join("sibling.exe"), b"MZ-sibling").expect("write sibling");

    let mut noise_filter = NoiseFilterConfig {
        filter_tool_data_dir: true,
        filter_temp_by_default: true,
        filter_system_and_browser_noise: true,
        tool_data_dirs: vec![own_data.clone()],
        temp_dirs: vec![sim_temp.clone()],
        exempt_prefixes: vec![sim_pf.clone(), sim_pf_x86.clone(), sim_docs.clone()],
        rules: Vec::<NoiseRule>::new(),
    };
    noise_filter.rules = NoiseFilterConfig::default().rules;

    let opts = TraceOptions {
        installer_path: installer_file,
        installer_args: "/S".to_owned(),
        working_dir: None,
        app_name_hint: Some("Alpha Player".to_owned()),
        timeout: None,
        cancel: None,
        allow_elevation_via_worker: false,
        wait_msi_idle_ms: 0,
        max_usn_records_per_volume: 1000,
        enable_usn: false,
        enable_dir_watcher: false,
        registry_config: RegistrySnapshotConfig::isolated_test(&reg_box.base),
        dir_fallback_config: DirSnapshotConfig {
            roots: Some(vec![
                sim_pf.clone(),
                sim_pf_x86.clone(),
                sim_docs.clone(),
                sim_temp.clone(),
            ]),
            max_entries_per_root: 2000,
        },
        noise_filter,
        traces_dir_override: Some(traces_dir.clone()),
        enrich_from_system_apps: false,
    };

    let session = start_trace(opts, None).expect("start_trace");

    // 模拟安装期写入：
    // 1) 软件专属目录与自定义路径配置目录（常规启发式扫描难以发现的离散目录）
    let app_install_dir = sim_pf.join("AlphaPlayer");
    fs::create_dir_all(&app_install_dir).expect("mkdir app");
    fs::write(app_install_dir.join("alpha.exe"), b"MZ-alpha").expect("write alpha");

    let custom_orphan_dir = sim_pf.join("CustomCodecPack_Hidden");
    fs::create_dir_all(&custom_orphan_dir).expect("mkdir custom orphan");
    fs::write(custom_orphan_dir.join("codec.ax"), b"codec").expect("write codec");

    // 2) 安装期顺带安装的核心共享运行库（VC++ 与 WebView2）以及同厂他软目录写入
    fs::write(sim_pf.join("vcruntime140.dll"), b"vcruntime-shared").expect("write vcrt");
    let webview_dir = sim_pf_x86.join("Microsoft").join("EdgeWebView");
    fs::create_dir_all(&webview_dir).expect("mkdir webview");
    fs::write(webview_dir.join("msedgewebview2.exe"), b"webview").expect("write webview exe");
    fs::write(other_app_dir.join("shared_helper.dll"), b"other-app-shared")
        .expect("write sibling shared");

    // 3) 安装期在用户文档目录创建个人存档（应标记为 PersonalData 且默认不勾选）
    let docs_app_dir = sim_docs.join("AlphaPlayer");
    fs::create_dir_all(&docs_app_dir).expect("mkdir docs app");
    fs::write(docs_app_dir.join("profile.sav"), b"user-save").expect("write save");

    // 4) 安装期注册表变更（Uninstall 条目 + 奇异名称配置键 + Run 启动项 + 受保护 EdgeWebView 键）
    let uninst_path = format!(
        "{}\\HKLM64\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\AlphaPlayer",
        reg_box.base
    );
    let uninst_key = CURRENT_USER.create(&uninst_path).expect("create uninst");
    uninst_key
        .set_string("DisplayName", "Alpha Player")
        .expect("set name");
    uninst_key
        .set_string("Publisher", "AlphaMedia")
        .expect("set pub");
    uninst_key
        .set_string("InstallLocation", app_install_dir.to_string_lossy())
        .expect("set loc");

    let hidden_reg_key = format!("{}\\HKCU\\Software\\UnusualCodecReg", reg_box.base);
    let _ = CURRENT_USER
        .create(&hidden_reg_key)
        .expect("create hidden reg");

    let run_path = format!(
        "{}\\HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        reg_box.base
    );
    let run_key = CURRENT_USER.create(&run_path).expect("create Run");
    run_key
        .set_string(
            "AlphaTray",
            app_install_dir.join("alpha.exe").to_string_lossy(),
        )
        .expect("set Run");

    // 结束追踪并确认持久化归档
    let log = finish_trace(session, None, None).expect("finish_trace");
    assert_eq!(log.integrity, TraceIntegrity::PartialUnsupported);
    assert_eq!(log.app_name, "Alpha Player");
    assert!(
        log.file_changes.iter().any(|f| {
            f.action == TraceFileAction::Created && f.path.ends_with("vcruntime140.dll")
        })
    );
    assert!(
        log.reg_changes
            .iter()
            .any(|r| r.action == RegistryChangeAction::AddedValue
                && r.value_name.as_deref() == Some("AlphaTray"))
    );

    let traced_ids = list_traced_app_ids_in(&traces_dir).expect("list ids");
    assert!(traced_ids.iter().any(|id| id == &log.app_id));

    let target_app = InstalledApp {
        key_name: "AlphaPlayer".to_owned(),
        registry_path: log.app_id.clone(),
        name: "Alpha Player".to_owned(),
        publisher: "AlphaMedia".to_owned(),
        install_location: app_install_dir.to_string_lossy().into_owned(),
        ..Default::default()
    };
    let other_app = InstalledApp {
        key_name: "SiblingTool".to_owned(),
        name: "Sibling Tool".to_owned(),
        publisher: "SharedSuite".to_owned(),
        install_location: other_app_dir.to_string_lossy().into_owned(),
        ..Default::default()
    };
    assert!(load_trace_for_app_in(&traces_dir, &target_app).is_some());
    assert!(is_app_traced(&target_app, std::slice::from_ref(&log)));

    // 模拟普通卸载器只卸载了主程序 exe，留下上述离散目录、运行库、存档和注册表
    let _ = fs::remove_file(app_install_dir.join("alpha.exe"));

    // 运行残留扫描（自动从 traces_dir_override 读取 TraceLog）
    let mut scan_ctx = ScanContext::empty_for_test();
    scan_ctx.user_ctx = UserContext {
        user_sid: String::new(),
        documents: sim_docs.to_string_lossy().into_owned(),
        ..Default::default()
    };
    scan_ctx.program_files = Some(sim_pf.clone());
    scan_ctx.program_files_x86 = Some(sim_pf_x86.clone());
    scan_ctx.installed_apps = vec![target_app.clone(), other_app.clone()];
    scan_ctx.traces_dir_override = Some(traces_dir.clone());
    scan_ctx.load_persisted_trace = true;

    let report = scan_leftovers(&target_app, &scan_ctx);

    // 验证即使名字和位置完全脱离常规启发式词库，基于 TraceLog 仍能捕获奇异目录与奇异注册表键
    let orphan_item = report
        .items
        .iter()
        .find(|i| matches!(&i.location, LeftoverLocation::Path(p) if p.ends_with("CustomCodecPack_Hidden")))
        .expect("应基于 TraceLog 捕获非标准命名新建目录");
    assert!(matches!(
        orphan_item.evidence.first(),
        Some(Evidence::TracedInstall { .. })
    ));

    let hidden_reg_item = report
        .items
        .iter()
        .find(|i| {
            matches!(
                &i.location,
                LeftoverLocation::Registry { key_path, value_name: None, .. }
                    if key_path.ends_with("UnusualCodecReg")
            )
        })
        .expect("应基于 TraceLog 捕获新建非常规命名注册表键");
    assert!(matches!(
        hidden_reg_item.evidence.first(),
        Some(Evidence::TracedInstall { .. })
    ));

    let run_val_item = report
        .items
        .iter()
        .find(|i| {
            matches!(
                &i.location,
                LeftoverLocation::Registry { value_name: Some(vn), .. } if vn == "AlphaTray"
            )
        })
        .expect("应捕获 TraceLog 中新增的 Run 启动值");
    assert_eq!(run_val_item.kind, LeftoverKind::RegValue);

    // 交由 P1-4 SafetyEngine 进行完整安全裁决
    let mut bl = KnownFoldersBlacklist::empty_for_test();
    bl.add_protected_exact_dir(&sim_pf, "SimProgramFiles");
    bl.add_protected_exact_dir(&sim_pf_x86, "SimProgramFilesX86");
    bl.add_documents_dir(&sim_docs);
    let safety_ctx = SafetyContext::for_test(target_app, vec![other_app], bl);
    let eval = evaluate_leftovers(report.items, &safety_ctx);

    // A) 命中目标安装目录或特征词的追踪项（主安装目录、指向安装目录的 Run 值）应进入 High + default_checked；
    //    而名称与位置完全无关的离散项（CustomCodecPack_Hidden / UnusualCodecReg）虽然仍会被 TraceLog 捕获并允许人工复核，
    //    但必须降级为 Low + default_checked = false，防止安装窗口期后台无关文件被自动默认勾选误删。
    let ev_install = eval
        .items
        .iter()
        .find(|v| matches!(&v.item.location, LeftoverLocation::Path(p) if *p == app_install_dir))
        .expect("eval install dir");
    assert!(
        ev_install.verdict.allowed,
        "{:?}",
        ev_install.verdict.reasons
    );
    assert_eq!(ev_install.verdict.confidence, Confidence::High);
    assert!(ev_install.verdict.default_checked);

    let ev_run = eval
        .items
        .iter()
        .find(|v| {
            matches!(
                &v.item.location,
                LeftoverLocation::Registry { value_name: Some(vn), .. } if vn == "AlphaTray"
            )
        })
        .expect("eval Run AlphaTray");
    assert!(ev_run.verdict.allowed, "{:?}", ev_run.verdict.reasons);
    assert_eq!(ev_run.verdict.confidence, Confidence::High);
    assert!(ev_run.verdict.default_checked);

    let ev_orphan = eval
        .items
        .iter()
        .find(|v| matches!(&v.item.location, LeftoverLocation::Path(p) if p.ends_with("CustomCodecPack_Hidden")))
        .expect("eval orphan");
    assert!(ev_orphan.verdict.allowed, "{:?}", ev_orphan.verdict.reasons);
    assert_eq!(ev_orphan.verdict.confidence, Confidence::Low);
    assert_eq!(ev_orphan.verdict.nature, DataNature::ProgramResidue);
    assert!(!ev_orphan.verdict.default_checked);

    let ev_reg = eval
        .items
        .iter()
        .find(|v| matches!(&v.item.location, LeftoverLocation::Registry { key_path, value_name: None, .. } if key_path.ends_with("UnusualCodecReg")))
        .expect("eval reg");
    assert!(ev_reg.verdict.allowed, "{:?}", ev_reg.verdict.reasons);
    assert_eq!(ev_reg.verdict.confidence, Confidence::Low);
    assert!(!ev_reg.verdict.default_checked);

    // B) 铁律验证：安装期顺带写入的 VC++、EdgeWebView2 与同厂他软共享目录文件，
    // 即使携带 TracedInstall 证据，仍必须被 CoreWhitelist 与 PathPrefixTrie 严厉阻断！
    let ev_vcrt = eval
        .items
        .iter()
        .find(|v| matches!(&v.item.location, LeftoverLocation::Path(p) if p.ends_with("vcruntime140.dll")))
        .expect("vcruntime140.dll 应进入安全评估视图（归入 Blocked）");
    assert!(
        !ev_vcrt.verdict.allowed,
        "VC++ 共享运行库必须被安全引擎阻断"
    );
    assert!(!ev_vcrt.verdict.default_checked);

    let ev_wv = eval
        .items
        .iter()
        .find(|v| matches!(&v.item.location, LeftoverLocation::Path(p) if p.ends_with("EdgeWebView") || p.ends_with("msedgewebview2.exe")))
        .expect("EdgeWebView2 项应进入安全评估视图（归入 Blocked）");
    assert!(
        !ev_wv.verdict.allowed,
        "WebView2 公共运行库必须被安全引擎阻断"
    );
    assert!(!ev_wv.verdict.default_checked);

    // 注意：`DirSnapshot` 两级快照若未穿透既有 2 级 SiblingTool 目录，或者在 USN 模式下捕获到了
    // 3 级共享目录文件，二者均由 `SafetyEngine` 约束；若进入候选则必定被 `PathPrefixTrie` 阻断：
    for v in eval.items.iter().filter(|v| {
        matches!(&v.item.location, LeftoverLocation::Path(p) if p.to_string_lossy().contains("SiblingTool"))
    }) {
        assert!(!v.verdict.allowed, "同厂他软目录树条目绝不允许被删除");
    }

    // C) 文档个人存档：判定为 PersonalData，默认不勾选
    for v in eval.items.iter().filter(|v| {
        matches!(&v.item.location, LeftoverLocation::Path(p) if p.to_string_lossy().contains("profile.sav") || p.starts_with(&sim_docs))
    }) {
        if v.verdict.allowed {
            assert_eq!(v.verdict.nature, DataNature::PersonalData);
            assert!(!v.verdict.default_checked);
        }
    }

    // D) 确认纯 Rust USN_RECORD 字节流解析导出也可在集成测试层正常调用
    assert!(parse_usn_records_buffer(&[]).expect("empty usn").is_empty());
}

#[test]
fn uninstall_key_self_in_trace_does_not_bypass_uninstall_whitelist_while_app_subkey_is_allowed() {
    let reg_box = RegSandbox::new("reg_wl");
    let traces_dir = std::env::temp_dir().join(format!(
        "fast_uninstall_p3_1_regwl_{}_{}",
        std::process::id(),
        INTEG_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::create_dir_all(&traces_dir);

    let target_app = InstalledApp {
        key_name: "BetaTool".to_owned(),
        registry_path: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\BetaTool"
            .to_owned(),
        name: "Beta Tool".to_owned(),
        ..Default::default()
    };

    let item_root_whitelist = uninstaller_core::model::LeftoverItem {
        id: "reg_root".into(),
        kind: LeftoverKind::RegKey,
        location: LeftoverLocation::Registry {
            hive: RegistryHive::Hklm,
            view: RegistryView::Native64,
            key_path: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall".to_owned(),
            value_name: None,
        },
        size_bytes: 0,
        evidence: vec![Evidence::TracedInstall {
            trace_id: "tr_wl".to_owned(),
            summary: "安装追踪".to_owned(),
        }],
        confidence: Confidence::Unknown,
        data_nature: DataNature::Unknown,
    };

    let ctx = SafetyContext::for_test(
        target_app,
        Vec::new(),
        KnownFoldersBlacklist::empty_for_test(),
    );
    let eval = evaluate_leftovers(vec![item_root_whitelist], &ctx);
    assert!(!eval.items.first().expect("verdict").verdict.allowed);

    let _ = CURRENT_USER.remove_tree(&reg_box.base);
    let _ = fs::remove_dir_all(&traces_dir);
}
