#[path = "../src/enrich_worker.rs"]
mod enrich_worker;

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use enrich_worker::{
    DEFAULT_ENRICH_BATCH_SIZE, DEFAULT_ENRICH_ICON_SIZE, EnrichConfig, EnrichProgress,
    EnrichScheduler, format_dir_size_bytes, icon_pixels_to_slint_image,
};
use uninstaller_core::cache::IconPixels;
use uninstaller_core::model::{InstalledApp, SignatureStatus};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let unique = format!(
            "fu_p0_4_worker_{tag}_{}_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
            SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let path = std::env::temp_dir().join(unique);
        fs::create_dir_all(&path).expect("创建临时测试目录失败");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn priority_order_puts_visible_rows_first_without_duplicates() {
    let order = EnrichScheduler::build_priority_order(6, &[4, 1, 4, 99, 2]);
    assert_eq!(order, vec![4, 1, 2, 0, 3, 5]);
}

#[test]
fn enrich_scheduler_warms_up_cache_on_second_run_and_formats_progress() {
    let root = TempDirGuard::new("sched");
    let dir_a = root.path.join("AppA");
    let dir_b = root.path.join("AppB");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();
    fs::write(dir_a.join("a.bin"), vec![1u8; 2048]).unwrap();
    fs::write(dir_b.join("b.bin"), vec![2u8; 4096]).unwrap();
    if let Ok(cur_exe) = std::env::current_exe() {
        let _ = fs::copy(cur_exe, dir_a.join("app_a.exe"));
    }

    let apps = vec![
        InstalledApp {
            key_name: "AppA".into(),
            name: "AppA".into(),
            display_icon: r"%SystemRoot%\System32\shell32.dll,0".into(),
            install_location: dir_a.display().to_string(),
            ..Default::default()
        },
        InstalledApp {
            key_name: "AppB".into(),
            name: "AppB".into(),
            display_icon: r"%SystemRoot%\System32\notepad.exe,0".into(),
            install_location: dir_b.display().to_string(),
            ..Default::default()
        },
    ];

    let cfg = EnrichConfig {
        icon_cache_path: root.path.join("cache").join("icons.bin"),
        dir_size_cache_path: root.path.join("cache").join("dir_sizes.bin"),
        signature_cache_path: root.path.join("cache").join("signatures.bin"),
        winget_cache_path: root.path.join("cache").join("winget_index.bin"),
        icon_size: 32,
        batch_size: 16,
        enable_last_used: false,
        enable_wintrust: true,
        enable_winget: false,
    };
    let scheduler = EnrichScheduler::with_config(cfg);

    // 首次运行：提取图标 + 计算真实目录体积并落盘
    let (tx1, rx1) = mpsc::channel();
    let tx1 = Arc::new(Mutex::new(tx1));
    let gen1 = scheduler.start(apps.clone(), vec![1, 0], move |batch| {
        let _ = tx1.lock().unwrap().send(batch);
    });
    assert_eq!(gen1, 1);

    let mut first_batches = Vec::new();
    while let Ok(batch) = rx1.recv_timeout(Duration::from_secs(10)) {
        let done = batch.progress.finished;
        first_batches.push(batch);
        if done {
            break;
        }
    }
    assert!(
        first_batches.iter().any(|b| b.progress.finished),
        "首次富化应当正常完成"
    );
    let mut got_size_a = None;
    let mut got_size_b = None;
    let mut got_icon_a = false;
    let mut got_icon_b = false;
    let mut got_sig_a = None;
    let mut got_sig_b = None;
    for b in &first_batches {
        assert_eq!(b.generation, gen1);
        for u in &b.updates {
            if u.app_id == 0 {
                if u.icon.is_some() {
                    got_icon_a = true;
                }
                if let Some(sz) = u.dir_size_bytes {
                    got_size_a = Some(sz);
                }
                if let Some((status, _)) = &u.signature {
                    got_sig_a = Some(*status);
                }
            } else if u.app_id == 1 {
                if u.icon.is_some() {
                    got_icon_b = true;
                }
                if let Some(sz) = u.dir_size_bytes {
                    got_size_b = Some(sz);
                }
                if let Some((status, _)) = &u.signature {
                    got_sig_b = Some(*status);
                }
            }
        }
    }
    assert!(got_icon_a && got_icon_b);
    assert!(got_size_a.is_some_and(|s| s >= 2048));
    assert_eq!(got_size_b, Some(4096));
    assert_eq!(got_sig_a, Some(SignatureStatus::Unsigned));
    assert_eq!(got_sig_b, Some(SignatureStatus::Valid));

    // 第二次运行：全部图标、目录体积与数字签名均从缓存命中
    let (tx2, rx2) = mpsc::channel();
    let tx2 = Arc::new(Mutex::new(tx2));
    let gen2 = scheduler.start(apps, vec![0, 1], move |batch| {
        let _ = tx2.lock().unwrap().send(batch);
    });
    assert_eq!(gen2, 2);

    let mut second_batches = Vec::new();
    while let Ok(batch) = rx2.recv_timeout(Duration::from_secs(10)) {
        let done = batch.progress.finished;
        second_batches.push(batch);
        if done {
            break;
        }
    }
    let cache_hits: Vec<_> = second_batches
        .iter()
        .inspect(|b| assert_eq!(b.generation, gen2))
        .flat_map(|b| b.updates.iter())
        .filter(|u| u.icon_from_cache && u.size_from_cache)
        .collect();
    assert_eq!(cache_hits.len(), 2, "二次启动应当全部命中图标与目录缓存");
    assert!(
        second_batches
            .iter()
            .flat_map(|b| b.updates.iter())
            .any(|u| u.app_id == 1 && matches!(u.signature, Some((SignatureStatus::Valid, _)))),
        "二次启动应从签名缓存命中 notepad.exe 的有效签名"
    );
}

#[test]
fn progress_status_and_size_formatting() {
    let p_active = EnrichProgress {
        generation: 1,
        icons_done: 10,
        icons_total: 10,
        sizes_done: 3,
        sizes_total: 12,
        finished: false,
        ..Default::default()
    };
    assert_eq!(
        p_active.size_status_text().as_deref(),
        Some("正在计算大小 3/12")
    );

    let p_done = EnrichProgress {
        sizes_done: 12,
        finished: true,
        ..p_active
    };
    assert_eq!(p_done.size_status_text(), None);

    assert_eq!(format_dir_size_bytes(0), "0 KB");
    assert_eq!(format_dir_size_bytes(1), "1 KB");
    assert_eq!(format_dir_size_bytes(2 * 1024 * 1024), "2.0 MB");

    assert_eq!(DEFAULT_ENRICH_ICON_SIZE, 32);
    assert_eq!(DEFAULT_ENRICH_BATCH_SIZE, 16);

    let default_sched = EnrichScheduler::default();
    let gen_ref = default_sched.generation_counter();
    assert_eq!(default_sched.current_generation(), 0);
    let next = default_sched.cancel();
    assert_eq!(next, 1);
    assert_eq!(gen_ref.load(Ordering::Acquire), 1);

    let valid_px = IconPixels {
        width: 2,
        height: 2,
        rgba: vec![255; 16],
    };
    let img = icon_pixels_to_slint_image(&valid_px);
    assert!(img.is_some());

    let invalid_px = IconPixels {
        width: 2,
        height: 2,
        rgba: vec![0; 4],
    };
    assert!(icon_pixels_to_slint_image(&invalid_px).is_none());
}
