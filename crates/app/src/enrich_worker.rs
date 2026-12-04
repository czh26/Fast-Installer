//! 后台异步富化调度器（图标提取 + 缓存预热 + 最近使用时间 + WinTrust 数字签名 + 目录真实体积 + Winget 注解）。
//!
//! 本模块独立于 `main.rs` 与 `app.slint`，供主界面直接挂载：
//! - 接收全量 [`InstalledApp`] 列表与当前可见行优先索引队列；
//! - 使用 `Arc<AtomicU64>` generation 计数器 + `AtomicBool` 协同取消旧任务；
//! - 优先读取 `icons.bin`、`dir_sizes.bin` 与 `signatures.bin` 进行缓存预热；
//! - 随后按可见优先顺序异步执行：缺失图标提取 → `UserAssist`/`Prefetch` 最近使用时间关联 →
//!   本地离线 `WinVerifyTrust` 数字签名校验 → 低 I/O 优先级目录真实体积计算 → Winget 来源标注刷新；
//! - 每批（默认 16 条）完成后通过回调通知调用方（UI 线程可通过 `upgrade_in_event_loop` 增量刷新 `AppRowUi`）。

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use slint::{Image, Rgba8Pixel, SharedPixelBuffer};
use uninstaller_core::cache::{
    DirSizeCache, IconCache, IconPixels, SignatureCache, default_dir_size_cache_path,
    default_icon_cache_path, default_signature_cache_path, dir_size_cache_key_for_path,
    icon_cache_key_for_file, signature_cache_key_for_file,
};
use uninstaller_core::enrich::{
    EnrichError, IconSource, collect_last_used_index, compute_dir_size_bytes, extract_icon_rgba,
    is_protected_dir_for_size, resolve_app_icon_source, resolve_signature_target_exe,
    verify_file_signature,
};
use uninstaller_core::model::{InstalledApp, SignatureStatus, format_size_kb};
use uninstaller_core::sources::annotate_with_winget;
use uninstaller_core::sources::winget::{
    DEFAULT_WINGET_TIMEOUT, default_winget_cache_path, refresh_winget_index,
};

/// 后台富化默认图标尺寸（像素）。
pub const DEFAULT_ENRICH_ICON_SIZE: u32 = 32;

/// 每批向上层回调通知的默认条数。
pub const DEFAULT_ENRICH_BATCH_SIZE: usize = 16;

/// 目录体积阶段在未满整批时的最大节流发送间隔。
const DIR_SIZE_FLUSH_INTERVAL: Duration = Duration::from_millis(120);

/// 富化调度器配置。
#[derive(Debug, Clone)]
pub struct EnrichConfig {
    /// 图标磁盘缓存文件路径（默认 `<cache_dir>\icons.bin`）。
    pub icon_cache_path: PathBuf,
    /// 目录真实体积磁盘缓存文件路径（默认 `<cache_dir>\dir_sizes.bin`）。
    pub dir_size_cache_path: PathBuf,
    /// 数字签名磁盘缓存文件路径（默认 `<cache_dir>\signatures.bin`）。
    pub signature_cache_path: PathBuf,
    /// Winget 索引缓存文件路径（默认 `<cache_dir>\winget_index.bin`）。
    pub winget_cache_path: PathBuf,
    /// 提取目标图标边长（像素，默认 32）。
    pub icon_size: u32,
    /// 批量回调粒度（默认 16）。
    pub batch_size: usize,
    /// 是否执行 `UserAssist` / `Prefetch` 最近使用时间关联。
    pub enable_last_used: bool,
    /// 是否执行 `WinVerifyTrust` 本地数字签名校验。
    pub enable_wintrust: bool,
    /// 是否在后台刷新 Winget 索引并回填来源徽章。
    pub enable_winget: bool,
}

impl Default for EnrichConfig {
    fn default() -> Self {
        Self {
            icon_cache_path: default_icon_cache_path(),
            dir_size_cache_path: default_dir_size_cache_path(),
            signature_cache_path: default_signature_cache_path(),
            winget_cache_path: default_winget_cache_path(),
            icon_size: DEFAULT_ENRICH_ICON_SIZE,
            batch_size: DEFAULT_ENRICH_BATCH_SIZE,
            enable_last_used: true,
            enable_wintrust: true,
            enable_winget: true,
        }
    }
}

/// 单个软件条目在后台富化产生的增量字段。
#[derive(Debug, Clone, Default)]
pub struct EnrichUpdate {
    /// 对应主列表中 `apps` 切片的下标（即 `AppRowUi::app_id`）。
    pub app_id: usize,
    /// 提取或命中缓存的图标 RGBA8 像素数据（`None` 表示本条更新不涉及图标变更）。
    pub icon: Option<IconPixels>,
    /// 计算或命中缓存的目录真实字节数（`None` 表示本条更新不涉及目录体积变更）。
    pub dir_size_bytes: Option<u64>,
    /// 校验或命中缓存的数字签名状态与可选签署者名称。
    #[allow(dead_code)]
    pub signature: Option<(SignatureStatus, String)>,
    /// 关联到的最近使用日期与 Unix 秒时间戳。
    #[allow(dead_code)]
    pub last_used: Option<(String, Option<u64>)>,
    /// 后台 Winget 索引回填后的 `(package_id, source_badges)`。
    #[allow(dead_code)]
    pub winget_annotation: Option<(String, Vec<String>)>,
    /// 图标是否来自磁盘缓存命中。
    #[allow(dead_code)]
    pub icon_from_cache: bool,
    /// 目录体积是否来自磁盘缓存命中。
    #[allow(dead_code)]
    pub size_from_cache: bool,
}

/// 后台富化进度摘要。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EnrichProgress {
    /// 本轮富化任务代次编号。
    pub generation: u64,
    /// 已完成图标处理数（含缓存命中与跳过失败）。
    pub icons_done: usize,
    /// 本轮需处理的图标总数。
    pub icons_total: usize,
    /// 已完成数字签名校验数（含缓存命中）。
    pub signatures_done: usize,
    /// 本轮需校验数字签名的有效可执行文件总数。
    pub signatures_total: usize,
    /// 已完成目录体积计算数（含缓存命中）。
    pub sizes_done: usize,
    /// 本轮需计算真实体积的有效安装目录总数。
    pub sizes_total: usize,
    /// 本轮全部阶段是否已彻底结束。
    pub finished: bool,
}

impl EnrichProgress {
    /// 返回用于状态栏展示的「正在计算大小 x/y」等后台进度文案；全部完成时返回 `None`。
    pub fn size_status_text(&self) -> Option<String> {
        if self.finished {
            return None;
        }
        if self.sizes_total > 0 && self.sizes_done < self.sizes_total {
            return Some(format!(
                "正在计算大小 {}/{}",
                self.sizes_done, self.sizes_total
            ));
        }
        if self.signatures_total > 0 && self.signatures_done < self.signatures_total {
            return Some(format!(
                "正在校验签名 {}/{}",
                self.signatures_done, self.signatures_total
            ));
        }
        None
    }
}

/// 一批交付给 UI 层回填的富化结果。
#[derive(Debug, Clone)]
pub struct EnrichBatch {
    /// 所属任务代次编号（UI 侧应忽略不等于当前最新 `generation` 的批次）。
    pub generation: u64,
    /// 本批包含的条目增量更新。
    pub updates: Vec<EnrichUpdate>,
    /// 发送该批次时的总体进度。
    pub progress: EnrichProgress,
}

/// 后台异步富化调度器（支持可见行优先、代次取消与多磁盘缓存）。
pub struct EnrichScheduler {
    config: EnrichConfig,
    generation: Arc<AtomicU64>,
    active_cancel: Arc<Mutex<Option<Arc<AtomicBool>>>>,
}

impl Default for EnrichScheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl EnrichScheduler {
    /// 使用默认配置创建调度器。
    pub fn new() -> Self {
        Self::with_config(EnrichConfig::default())
    }

    /// 使用自定义配置创建调度器（测试时可注入临时目录缓存路径）。
    pub fn with_config(config: EnrichConfig) -> Self {
        Self {
            config: EnrichConfig {
                icon_size: config.icon_size.clamp(16, 256),
                batch_size: config.batch_size.max(1),
                ..config
            },
            generation: Arc::new(AtomicU64::new(0)),
            active_cancel: Arc::new(Mutex::new(None)),
        }
    }

    /// 返回共享的代次原子计数器，供 UI 状态在 `upgrade_in_event_loop` 内丢弃过期批次。
    #[allow(dead_code)]
    pub fn generation_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.generation)
    }

    /// 读取当前最新任务代次编号。
    pub fn current_generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// 取消当前正在运行中的后台富化任务并递增代次编号。
    pub fn cancel(&self) -> u64 {
        let next_gen = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        if let Ok(mut guard) = self.active_cancel.lock()
            && let Some(prev_flag) = guard.take()
        {
            prev_flag.store(true, Ordering::Relaxed);
        }
        next_gen
    }

    /// 构造「当前可见行优先、其余行随后」的去重下标队列。
    pub fn build_priority_order(total_len: usize, visible_order: &[usize]) -> Vec<usize> {
        let mut seen = HashSet::with_capacity(total_len);
        let mut order = Vec::with_capacity(total_len);

        for &idx in visible_order {
            if idx < total_len && seen.insert(idx) {
                order.push(idx);
            }
        }
        for idx in 0..total_len {
            if seen.insert(idx) {
                order.push(idx);
            }
        }
        order
    }

    /// 启动新一轮后台富化任务（自动取消上一轮未完成任务），返回本次分配的 `generation`。
    pub fn start<F>(&self, apps: Vec<InstalledApp>, visible_order: Vec<usize>, on_batch: F) -> u64
    where
        F: Fn(EnrichBatch) + Send + Sync + 'static,
    {
        let my_gen = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        let cancel_flag = Arc::new(AtomicBool::new(false));

        if let Ok(mut guard) = self.active_cancel.lock()
            && let Some(prev) = guard.replace(Arc::clone(&cancel_flag))
        {
            prev.store(true, Ordering::Relaxed);
        }

        let gen_counter = Arc::clone(&self.generation);
        let config = self.config.clone();
        let on_batch = Arc::new(on_batch);
        let on_batch_thread = Arc::clone(&on_batch);

        let spawn_res = std::thread::Builder::new()
            .name(format!("fu-enrich-{my_gen}"))
            .spawn(move || {
                run_enrich_pipeline(
                    my_gen,
                    gen_counter,
                    cancel_flag,
                    config,
                    apps,
                    visible_order,
                    move |batch| on_batch_thread(batch),
                );
            });

        if spawn_res.is_err() {
            on_batch(EnrichBatch {
                generation: my_gen,
                updates: Vec::new(),
                progress: EnrichProgress {
                    generation: my_gen,
                    finished: true,
                    ..Default::default()
                },
            });
        }

        my_gen
    }
}

struct PendingIconJob {
    app_id: usize,
    source: IconSource,
    cache_key: Option<u64>,
}

struct PendingSignatureJob {
    app_id: usize,
    exe_path: PathBuf,
    cache_key: Option<u64>,
}

struct PendingSizeJob {
    app_id: usize,
    dir: PathBuf,
}

fn run_enrich_pipeline<F>(
    my_gen: u64,
    gen_counter: Arc<AtomicU64>,
    cancel_flag: Arc<AtomicBool>,
    config: EnrichConfig,
    mut apps: Vec<InstalledApp>,
    visible_order: Vec<usize>,
    on_batch: F,
) where
    F: Fn(EnrichBatch),
{
    let is_cancelled =
        || cancel_flag.load(Ordering::Relaxed) || gen_counter.load(Ordering::Acquire) != my_gen;

    let order = EnrichScheduler::build_priority_order(apps.len(), &visible_order);
    let mut icon_cache = IconCache::load(&config.icon_cache_path);
    let mut dir_size_cache = DirSizeCache::load(&config.dir_size_cache_path);
    let mut sig_cache = if config.enable_wintrust {
        SignatureCache::load(&config.signature_cache_path)
    } else {
        SignatureCache::new()
    };

    let mut pending_icons = Vec::new();
    let mut pending_signatures = Vec::new();
    let mut pending_sizes = Vec::new();
    let mut warmup_updates = Vec::with_capacity(config.batch_size);

    let mut icons_done = 0usize;
    let mut icons_total = 0usize;
    let mut signatures_done = 0usize;
    let mut signatures_total = 0usize;
    let mut sizes_done = 0usize;
    let mut sizes_total = 0usize;

    let make_progress = |icons_done: usize,
                         icons_total: usize,
                         signatures_done: usize,
                         signatures_total: usize,
                         sizes_done: usize,
                         sizes_total: usize,
                         finished: bool| {
        EnrichProgress {
            generation: my_gen,
            icons_done,
            icons_total,
            signatures_done,
            signatures_total,
            sizes_done,
            sizes_total,
            finished,
        }
    };

    // 阶段 0：按优先顺序执行缓存预热（图标、目录体积、数字签名），命中记录直接批量推送。
    for &app_id in &order {
        if is_cancelled() {
            return;
        }
        let app = &apps[app_id];

        let mut cached_icon: Option<IconPixels> = None;
        if let Some(src) = resolve_app_icon_source(app) {
            icons_total += 1;
            let key = icon_cache_key_for_file(&src.path, src.index, config.icon_size);
            if let Some(k) = key
                && let Some(px) = icon_cache.get(k)
            {
                cached_icon = Some(px.clone());
                icons_done += 1;
            } else {
                pending_icons.push(PendingIconJob {
                    app_id,
                    source: src,
                    cache_key: key,
                });
            }
        }

        let mut cached_sig: Option<(SignatureStatus, String)> = None;
        if config.enable_wintrust
            && let Some(exe_path) = resolve_signature_target_exe(app)
        {
            signatures_total += 1;
            let key = signature_cache_key_for_file(&exe_path);
            if let Some(k) = key
                && let Some(hit) = sig_cache.get(k)
            {
                cached_sig = Some((hit.status, hit.signer.clone().unwrap_or_default()));
                signatures_done += 1;
            } else {
                pending_signatures.push(PendingSignatureJob {
                    app_id,
                    exe_path,
                    cache_key: key,
                });
            }
        }

        let mut cached_size: Option<u64> = None;
        let loc_trimmed = app.install_location.trim().trim_matches('"').trim();
        if !loc_trimmed.is_empty() {
            let dir_path = PathBuf::from(loc_trimmed);
            if dir_path.is_dir() && !is_protected_dir_for_size(&dir_path) {
                sizes_total += 1;
                if let Some(key) = dir_size_cache_key_for_path(&dir_path)
                    && let Some(bytes) = dir_size_cache.get(key)
                {
                    cached_size = Some(bytes);
                    sizes_done += 1;
                } else {
                    pending_sizes.push(PendingSizeJob {
                        app_id,
                        dir: dir_path,
                    });
                }
            }
        }

        if cached_icon.is_some() || cached_size.is_some() || cached_sig.is_some() {
            warmup_updates.push(EnrichUpdate {
                app_id,
                icon: cached_icon.clone(),
                dir_size_bytes: cached_size,
                signature: cached_sig,
                icon_from_cache: cached_icon.is_some(),
                size_from_cache: cached_size.is_some(),
                ..Default::default()
            });
            if warmup_updates.len() >= config.batch_size && !is_cancelled() {
                on_batch(EnrichBatch {
                    generation: my_gen,
                    updates: std::mem::take(&mut warmup_updates),
                    progress: make_progress(
                        icons_done,
                        icons_total,
                        signatures_done,
                        signatures_total,
                        sizes_done,
                        sizes_total,
                        false,
                    ),
                });
            }
        }
    }

    if !warmup_updates.is_empty() && !is_cancelled() {
        let already_done = pending_icons.is_empty()
            && pending_signatures.is_empty()
            && pending_sizes.is_empty()
            && !config.enable_last_used
            && !config.enable_winget;
        on_batch(EnrichBatch {
            generation: my_gen,
            updates: std::mem::take(&mut warmup_updates),
            progress: make_progress(
                icons_done,
                icons_total,
                signatures_done,
                signatures_total,
                sizes_done,
                sizes_total,
                already_done,
            ),
        });
        if already_done {
            return;
        }
    }

    // 阶段 1：后台提取缺失图标（每批 batch_size 条通知 UI）。
    let mut icon_batch = Vec::with_capacity(config.batch_size);
    for job in pending_icons {
        if is_cancelled() {
            break;
        }
        if let Ok(pixels) = extract_icon_rgba(&job.source, config.icon_size) {
            if let Some(key) = job.cache_key {
                icon_cache.insert(key, pixels.clone());
            }
            icon_batch.push(EnrichUpdate {
                app_id: job.app_id,
                icon: Some(pixels),
                ..Default::default()
            });
        }
        icons_done += 1;

        if icon_batch.len() >= config.batch_size && !is_cancelled() {
            on_batch(EnrichBatch {
                generation: my_gen,
                updates: std::mem::take(&mut icon_batch),
                progress: make_progress(
                    icons_done,
                    icons_total,
                    signatures_done,
                    signatures_total,
                    sizes_done,
                    sizes_total,
                    false,
                ),
            });
        }
    }
    let _ = icon_cache.save_if_dirty(&config.icon_cache_path);

    if !icon_batch.is_empty() && !is_cancelled() {
        on_batch(EnrichBatch {
            generation: my_gen,
            updates: std::mem::take(&mut icon_batch),
            progress: make_progress(
                icons_done,
                icons_total,
                signatures_done,
                signatures_total,
                sizes_done,
                sizes_total,
                false,
            ),
        });
    }

    if is_cancelled() {
        return;
    }

    // 阶段 1.5：后台关联 UserAssist / Prefetch 最近使用时间（耗时极低，一次采集后批量回填）。
    if config.enable_last_used {
        let last_used_idx = collect_last_used_index();
        let mut lu_batch = Vec::with_capacity(config.batch_size);
        for &app_id in &order {
            if is_cancelled() {
                return;
            }
            if let Some((unix_ts, date_str)) = last_used_idx.lookup_app(&apps[app_id]) {
                lu_batch.push(EnrichUpdate {
                    app_id,
                    last_used: Some((date_str, Some(unix_ts))),
                    ..Default::default()
                });
                if lu_batch.len() >= config.batch_size && !is_cancelled() {
                    on_batch(EnrichBatch {
                        generation: my_gen,
                        updates: std::mem::take(&mut lu_batch),
                        progress: make_progress(
                            icons_done,
                            icons_total,
                            signatures_done,
                            signatures_total,
                            sizes_done,
                            sizes_total,
                            false,
                        ),
                    });
                }
            }
        }
        if !lu_batch.is_empty() && !is_cancelled() {
            on_batch(EnrichBatch {
                generation: my_gen,
                updates: std::mem::take(&mut lu_batch),
                progress: make_progress(
                    icons_done,
                    icons_total,
                    signatures_done,
                    signatures_total,
                    sizes_done,
                    sizes_total,
                    false,
                ),
            });
        }
    }

    if is_cancelled() {
        return;
    }

    // 阶段 2：后台离线 WinVerifyTrust 数字签名校验（绝不联网阻塞，按文件 mtime+size 缓存）。
    if config.enable_wintrust && !pending_signatures.is_empty() {
        let mut sig_batch = Vec::with_capacity(config.batch_size);
        let mut last_emit = Instant::now();
        for job in pending_signatures {
            if is_cancelled() {
                break;
            }
            if let Ok(res) = verify_file_signature(&job.exe_path) {
                if let Some(key) = job.cache_key {
                    sig_cache.insert(key, res.status, res.signer.clone());
                }
                if res.status != SignatureStatus::Unknown {
                    sig_batch.push(EnrichUpdate {
                        app_id: job.app_id,
                        signature: Some((res.status, res.signer.unwrap_or_default())),
                        ..Default::default()
                    });
                }
            }
            signatures_done += 1;

            let should_flush = sig_batch.len() >= config.batch_size
                || last_emit.elapsed() >= DIR_SIZE_FLUSH_INTERVAL;
            if should_flush && !sig_batch.is_empty() && !is_cancelled() {
                on_batch(EnrichBatch {
                    generation: my_gen,
                    updates: std::mem::take(&mut sig_batch),
                    progress: make_progress(
                        icons_done,
                        icons_total,
                        signatures_done,
                        signatures_total,
                        sizes_done,
                        sizes_total,
                        false,
                    ),
                });
                last_emit = Instant::now();
            }
        }
        let _ = sig_cache.save_if_dirty(&config.signature_cache_path);
        if !sig_batch.is_empty() && !is_cancelled() {
            on_batch(EnrichBatch {
                generation: my_gen,
                updates: std::mem::take(&mut sig_batch),
                progress: make_progress(
                    icons_done,
                    icons_total,
                    signatures_done,
                    signatures_total,
                    sizes_done,
                    sizes_total,
                    false,
                ),
            });
        }
    }

    if is_cancelled() {
        return;
    }

    // 阶段 3：低 I/O 优先级后台计算缺失的真实目录体积。
    let mut size_batch = Vec::with_capacity(config.batch_size);
    let mut last_emit = Instant::now();

    for job in pending_sizes {
        if is_cancelled() {
            break;
        }
        match compute_dir_size_bytes(&job.dir, Some(&cancel_flag)) {
            Ok(bytes) => {
                dir_size_cache.insert_for_path(&job.dir, bytes);
                size_batch.push(EnrichUpdate {
                    app_id: job.app_id,
                    dir_size_bytes: Some(bytes),
                    ..Default::default()
                });
            }
            Err(EnrichError::Cancelled) => break,
            Err(_) => {}
        }
        sizes_done += 1;

        let should_flush =
            size_batch.len() >= config.batch_size || last_emit.elapsed() >= DIR_SIZE_FLUSH_INTERVAL;
        if should_flush && !is_cancelled() {
            on_batch(EnrichBatch {
                generation: my_gen,
                updates: std::mem::take(&mut size_batch),
                progress: make_progress(
                    icons_done,
                    icons_total,
                    signatures_done,
                    signatures_total,
                    sizes_done,
                    sizes_total,
                    false,
                ),
            });
            last_emit = Instant::now();
        }
    }

    let _ = dir_size_cache.save_if_dirty(&config.dir_size_cache_path);

    if !size_batch.is_empty() && !is_cancelled() {
        on_batch(EnrichBatch {
            generation: my_gen,
            updates: std::mem::take(&mut size_batch),
            progress: make_progress(
                icons_done,
                icons_total,
                signatures_done,
                signatures_total,
                sizes_done,
                sizes_total,
                false,
            ),
        });
    }

    if is_cancelled() {
        return;
    }

    // 阶段 4：后台刷新 Winget 本地索引并回填 [winget] 徽章与 package_id（不新增独立行）。
    let mut final_updates = Vec::new();
    if config.enable_winget
        && let Ok(entries) =
            refresh_winget_index(Some(&config.winget_cache_path), DEFAULT_WINGET_TIMEOUT)
        && !entries.is_empty()
        && !is_cancelled()
    {
        let before: Vec<(String, Vec<String>)> = apps
            .iter()
            .map(|a| (a.package_id.clone(), a.source_badges.clone()))
            .collect();
        let (annotated, _) = annotate_with_winget(&mut apps, &entries);
        if annotated > 0 {
            for (idx, (prev_id, prev_badges)) in before.into_iter().enumerate() {
                if apps[idx].package_id != prev_id || apps[idx].source_badges != prev_badges {
                    final_updates.push(EnrichUpdate {
                        app_id: idx,
                        winget_annotation: Some((
                            apps[idx].package_id.clone(),
                            apps[idx].source_badges.clone(),
                        )),
                        ..Default::default()
                    });
                }
            }
        }
    }

    if !is_cancelled() {
        on_batch(EnrichBatch {
            generation: my_gen,
            updates: final_updates,
            progress: make_progress(
                icons_done,
                icons_total,
                signatures_done,
                signatures_total,
                sizes_done,
                sizes_total,
                true,
            ),
        });
    }
}

/// 在 UI 线程中将 [`IconPixels`] 转换为 `slint::Image`。
pub fn icon_pixels_to_slint_image(pixels: &IconPixels) -> Option<Image> {
    if !pixels.is_valid() {
        return None;
    }
    let buffer = SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(
        &pixels.rgba,
        pixels.width,
        pixels.height,
    );
    Some(Image::from_rgba8(buffer))
}

/// 将真实目录字节数格式化为表格展示字符串（与 `EstimatedSize` 展示格式保持一致）。
pub fn format_dir_size_bytes(bytes: u64) -> String {
    if bytes == 0 {
        return "0 KB".to_owned();
    }
    let kb = bytes.div_ceil(1024).max(1);
    format_size_kb(kb)
}
