// release 下不弹出控制台窗口；debug 下保留控制台方便看日志
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod worker;

use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::time::Instant;

use slint::{Image, Model, ModelRc, SharedString, VecModel};
use uninstaller_core::ipc::{ElevatedClient, IpcError};
use uninstaller_core::{
    AppCategory, AppFlags, CommandSpec, InstalledApp, Locker, LockerAppType, RunOptions,
    RunOutcome, UninstallCompletionStatus, UninstallError, find_lockers, registry,
    run_and_wait_tree, shutdown_lockers,
};

slint::include_modules!();

/// `AppRowUi::row_status`：普通条目。
const ROW_STATUS_NORMAL: i32 = 0;
/// `AppRowUi::row_status`：失效条目。
const ROW_STATUS_BROKEN: i32 = 2;

/// 预先构建的小写排序键，避免每次排序重复调用 `to_lowercase()`。
#[derive(Debug, Clone)]
struct SortKeys {
    name_lc: String,
    publisher_lc: String,
    version_lc: String,
}

/// 等待用户确认占用的待卸载上下文。
struct PendingUninstall {
    app: InstalledApp,
    spec: CommandSpec,
    check_paths: Vec<PathBuf>,
    lockers: Vec<(Locker, bool)>,
}

/// UI 线程上的应用状态。
struct State {
    apps: Vec<InstalledApp>,
    /// 预先构建的基础 UI 行缓存，搜索/排序时直接复用，避免重复 `format!`。
    cached_rows: Vec<AppRowUi>,
    /// 预先算好的小写搜索键（名称 + 发布者），避免每次输入都重新 `to_lowercase()`。
    search_keys: Vec<String>,
    /// 预先算好的小写排序键。
    sort_keys: Vec<SortKeys>,
    /// 勾选状态集合（保存 `app_id`，即 `apps` 下标），搜索过滤/排序/清空搜索后不丢失。
    checked: HashSet<usize>,
    /// 单层扁平列表模型，直接交给 Slint `ListView` 虚拟化渲染。
    rows_model: Rc<VecModel<AppRowUi>>,
    /// 当前显示的行 -> `apps` 下标
    visible: Vec<usize>,
    query: String,
    sort: Option<(i32, bool)>,
    scan_ms: f64,
    /// 会话级提权 Worker 客户端（按需拉起一次 UAC 并复用）。
    elevated_client: Arc<ElevatedClient>,
    /// 等待占用确认弹窗的数据。
    pending_uninstall: Option<PendingUninstall>,
    /// 当前正在等待的卸载器取消令牌。
    uninstall_cancel: Option<Arc<AtomicBool>>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            apps: Vec::new(),
            cached_rows: Vec::new(),
            search_keys: Vec::new(),
            sort_keys: Vec::new(),
            checked: HashSet::new(),
            rows_model: Rc::new(VecModel::default()),
            visible: Vec::new(),
            query: String::new(),
            sort: None,
            scan_ms: 0.0,
            elevated_client: Arc::new(ElevatedClient::new()),
            pending_uninstall: None,
            uninstall_cancel: None,
        }
    }
}

thread_local! {
    // 状态只在 UI 线程访问；后台线程通过 upgrade_in_event_loop 把结果送回 UI 线程
    static STATE: RefCell<State> = RefCell::new(State::default());
}

fn with_state<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| f(&mut s.borrow_mut()))
}

fn build_cached_entry(
    idx: usize,
    app: &InstalledApp,
    checked: bool,
) -> (AppRowUi, SortKeys, String) {
    let display_name = app.display_name();
    let name_lc = display_name.to_lowercase();
    let publisher_lc = app.publisher.to_lowercase();
    let version_lc = app.version.to_lowercase();
    let search_key = format!("{name_lc}\u{1}{publisher_lc}");

    let row_status = if app.flags.contains(AppFlags::BROKEN_UNINSTALLER) {
        ROW_STATUS_BROKEN
    } else {
        ROW_STATUS_NORMAL
    };

    let source_badge = app.scope.map(|s| s.to_string()).unwrap_or_default();

    let row = AppRowUi {
        app_id: idx as i32,
        checked,
        icon: Image::default(),
        has_icon: false,
        name: SharedString::from(display_name),
        publisher: SharedString::from(app.publisher.as_str()),
        version: SharedString::from(app.version.as_str()),
        size_text: SharedString::from(app.size_display()),
        install_date: SharedString::from(app.install_date.as_str()),
        date_inferred: app.install_date_inferred,
        source_badge: SharedString::from(source_badge),
        row_status,
    };

    let keys = SortKeys {
        name_lc,
        publisher_lc,
        version_lc,
    };

    (row, keys, search_key)
}

impl State {
    fn rows_model_rc(&self) -> ModelRc<AppRowUi> {
        ModelRc::from(self.rows_model.clone())
    }

    fn checked_count(&self) -> usize {
        self.checked.len()
    }

    fn set_apps(&mut self, apps: Vec<InstalledApp>, scan_ms: f64) {
        // 刷新列表时尽量按注册表路径保留尚存条目的勾选状态
        let prev_checked_paths: HashSet<String> = self
            .checked
            .iter()
            .filter_map(|&idx| self.apps.get(idx).map(|a| a.registry_path.clone()))
            .filter(|p| !p.is_empty())
            .collect();

        let mut new_checked = HashSet::new();
        let mut cached_rows = Vec::with_capacity(apps.len());
        let mut sort_keys = Vec::with_capacity(apps.len());
        let mut search_keys = Vec::with_capacity(apps.len());

        for (idx, app) in apps.iter().enumerate() {
            let is_checked = !app.registry_path.is_empty()
                && prev_checked_paths.contains(app.registry_path.as_str());
            if is_checked {
                new_checked.insert(idx);
            }
            let (row, keys, search_key) = build_cached_entry(idx, app, is_checked);
            cached_rows.push(row);
            sort_keys.push(keys);
            search_keys.push(search_key);
        }

        self.checked = new_checked;
        self.apps = apps;
        self.cached_rows = cached_rows;
        self.sort_keys = sort_keys;
        self.search_keys = search_keys;
        self.scan_ms = scan_ms;
        self.recompute();
    }

    /// 根据搜索词和排序重新计算可见行，并刷新单层扁平 `VecModel`。
    fn recompute(&mut self) {
        let t0 = Instant::now();
        let q = self.query.trim().to_lowercase();
        self.visible = (0..self.apps.len())
            .filter(|&i| q.is_empty() || self.search_keys[i].contains(&q))
            .collect();

        if let Some((col, asc)) = self.sort {
            let apps = &self.apps;
            let sort_keys = &self.sort_keys;
            self.visible.sort_by(|&a, &b| {
                let ord = match col {
                    0 => sort_keys[a].name_lc.cmp(&sort_keys[b].name_lc),
                    1 => sort_keys[a].publisher_lc.cmp(&sort_keys[b].publisher_lc),
                    2 => sort_keys[a].version_lc.cmp(&sort_keys[b].version_lc),
                    3 => apps[a].size_kb.cmp(&apps[b].size_kb),
                    4 => apps[a].install_date.cmp(&apps[b].install_date),
                    5 => apps[a].scope.cmp(&apps[b].scope),
                    _ => Ordering::Equal,
                };
                if asc { ord } else { ord.reverse() }
            });
        }

        let rows: Vec<AppRowUi> = self
            .visible
            .iter()
            .map(|&i| self.cached_rows[i].clone())
            .collect();
        self.rows_model.set_vec(rows);

        if cfg!(debug_assertions) {
            eprintln!(
                "[debug] recompute + set_vec({} / {} 条, query={:?}, sort={:?}) 用时 {:?}",
                self.visible.len(),
                self.apps.len(),
                self.query,
                self.sort,
                t0.elapsed()
            );
        }
    }

    /// 更新单个条目的勾选状态，并仅局部刷新对应的可见行。
    fn set_checked(&mut self, app_id: i32, checked: bool) -> bool {
        let Ok(idx) = usize::try_from(app_id) else {
            return false;
        };
        if idx >= self.apps.len() {
            return false;
        }
        if checked {
            self.checked.insert(idx);
        } else {
            self.checked.remove(&idx);
        }
        self.cached_rows[idx].checked = checked;
        if let Some(vis_idx) = self.visible.iter().position(|&i| i == idx) {
            self.rows_model
                .set_row_data(vis_idx, self.cached_rows[idx].clone());
        }
        true
    }

    fn status(&self) -> String {
        if self.visible.len() == self.apps.len() {
            format!(
                "共 {} 个程序 · 注册表扫描 {:.1} ms",
                self.apps.len(),
                self.scan_ms
            )
        } else {
            format!(
                "显示 {} / {} 个程序 · 注册表扫描 {:.1} ms",
                self.visible.len(),
                self.apps.len(),
                self.scan_ms
            )
        }
    }
}

/// 把 State 摘要状态推送到 UI（列表数据由 `State::rows_model` 原地通知刷新）。
fn refresh_view(ui: &AppWindow, state: &State) {
    ui.set_current_row(-1);
    ui.set_checked_count(state.checked_count() as i32);
    ui.set_status_text(state.status().into());
}

/// 在后台线程扫描注册表，完成后回到 UI 线程更新——窗口先出来，数据随后填充。
fn start_scan(ui: &AppWindow) {
    start_scan_with_notice(ui, None);
}

fn start_scan_with_notice(ui: &AppWindow, notice: Option<String>) {
    ui.set_busy(true);
    if notice.is_none() {
        ui.set_status_text("正在读取已安装程序…".into());
    }

    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let result = registry::scan_installed_apps();
        let scan_ms = result.elapsed.as_secs_f64() * 1000.0;
        let apps = result
            .apps
            .into_iter()
            .filter(|a| a.category() == AppCategory::Apps)
            .collect();

        let _ = weak.upgrade_in_event_loop(move |ui| {
            with_state(|st| {
                st.set_apps(apps, scan_ms);
                refresh_view(&ui, st);
                if let Some(msg) = notice {
                    ui.set_status_text(format!("{msg} · {}", st.status()).into());
                }
            });
            ui.set_busy(false);
        });
    });
}

fn locker_type_label(app_type: LockerAppType) -> &'static str {
    match app_type {
        LockerAppType::MainWindow => "桌面窗口",
        LockerAppType::OtherWindow => "辅助/托盘窗口",
        LockerAppType::Service => "Windows 服务",
        LockerAppType::Explorer => "资源管理器",
        LockerAppType::Console => "控制台程序",
        LockerAppType::Critical => "系统关键组件",
        LockerAppType::Unknown => "其他进程",
    }
}

fn build_locker_rows(lockers: &[(Locker, bool)]) -> ModelRc<LockerRowUi> {
    let rows: Vec<LockerRowUi> = lockers
        .iter()
        .map(|(l, checked)| LockerRowUi {
            pid: l.pid as i32,
            name: SharedString::from(l.name.as_str()),
            path: SharedString::from(l.exe_path.as_deref().unwrap_or("（未知路径）")),
            app_type: SharedString::from(locker_type_label(l.app_type)),
            checked: *checked && !l.is_critical_system,
            critical: l.is_critical_system,
        })
        .collect();
    ModelRc::new(VecModel::from(rows))
}

fn collect_precheck_paths(app: &InstalledApp, spec: &CommandSpec) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let loc = app.install_location.trim();
    if !loc.is_empty() {
        let p = PathBuf::from(loc);
        if p.exists() {
            paths.push(p);
        }
    }
    let exe = Path::new(spec.file.trim());
    if exe.is_absolute() && exe.exists() {
        let exe_lc = exe.to_string_lossy().to_ascii_lowercase();
        let in_windows = std::env::var_os("SystemRoot")
            .map(|r| exe_lc.starts_with(&format!("{}\\", r.to_string_lossy().to_ascii_lowercase())))
            .unwrap_or(false);
        if !in_windows && !paths.iter().any(|p| p == exe) {
            paths.push(exe.to_path_buf());
        }
    }
    paths
}

fn format_uninstall_outcome(app_name: &str, outcome: &RunOutcome) -> String {
    let secs = outcome.elapsed.as_secs_f64();
    match outcome.completion_status {
        UninstallCompletionStatus::Completed => format!(
            "「{app_name}」卸载完成（进程数 {}，用时 {secs:.1}s）",
            outcome.total_processes_spawned
        ),
        UninstallCompletionStatus::CancelledOrStillPresent if outcome.cancelled => {
            format!("已停止等待「{app_name}」的卸载程序（进程树仍在后台运行）")
        }
        UninstallCompletionStatus::CancelledOrStillPresent => format!(
            "「{app_name}」卸载似乎未完成或已在向导中取消（退出码 {}）",
            outcome.root_exit_code
        ),
        UninstallCompletionStatus::Unknown => format!(
            "「{app_name}」卸载状态未知（退出码 {}，用时 {secs:.1}s）",
            outcome.root_exit_code
        ),
    }
}

fn format_uninstall_error(app_name: &str, err: &UninstallError) -> String {
    match err {
        UninstallError::Ipc(IpcError::ElevationCancelled) => {
            format!("已取消提权，未启动「{app_name}」的卸载程序")
        }
        UninstallError::MsiBusy => "其他 Windows Installer 安装或更新正在进行中，请稍后重试".into(),
        other => format!("卸载「{app_name}」失败：{other}"),
    }
}

fn spawn_uninstall_precheck(ui: &AppWindow, app: InstalledApp) {
    let spec = match CommandSpec::from_installed_app(&app) {
        Ok(s) => s,
        Err(e) => {
            ui.set_status_text(format!("无法启动卸载：{e}").into());
            return;
        }
    };

    let check_paths = collect_precheck_paths(&app, &spec);
    if check_paths.is_empty() {
        spawn_uninstall_runner(ui, app, spec, None);
        return;
    }

    ui.set_busy(true);
    ui.set_status_text(format!("正在检查「{}」的进程占用…", app.display_name()).into());

    let weak = ui.as_weak();
    let check_paths_bg = check_paths.clone();
    std::thread::spawn(move || {
        let lockers = find_lockers(&check_paths_bg).unwrap_or_default();
        let _ = weak.upgrade_in_event_loop(move |ui| {
            if lockers.is_empty() {
                ui.set_busy(false);
                spawn_uninstall_runner(&ui, app, spec, None);
                return;
            }
            let items: Vec<(Locker, bool)> = lockers
                .into_iter()
                .map(|l| {
                    let default_checked = !l.is_critical_system;
                    (l, default_checked)
                })
                .collect();
            let ui_rows = build_locker_rows(&items);
            let app_name = app.display_name().to_owned();
            with_state(|st| {
                st.pending_uninstall = Some(PendingUninstall {
                    app,
                    spec,
                    check_paths,
                    lockers: items,
                });
            });
            ui.set_locker_app_name(app_name.into());
            ui.set_locker_rows(ui_rows);
            ui.set_locker_dialog_visible(true);
        });
    });
}

fn spawn_uninstall_runner(
    ui: &AppWindow,
    app: InstalledApp,
    spec: CommandSpec,
    shutdown_targets: Option<(Vec<PathBuf>, Vec<Locker>)>,
) {
    let cancel = Arc::new(AtomicBool::new(false));
    let client = with_state(|st| {
        st.uninstall_cancel = Some(cancel.clone());
        st.elevated_client.clone()
    });

    let app_name = app.display_name().to_owned();
    ui.set_busy(true);
    ui.set_waiting_uninstall(true);
    ui.set_waiting_uninstall_text(
        format!("正在等待「{app_name}」的卸载程序结束…（可取消等待）").into(),
    );
    ui.set_status_text(format!("正在运行「{app_name}」的卸载程序…").into());

    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let mut shutdown_warn: Option<String> = None;
        if let Some((paths, lockers)) = shutdown_targets
            && !lockers.is_empty()
            && let Err(e) = shutdown_lockers(&paths, &lockers, false)
        {
            shutdown_warn = Some(format!("部分占用进程未能自动关闭（{e}），"));
        }

        let opts = RunOptions {
            cancel: Some(cancel),
            ..Default::default()
        };
        let res = run_and_wait_tree(&spec, &opts, Some(client.as_ref()));

        let _ = weak.upgrade_in_event_loop(move |ui| {
            with_state(|st| {
                st.uninstall_cancel = None;
            });
            ui.set_waiting_uninstall(false);
            ui.set_waiting_uninstall_text("".into());

            let prefix = shutdown_warn.unwrap_or_default();
            match res {
                Ok(outcome) => {
                    let msg = format!("{prefix}{}", format_uninstall_outcome(&app_name, &outcome));
                    start_scan_with_notice(&ui, Some(msg));
                }
                Err(err) => {
                    let msg = format!("{prefix}{}", format_uninstall_error(&app_name, &err));
                    ui.set_status_text(msg.into());
                    ui.set_busy(false);
                }
            }
        });
    });
}

fn main() -> Result<(), slint::PlatformError> {
    if let Some(worker_res) = worker::maybe_run_from_args(std::env::args().skip(1)) {
        if let Err(err) = worker_res {
            eprintln!("[elevated-worker] 退出：{err}");
            std::process::exit(1);
        }
        return Ok(());
    }

    let t0 = Instant::now();
    let ui = AppWindow::new()?;

    with_state(|st| {
        ui.set_rows(st.rows_model_rc());
        refresh_view(&ui, st);
    });

    // 搜索：每次输入都在内存里过滤，复用预缓存 AppRowUi
    let weak = ui.as_weak();
    ui.on_search_changed(move |text: SharedString| {
        let ui = weak.unwrap();
        with_state(|st| {
            st.query = text.to_string();
            st.recompute();
            refresh_view(&ui, st);
        });
    });

    // 点击表头排序
    let weak = ui.as_weak();
    ui.on_sort_column(move |col, asc| {
        let ui = weak.unwrap();
        with_state(|st| {
            st.sort = Some((col, asc));
            st.recompute();
            refresh_view(&ui, st);
        });
    });

    // 勾选复选框
    let weak = ui.as_weak();
    ui.on_row_checked_changed(move |app_id, checked| {
        let ui = weak.unwrap();
        with_state(|st| {
            if st.set_checked(app_id, checked) {
                ui.set_checked_count(st.checked_count() as i32);
            }
        });
    });

    // 双击行：打开详情占位（将在 P0-5 接入详情面板）
    let weak = ui.as_weak();
    ui.on_row_double_clicked(move |app_id| {
        let ui = weak.unwrap();
        let name = with_state(|st| {
            usize::try_from(app_id)
                .ok()
                .and_then(|idx| st.apps.get(idx))
                .map(|a| a.display_name().to_owned())
        });
        if let Some(name) = name {
            eprintln!("打开详情占位: app_id={app_id}, name={name}");
            ui.set_status_text(format!("打开详情占位: app_id={app_id}（{name}）").into());
        } else {
            eprintln!("打开详情占位: app_id={app_id}");
        }
    });

    // 右键行：弹出菜单占位（将在 P0-5 接入上下文菜单）
    ui.on_row_right_clicked(move |app_id, pointer_x, pointer_y| {
        eprintln!("右键菜单占位: app_id={app_id}, x={pointer_x:.1}, y={pointer_y:.1}");
    });

    // 卸载：先后台 Restart Manager 预检，再通过 Job Object 等待完整进程树结束
    let weak = ui.as_weak();
    ui.on_uninstall_clicked(move |row| {
        let ui = weak.unwrap();
        let app = with_state(|st| {
            usize::try_from(row)
                .ok()
                .and_then(|r| st.visible.get(r))
                .map(|&i| st.apps[i].clone())
        });
        if let Some(app) = app {
            spawn_uninstall_precheck(&ui, app);
        }
    });

    // 占用确认弹窗：切换勾选
    let weak = ui.as_weak();
    ui.on_locker_toggled(move |idx, checked| {
        let ui = weak.unwrap();
        let rows = with_state(|st| {
            let pending = st.pending_uninstall.as_mut()?;
            let i = usize::try_from(idx).ok()?;
            let entry = pending.lockers.get_mut(i)?;
            if !entry.0.is_critical_system {
                entry.1 = checked;
            }
            Some(build_locker_rows(&pending.lockers))
        });
        if let Some(rows) = rows {
            ui.set_locker_rows(rows);
        }
    });

    // 占用确认弹窗：关闭勾选进程并继续
    let weak = ui.as_weak();
    ui.on_locker_close_and_continue(move || {
        let ui = weak.unwrap();
        ui.set_locker_dialog_visible(false);
        if let Some(pending) = with_state(|st| st.pending_uninstall.take()) {
            let selected: Vec<Locker> = pending
                .lockers
                .into_iter()
                .filter_map(|(l, checked)| (checked && !l.is_critical_system).then_some(l))
                .collect();
            spawn_uninstall_runner(
                &ui,
                pending.app,
                pending.spec,
                Some((pending.check_paths, selected)),
            );
        }
    });

    // 占用确认弹窗：忽略占用直接继续
    let weak = ui.as_weak();
    ui.on_locker_skip_and_continue(move || {
        let ui = weak.unwrap();
        ui.set_locker_dialog_visible(false);
        if let Some(pending) = with_state(|st| st.pending_uninstall.take()) {
            spawn_uninstall_runner(&ui, pending.app, pending.spec, None);
        }
    });

    // 占用确认弹窗：取消本次卸载
    let weak = ui.as_weak();
    ui.on_locker_cancel(move || {
        let ui = weak.unwrap();
        ui.set_locker_dialog_visible(false);
        with_state(|st| {
            st.pending_uninstall = None;
        });
        ui.set_busy(false);
        ui.set_status_text("已取消卸载".into());
    });

    // 取消等待卸载器进程树退出（仅停止等待，不杀进程）
    let weak = ui.as_weak();
    ui.on_cancel_uninstall_wait(move || {
        let ui = weak.unwrap();
        with_state(|st| {
            if let Some(cancel) = &st.uninstall_cancel {
                cancel.store(true, AtomicOrdering::Relaxed);
            }
        });
        ui.set_waiting_uninstall_text("正在停止等待…".into());
    });

    // 刷新
    let weak = ui.as_weak();
    ui.on_refresh_clicked(move || start_scan(&weak.unwrap()));

    start_scan(&ui);

    if cfg!(debug_assertions) {
        eprintln!("[debug] 窗口创建用时 {:?}", t0.elapsed());
    }

    ui.run()
}

#[cfg(test)]
mod tests {
    use super::*;
    use uninstaller_core::Scope;

    fn make_fake_app(idx: usize) -> InstalledApp {
        let scopes = [Scope::MachineX64, Scope::MachineX86, Scope::User];
        let scope = scopes[idx % scopes.len()];
        let key_name = format!("FakeApp_{idx:04}");
        InstalledApp {
            key_name: key_name.clone(),
            scope: Some(scope),
            registry_path: scope.registry_path(&key_name),
            name: format!("Test App {:04}", (idx * 37) % 1200),
            publisher: format!("Publisher {:02}", idx % 20),
            version: format!("{}.{}.{}", (idx % 9) + 1, idx % 10, idx % 100),
            install_date: format!("2026-{:02}-{:02}", (idx % 12) + 1, (idx % 28) + 1),
            install_date_inferred: idx.is_multiple_of(3),
            size_kb: ((idx as u64 * 1543) % 2_000_000) + 1024,
            uninstall_string: format!(r"C:\Apps\{key_name}\uninstall.exe"),
            ..Default::default()
        }
    }

    #[test]
    fn recompute_search_sort_and_checked_persistence() {
        let mut apps = vec![
            InstalledApp {
                key_name: "zeta".into(),
                scope: Some(Scope::User),
                registry_path: Scope::User.registry_path("zeta"),
                name: "zeta Tool".into(),
                publisher: "Beta Corp".into(),
                version: "2.1.0".into(),
                install_date: "2026-01-15".into(),
                install_date_inferred: true,
                size_kb: 5120,
                uninstall_string: r"C:\zeta\uninst.exe".into(),
                ..Default::default()
            },
            InstalledApp {
                key_name: "alpha".into(),
                scope: Some(Scope::MachineX64),
                registry_path: Scope::MachineX64.registry_path("alpha"),
                name: "Alpha Studio".into(),
                publisher: "alpha Lab".into(),
                version: "10.0.1".into(),
                install_date: "2026-06-01".into(),
                install_date_inferred: false,
                size_kb: 20480,
                uninstall_string: r"C:\alpha\uninst.exe".into(),
                ..Default::default()
            },
            InstalledApp {
                key_name: "mid".into(),
                scope: Some(Scope::MachineX86),
                registry_path: Scope::MachineX86.registry_path("mid"),
                name: "Mid Helper".into(),
                publisher: "Gamma Inc".into(),
                version: "1.9.0".into(),
                install_date: "2025-12-20".into(),
                install_date_inferred: false,
                size_kb: 1024,
                uninstall_string: r"C:\mid\uninst.exe".into(),
                ..Default::default()
            },
        ];

        let mut st = State::default();
        st.set_apps(std::mem::take(&mut apps), 12.5);
        assert_eq!(st.rows_model.row_count(), 3);
        assert_eq!(st.checked_count(), 0);

        // 验证预构建字段与占位状态
        let row0 = st.rows_model.row_data(0).unwrap();
        assert_eq!(row0.app_id, 0);
        assert!(!row0.has_icon);
        assert!(row0.date_inferred);
        assert_eq!(row0.source_badge, "当前用户");
        assert_eq!(row0.size_text, "5.0 MB");

        // 勾选第 0 项（zeta）和第 2 项（mid）
        assert!(st.set_checked(0, true));
        assert!(st.set_checked(2, true));
        assert_eq!(st.checked_count(), 2);
        assert!(st.rows_model.row_data(0).unwrap().checked);
        assert!(!st.rows_model.row_data(1).unwrap().checked);
        assert!(st.rows_model.row_data(2).unwrap().checked);

        // 搜索过滤仅剩 Alpha，再勾选 Alpha（app_id=1）
        st.query = "alpha".into();
        st.recompute();
        assert_eq!(st.rows_model.row_count(), 1);
        let filtered_row = st.rows_model.row_data(0).unwrap();
        assert_eq!(filtered_row.app_id, 1);
        assert!(!filtered_row.checked);
        assert_eq!(st.checked_count(), 2);

        assert!(st.set_checked(1, true));
        assert_eq!(st.checked_count(), 3);
        assert!(st.rows_model.row_data(0).unwrap().checked);

        // 清空搜索并按名称升序排序：Alpha (1), Mid (2), zeta (0)
        st.query.clear();
        st.sort = Some((0, true));
        st.recompute();
        assert_eq!(st.rows_model.row_count(), 3);
        let sorted_ids: Vec<i32> = (0..3)
            .map(|r| st.rows_model.row_data(r).unwrap().app_id)
            .collect();
        assert_eq!(sorted_ids, vec![1, 2, 0]);
        for r in 0..3 {
            assert!(
                st.rows_model.row_data(r).unwrap().checked,
                "排序并清空搜索后，row {r} 的勾选状态应当保留"
            );
        }

        // 按大小降序排序：Alpha (20480) -> zeta (5120) -> Mid (1024)
        st.sort = Some((3, false));
        st.recompute();
        let size_sorted: Vec<i32> = (0..3)
            .map(|r| st.rows_model.row_data(r).unwrap().app_id)
            .collect();
        assert_eq!(size_sorted, vec![1, 0, 2]);

        // 按日期升序排序：Mid (2025-12-20) -> zeta (2026-01-15) -> Alpha (2026-06-01)
        st.sort = Some((4, true));
        st.recompute();
        let date_sorted: Vec<i32> = (0..3)
            .map(|r| st.rows_model.row_data(r).unwrap().app_id)
            .collect();
        assert_eq!(date_sorted, vec![2, 0, 1]);

        // 按发布者升序排序：alpha Lab (1) -> Beta Corp (0) -> Gamma Inc (2)
        st.sort = Some((1, true));
        st.recompute();
        let pub_sorted: Vec<i32> = (0..3)
            .map(|r| st.rows_model.row_data(r).unwrap().app_id)
            .collect();
        assert_eq!(pub_sorted, vec![1, 0, 2]);

        // 按版本升序排序："1.9.0" (2) -> "10.0.1" (1) -> "2.1.0" (0)
        st.sort = Some((2, true));
        st.recompute();
        let ver_sorted: Vec<i32> = (0..3)
            .map(|r| st.rows_model.row_data(r).unwrap().app_id)
            .collect();
        assert_eq!(ver_sorted, vec![2, 1, 0]);

        // 按来源升序排序：MachineX64 (1) -> MachineX86 (2) -> User (0)
        st.sort = Some((5, true));
        st.recompute();
        let scope_sorted: Vec<i32> = (0..3)
            .map(|r| st.rows_model.row_data(r).unwrap().app_id)
            .collect();
        assert_eq!(scope_sorted, vec![1, 2, 0]);

        // 非法 app_id 不应 panic 或破坏状态
        assert!(!st.set_checked(-1, true));
        assert!(!st.set_checked(999, true));
        assert_eq!(st.checked_count(), 3);
    }

    #[test]
    fn recompute_1200_items_benchmark() {
        const COUNT: usize = 1200;
        let fake_apps: Vec<InstalledApp> = (0..COUNT).map(make_fake_app).collect();

        let mut st = State::default();
        let t_init = Instant::now();
        st.set_apps(fake_apps, 10.0);
        let init_elapsed = t_init.elapsed();
        assert_eq!(st.rows_model.row_count(), COUNT);

        // 勾选几项并验证搜索过滤、排序、清空搜索下不丢失
        assert!(st.set_checked(5, true));
        assert!(st.set_checked(500, true));
        assert!(st.set_checked(1199, true));

        let t_search = Instant::now();
        st.query = "publisher 05".into();
        st.recompute();
        let search_elapsed = t_search.elapsed();
        assert_eq!(st.rows_model.row_count(), COUNT / 20);
        assert!(st.rows_model.row_data(0).unwrap().checked); // idx=5 属于 Publisher 05
        assert_eq!(st.checked_count(), 3);

        let t_sort = Instant::now();
        st.query.clear();
        st.sort = Some((0, true));
        st.recompute();
        let sort_elapsed = t_sort.elapsed();
        assert_eq!(st.rows_model.row_count(), COUNT);
        assert_eq!(st.checked_count(), 3);
        let checked_in_model = (0..COUNT)
            .filter(|&r| st.rows_model.row_data(r).unwrap().checked)
            .count();
        assert_eq!(checked_in_model, 3);

        eprintln!(
            "[bench] {COUNT} 条假数据: set_apps={init_elapsed:?}, filter={search_elapsed:?}, sort+set_vec={sort_elapsed:?}"
        );
    }
}
