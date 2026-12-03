// release 下不弹出控制台窗口；debug 下保留控制台方便看日志
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod worker;

use std::cell::RefCell;
use std::cmp::Ordering;
use std::time::Instant;

use slint::{ModelRc, SharedString, StandardListViewItem, VecModel};
use uninstaller_core::{AppCategory, InstalledApp, registry, uninstall};

slint::include_modules!();

/// UI 线程上的应用状态。
#[derive(Default)]
struct State {
    apps: Vec<InstalledApp>,
    /// 预先算好的小写搜索键（名称 + 发布者），避免每次输入都重新 to_lowercase
    search_keys: Vec<String>,
    /// 当前显示的行 -> apps 下标
    visible: Vec<usize>,
    query: String,
    sort: Option<(i32, bool)>,
    scan_ms: f64,
}

thread_local! {
    // 状态只在 UI 线程访问；后台线程通过 upgrade_in_event_loop 把结果送回 UI 线程
    static STATE: RefCell<State> = RefCell::new(State::default());
}

fn with_state<R>(f: impl FnOnce(&mut State) -> R) -> R {
    STATE.with(|s| f(&mut s.borrow_mut()))
}

impl State {
    fn set_apps(&mut self, apps: Vec<InstalledApp>, scan_ms: f64) {
        self.search_keys = apps
            .iter()
            .map(|a| format!("{}\u{1}{}", a.name, a.publisher).to_lowercase())
            .collect();
        self.apps = apps;
        self.scan_ms = scan_ms;
        self.recompute();
    }

    /// 根据搜索词和排序重新计算可见行。
    fn recompute(&mut self) {
        let q = self.query.trim().to_lowercase();
        self.visible = (0..self.apps.len())
            .filter(|&i| q.is_empty() || self.search_keys[i].contains(&q))
            .collect();

        if let Some((col, asc)) = self.sort {
            let apps = &self.apps;
            self.visible.sort_by(|&a, &b| {
                let (a, b) = (&apps[a], &apps[b]);
                let ord = match col {
                    0 => cmp_ci(&a.name, &b.name),
                    1 => cmp_ci(&a.publisher, &b.publisher),
                    2 => cmp_ci(&a.version, &b.version),
                    3 => a.size_kb.cmp(&b.size_kb),
                    4 => a.install_date.cmp(&b.install_date),
                    5 => a.scope.cmp(&b.scope),
                    _ => Ordering::Equal,
                };
                if asc { ord } else { ord.reverse() }
            });
        }
    }

    fn rows_model(&self) -> ModelRc<ModelRc<StandardListViewItem>> {
        let rows: Vec<ModelRc<StandardListViewItem>> = self
            .visible
            .iter()
            .map(|&i| {
                let a = &self.apps[i];
                let scope = a.scope.map(|s| s.to_string()).unwrap_or_default();
                let cells: Vec<StandardListViewItem> = vec![
                    a.name.as_str().into(),
                    a.publisher.as_str().into(),
                    a.version.as_str().into(),
                    a.size_display().as_str().into(),
                    a.install_date.as_str().into(),
                    scope.as_str().into(),
                ];
                ModelRc::new(VecModel::from(cells))
            })
            .collect();
        ModelRc::new(VecModel::from(rows))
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

fn cmp_ci(a: &str, b: &str) -> Ordering {
    a.to_lowercase().cmp(&b.to_lowercase())
}

/// 把 State 推送到 UI。
fn refresh_view(ui: &AppWindow, state: &State) {
    ui.set_rows(state.rows_model());
    ui.set_current_row(-1);
    ui.set_status_text(state.status().into());
}

/// 在后台线程扫描注册表，完成后回到 UI 线程更新——窗口先出来，数据随后填充。
fn start_scan(ui: &AppWindow) {
    ui.set_busy(true);
    ui.set_status_text("正在读取已安装程序…".into());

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
            });
            ui.set_busy(false);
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

    // 搜索：每次输入都在内存里过滤，几千条也是微秒级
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

    // 卸载
    let weak = ui.as_weak();
    ui.on_uninstall_clicked(move |row| {
        let ui = weak.unwrap();
        let msg = with_state(|st| {
            let app = usize::try_from(row)
                .ok()
                .and_then(|r| st.visible.get(r))
                .map(|&i| &st.apps[i])?;
            Some(match uninstall::launch_uninstaller(app) {
                Ok(()) => format!("已启动「{}」的卸载程序，完成后请点击「刷新」", app.name),
                Err(e) => e,
            })
        });
        if let Some(msg) = msg {
            ui.set_status_text(msg.into());
        }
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
