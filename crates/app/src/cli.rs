//! 命令行模式（CLI）：基于 `clap` derive 复用核心扫描、搜索、安全卸载、隔离区与报告导出能力。
//!
//! 入口分发规则：
//! 1. `--elevated-worker` 由 `worker.rs` 最优先拦截处理（在 `clap` 解析之前）；
//! 2. 无参数启动时返回 `None`，继续初始化 Slint 桌面主窗口；
//! 3. 携带任意子命令或全局参数时通过 [`ConsoleAttachGuard`] 附着父控制台并在退出前释放，严格映射退出码：
//!    - `0`: 成功
//!    - `1`: 一般错误（系统调用/执行失败、未找到目标、安全策略阻止或部分失败）
//!    - `2`: 参数或命令用法错误（含匹配到多个候选软件）
//!    - `3`: 需要重启（例如 MSI 返回 `3010`/`1641`）
//!    - `4`: 用户取消（交互拒绝确认或非交互终端缺少 `--yes`）
//!    - `5`: 权限不足（提权被拒绝或访问被系统拒绝）

use std::collections::HashSet;
use std::ffi::OsString;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::Serialize;
use uninstaller_core::ipc::{ElevatedClient, IpcError};
use uninstaller_core::leftovers::{ScanContext, scan_leftovers};
use uninstaller_core::logger::{LogEntry, LogOutcome, LogStep, global_logger};
use uninstaller_core::model::{AppCategory, AppFlags, InstalledApp, Scope, SourceKind};
use uninstaller_core::quarantine::{
    CleanupOptions, CleanupPlan, ConflictPolicy, DeleteMode, QuarantineError, RestoreOptions,
    default_quarantine_root, execute_cleanup, format_bytes_human, list_transactions_in, purge_in,
    restore_all_in, restore_items_in, total_quarantine_size_in,
};
use uninstaller_core::report::{
    ExportFormat, JsonAppItem, ReportEntry, ReportMetadata, build_json_report,
    build_report_entries_with_kinds, category_zh_label, collect_report_icons,
    collect_report_installer_kinds, export_csv, write_report_to_file,
};
use uninstaller_core::safety::{
    EvaluatedLeftovers, SafetyContext, SafetyGroup, evaluate_leftovers,
};
use uninstaller_core::search::SearchIndex;
use uninstaller_core::settings::AppSettings;
use uninstaller_core::sources::{SourceError, scan_primary_sources, uninstall_uwp_package};
use uninstaller_core::uninstall::queue::{MSI_EXIT_REBOOT_INITIATED, MSI_EXIT_REBOOT_REQUIRED};
use uninstaller_core::uninstall::{
    CommandSpec, RunOptions, UninstallError, detect, run_and_wait_tree, silent_command,
};
use uninstaller_core::unlock::{find_lockers, shutdown_lockers};
use uninstaller_core::workflow::{
    UninstallPreflight, UninstallerStepDisposition, assess_uninstaller_completion,
    prepare_uninstall,
};
use windows::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows::Win32::System::Console::{
    ATTACH_PARENT_PROCESS, AttachConsole, FreeConsole, GetStdHandle, STD_ERROR_HANDLE,
    STD_OUTPUT_HANDLE, SetStdHandle,
};

/// 退出码：执行成功。
pub const EXIT_OK: i32 = 0;
/// 退出码：一般或系统错误（含未找到目标、安全策略阻止或部分失败）。
pub const EXIT_GENERAL_ERROR: i32 = 1;
/// 退出码：参数或命令用法错误（含匹配到多个候选软件）。
pub const EXIT_INVALID_ARGS: i32 = 2;
/// 退出码：卸载完成但需要重启以完成清理（如 MSI 3010 / 1641）。
pub const EXIT_REBOOT_REQUIRED: i32 = 3;
/// 退出码：用户取消或非交互终端缺少 `--yes` 确认。
pub const EXIT_CANCELLED: i32 = 4;
/// 退出码：权限不足或 UAC 提权被拒绝。
pub const EXIT_PERMISSION_DENIED: i32 = 5;

const EXIT_CODES_HELP: &str = "\
退出码约定:
  0  成功
  1  一般错误（系统/执行错误、未找到目标、安全策略阻止或部分失败）
  2  参数错误或匹配到多个候选软件（请指定精确标识）
  3  需要重启（例如卸载程序返回 3010/1641 需要重启生效）
  4  用户取消（交互拒绝确认或非交互终端未传 --yes）
  5  权限不足（提权被拒绝或系统访问被拒绝）";

/// Fast Uninstaller 命令行接口（无参数启动时打开图形界面）。
#[derive(Debug, Parser)]
#[command(
    name = "uninstaller",
    version,
    about = "Fast Uninstaller — 高速安全 Windows 卸载与清理工具（无参数启动时打开 GUI）",
    after_help = EXIT_CODES_HELP
)]
pub struct Cli {
    /// 子命令。
    #[command(subcommand)]
    pub command: Commands,
}

/// CLI 支持的全部子命令。
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// 列出已安装软件（支持按分类/来源/数量上限筛选以及 JSON/CSV 输出）。
    List(ListArgs),
    /// 基于多音字拼音与模糊匹配搜索已安装软件。
    Search(SearchArgs),
    /// 查看指定软件的完整安装与卸载详情（别名：inspect）。
    #[command(visible_alias = "inspect")]
    Info(InfoArgs),
    /// 只读扫描并安全评估指定软件的关联残留项。
    Leftovers(LeftoversArgs),
    /// 卸载指定软件（支持静默、深度残留清理、演练预览与个人数据保护；别名：uninstall）。
    #[command(visible_alias = "uninstall")]
    Remove(RemoveArgs),
    /// 管理自管事务隔离区与撤销中心（别名：quarantine）。
    #[command(visible_alias = "quarantine")]
    Undo(UndoArgs),
    /// 导出软件清单报告（支持 CSV / JSON / 单文件离线 HTML 报告）。
    Export(ExportArgs),
}

/// `list` 子命令参数。
#[derive(Debug, Args)]
pub struct ListArgs {
    /// 以结构稳定的 JSON 格式输出。
    #[arg(long, conflicts_with = "csv")]
    pub json: bool,
    /// 以带 UTF-8 BOM 的 CSV 格式输出。
    #[arg(long, conflicts_with = "json")]
    pub csv: bool,
    /// 按应用分类过滤。
    #[arg(long, value_enum)]
    pub category: Option<CliCategory>,
    /// 按数据来源过滤（如 registry / store / uwp / scoop / choco / winget / portable）。
    #[arg(long)]
    pub source: Option<String>,
    /// 限制最多输出的软件条目数量。
    #[arg(long)]
    pub limit: Option<usize>,
}

/// 分类筛选枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliCategory {
    /// 全部应用（常规应用）。
    Apps,
    /// 系统组件。
    System,
    /// 隐藏与更新。
    Hidden,
    /// 失效僵尸条目。
    Broken,
    /// Windows 商店（UWP / MSIX）。
    Store,
    /// 绿色便携软件。
    Portable,
}

impl CliCategory {
    /// 转换为核心 [`AppCategory`]。
    pub fn to_core(self) -> AppCategory {
        match self {
            CliCategory::Apps => AppCategory::Apps,
            CliCategory::System => AppCategory::SystemComponents,
            CliCategory::Hidden => AppCategory::HiddenAndUpdates,
            CliCategory::Broken => AppCategory::Broken,
            CliCategory::Store => AppCategory::Store,
            CliCategory::Portable => AppCategory::Portable,
        }
    }
}

/// `search` 子命令参数。
#[derive(Debug, Args)]
pub struct SearchArgs {
    /// 搜索关键词（支持名称、发布者、包 ID、exe 名与多音字拼音首字母/全拼）。
    pub query: String,
    /// 以 JSON 格式输出搜索命中结果。
    #[arg(long)]
    pub json: bool,
    /// 限制最多输出的命中条数。
    #[arg(long)]
    pub limit: Option<usize>,
}

/// `info` / `inspect` 子命令参数。
#[derive(Debug, Args)]
pub struct InfoArgs {
    /// 目标软件名称、注册表路径、`package_id` 或 `key_name`。
    pub target: String,
    /// 以 JSON 格式输出详情。
    #[arg(long)]
    pub json: bool,
}

/// `leftovers` 子命令参数。
#[derive(Debug, Args)]
pub struct LeftoversArgs {
    /// 目标软件名称、注册表路径、`package_id` 或 `key_name`。
    pub target: String,
    /// 以结构化 JSON 格式输出残留扫描与安全评估结果。
    #[arg(long)]
    pub json: bool,
}

/// `remove` / `uninstall` 子命令参数。
#[derive(Debug, Clone, Args)]
pub struct RemoveArgs {
    /// 目标软件名称、注册表路径、`package_id` 或 `key_name`。
    pub target: String,
    /// 尽量使用安装器指纹构造静默卸载命令。
    #[arg(long)]
    pub silent: bool,
    /// 卸载后执行全链路深度残留扫描与安全裁决（别名：--clean-leftovers）。
    #[arg(long, visible_alias = "clean-leftovers")]
    pub deep: bool,
    /// 保留个人数据与存档分组（默认行为，作为兼容别名保留）。
    #[arg(long, conflicts_with = "include_user_data")]
    pub keep_user_data: bool,
    /// 显式将「个人数据 / 存档 / 用户配置」分组也纳入深度清理（高风险，默认关闭）。
    #[arg(long, conflicts_with = "keep_user_data")]
    pub include_user_data: bool,
    /// 演练模式：只打印拟执行的全部动作，绝不写入磁盘或运行卸载程序。
    #[arg(long)]
    pub dry_run: bool,
    /// 显式确认执行真实卸载（非交互终端无此参数将拒绝执行；深度清理仅自动勾选高置信程序残留，除非显式指定 --include-user-data）。
    #[arg(long, short = 'y')]
    pub yes: bool,
    /// 以机器可读 JSON 格式输出结果或错误。
    #[arg(long)]
    pub json: bool,
}

/// `undo` / `quarantine` 子命令入口参数。
#[derive(Debug, Args)]
pub struct UndoArgs {
    /// 隔离区子操作。
    #[command(subcommand)]
    pub action: UndoSubcommand,
}

/// `undo` / `quarantine` 子命令操作列表。
#[derive(Debug, Subcommand)]
pub enum UndoSubcommand {
    /// 列出历史卸载清理事务。
    List {
        /// 以 JSON 格式输出事务列表。
        #[arg(long)]
        json: bool,
    },
    /// 从事务隔离区还原整单或指定条目。
    Restore {
        /// 目标事务 ID（例如 `20261204_030512_WeChat_a8f3c1`）。
        tx_id: String,
        /// 仅还原指定条目 ID（逗号分隔，不传则整单还原）。
        #[arg(long, value_delimiter = ',')]
        items: Vec<String>,
        /// 目标原位置已重新创建时直接覆盖。
        #[arg(long)]
        overwrite: bool,
        /// 以 JSON 格式输出还原结果。
        #[arg(long)]
        json: bool,
    },
    /// 彻底删除指定隔离事务记录并释放磁盘空间。
    Purge {
        /// 目标事务 ID。
        tx_id: String,
        /// 以 JSON 格式输出清理结果。
        #[arg(long)]
        json: bool,
    },
}

/// 导出报告格式枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CliExportFormat {
    /// UTF-8 BOM CSV 表格。
    Csv,
    /// 结构稳定的 JSON 报告。
    Json,
    /// 单文件离线 HTML 报告（内嵌 Base64 PNG 图标、暗/亮 CSS 与打印适配）。
    Html,
}

impl CliExportFormat {
    /// 转换为核心 [`ExportFormat`]。
    pub fn to_core(self) -> ExportFormat {
        match self {
            CliExportFormat::Csv => ExportFormat::Csv,
            CliExportFormat::Json => ExportFormat::Json,
            CliExportFormat::Html => ExportFormat::Html,
        }
    }
}

/// `export` 子命令参数。
#[derive(Debug, Args)]
pub struct ExportArgs {
    /// 导出格式（csv / json / html）。
    #[arg(long, value_enum)]
    pub format: CliExportFormat,
    /// 输出文件路径（支持 `-o`、`--output` 与 `--out`）。
    #[arg(short = 'o', long = "output", visible_alias = "out")]
    pub output: PathBuf,
    /// 可选按分类过滤后再导出。
    #[arg(long, value_enum)]
    pub category: Option<CliCategory>,
    /// 可选按来源过滤后再导出。
    #[arg(long)]
    pub source: Option<String>,
    /// 限制最多导出的条目数量。
    #[arg(long)]
    pub limit: Option<usize>,
}

/// 若命令行包含参数（排除 `--elevated-worker`），按 CLI 模式执行并返回退出码；
/// 若无任何参数启动则返回 `None` 以启动 GUI 主窗口。
pub fn maybe_run_from_args() -> Option<i32> {
    let args: Vec<OsString> = std::env::args_os().collect();
    maybe_run_from_args_list(&args)
}

/// 给定参数列表（含程序名 `args[0]`）判断并执行 CLI 模式，便于单测验证分发逻辑。
pub fn maybe_run_from_args_list(args: &[OsString]) -> Option<i32> {
    if args.len() <= 1 {
        return None;
    }
    if crate::drag_drop::parse_locate_arg(args.iter().skip(1).map(|a| a.to_string_lossy()))
        .is_some()
        || crate::unlock_ui::parse_unlock_args(args.iter().skip(1)).is_some()
        || crate::tray_monitor::is_tray_monitor_args(args.iter().skip(1))
    {
        return None;
    }

    let _console_guard = ConsoleAttachGuard::attach_if_needed();

    match Cli::try_parse_from(args) {
        Ok(cli) => {
            let mut stdout = io::stdout();
            let mut stderr = io::stderr();
            let stdin = io::stdin();
            let interactive = stdin.is_terminal();
            let mut stdin_lock = stdin.lock();
            Some(execute_cli(
                &cli,
                interactive,
                &mut stdin_lock,
                &mut stdout,
                &mut stderr,
            ))
        }
        Err(err) => {
            use clap::error::ErrorKind;
            let code = match err.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => EXIT_OK,
                _ => EXIT_INVALID_ARGS,
            };
            let _ = err.print();
            Some(code)
        }
    }
}

/// RAII 控制台附着守卫：在 `windows_subsystem = "windows"` 下必要时附着父控制台，
/// 并在退出 CLI 分发前刷新标准流并成对调用 `FreeConsole` 正确释放。
struct ConsoleAttachGuard {
    attached: bool,
}

impl ConsoleAttachGuard {
    fn attach_if_needed() -> Self {
        // SAFETY: `GetStdHandle`、`AttachConsole`、`SetStdHandle` 均为 Win32 控制台句柄 API，
        // 仅在句柄尚未重定向到有效管道/文件时附着父控制台，并保留原本已重定向的有效句柄。
        unsafe {
            let out_h = GetStdHandle(STD_OUTPUT_HANDLE).ok();
            let err_h = GetStdHandle(STD_ERROR_HANDLE).ok();
            let out_needs = handle_needs_attach(out_h);
            let err_needs = handle_needs_attach(err_h);
            if !out_needs && !err_needs {
                return Self { attached: false };
            }
            let attached = AttachConsole(ATTACH_PARENT_PROCESS).is_ok();
            if attached {
                if !out_needs && let Some(prev_out) = out_h {
                    let _ = SetStdHandle(STD_OUTPUT_HANDLE, prev_out);
                }
                if !err_needs && let Some(prev_err) = err_h {
                    let _ = SetStdHandle(STD_ERROR_HANDLE, prev_err);
                }
            }
            Self { attached }
        }
    }
}

impl Drop for ConsoleAttachGuard {
    fn drop(&mut self) {
        let _ = io::stdout().flush();
        let _ = io::stderr().flush();
        if self.attached {
            // SAFETY: 仅当本守卫成功调用过 `AttachConsole(ATTACH_PARENT_PROCESS)` 时才释放控制台附着。
            unsafe {
                let _ = FreeConsole();
            }
        }
    }
}

fn handle_needs_attach(handle: Option<HANDLE>) -> bool {
    match handle {
        Some(h) => h == INVALID_HANDLE_VALUE || h.0.is_null(),
        None => true,
    }
}

fn execute_cli<R: BufRead, W1: Write, W2: Write>(
    cli: &Cli,
    interactive: bool,
    reader: &mut R,
    out: &mut W1,
    err: &mut W2,
) -> i32 {
    match &cli.command {
        Commands::List(args) => cmd_list(args, out, err),
        Commands::Search(args) => cmd_search(args, out, err),
        Commands::Info(args) => cmd_info(args, out, err),
        Commands::Leftovers(args) => cmd_leftovers(args, out, err),
        Commands::Remove(args) => cmd_remove(args, interactive, reader, out, err),
        Commands::Undo(args) => {
            let client = ElevatedClient::new();
            cmd_undo(args, &default_quarantine_root(), Some(&client), out, err)
        }
        Commands::Export(args) => cmd_export(args, out, err),
    }
}

fn app_matches_source_filter(app: &InstalledApp, source_query: &str) -> bool {
    let q = source_query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return true;
    }
    let kind_match = match q.as_str() {
        "registry" | "win32" | "arp" | "注册表" => app.source_kind == SourceKind::Registry,
        "uwp" | "store" | "msix" | "商店" | "windows 商店" => {
            app.source_kind == SourceKind::Uwp
        }
        "scoop" => app.source_kind == SourceKind::Scoop,
        "chocolatey" | "choco" => app.source_kind == SourceKind::Chocolatey,
        "winget" => app.source_kind == SourceKind::Winget,
        "portable" | "便携" | "绿色便携" => matches!(
            app.source_kind,
            SourceKind::Portable | SourceKind::Scoop | SourceKind::Chocolatey
        ),
        _ => app.source_kind.label().to_ascii_lowercase().contains(&q),
    };
    if kind_match {
        return true;
    }
    app.source_badges
        .iter()
        .any(|b| b.trim().eq_ignore_ascii_case(&q) || b.to_ascii_lowercase().contains(&q))
}

fn filter_apps<'a>(
    apps: &'a [InstalledApp],
    category: Option<CliCategory>,
    source: Option<&str>,
) -> Vec<&'a InstalledApp> {
    apps.iter()
        .filter(|app| {
            if let Some(cat) = category
                && app.category() != cat.to_core()
            {
                return false;
            }
            if let Some(src) = source
                && !app_matches_source_filter(app, src)
            {
                return false;
            }
            true
        })
        .collect()
}

#[derive(Debug, Serialize)]
struct CliErrorJson {
    ok: bool,
    exit_code: i32,
    error: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    candidates: Vec<CliCandidateJson>,
}

#[derive(Debug, Serialize)]
struct CliCandidateJson {
    name: String,
    version: String,
    source: String,
    identifier: String,
}

fn emit_cli_error<W1: Write, W2: Write>(
    json: bool,
    code: i32,
    message: &str,
    out: &mut W1,
    err: &mut W2,
) -> i32 {
    if json {
        let payload = CliErrorJson {
            ok: false,
            exit_code: code,
            error: message.to_owned(),
            candidates: Vec::new(),
        };
        if let Ok(text) = serde_json::to_string_pretty(&payload) {
            let _ = writeln!(out, "{text}");
        }
    }
    let _ = writeln!(err, "{message}");
    code
}

fn emit_ambiguous_error<W1: Write, W2: Write>(
    json: bool,
    apps: &[InstalledApp],
    indices: &[usize],
    target: &str,
    out: &mut W1,
    err: &mut W2,
) -> i32 {
    if json {
        let candidates = indices
            .iter()
            .map(|&idx| {
                let app = &apps[idx];
                let source = app
                    .scope
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| app.source_kind.label().to_owned());
                let identifier = if !app.registry_path.trim().is_empty() {
                    app.registry_path.trim().to_owned()
                } else if !app.package_id.trim().is_empty() {
                    app.package_id.trim().to_owned()
                } else {
                    app.key_name.trim().to_owned()
                };
                CliCandidateJson {
                    name: app.display_name().to_owned(),
                    version: non_dash(&app.version).to_owned(),
                    source,
                    identifier,
                }
            })
            .collect();
        let payload = CliErrorJson {
            ok: false,
            exit_code: EXIT_INVALID_ARGS,
            error: format!(
                "匹配到多个与「{target}」相关的软件（共 {} 项）",
                indices.len()
            ),
            candidates,
        };
        if let Ok(text) = serde_json::to_string_pretty(&payload) {
            let _ = writeln!(out, "{text}");
        }
    }
    print_ambiguous_candidates(apps, indices, target, err);
    EXIT_INVALID_ARGS
}

fn cmd_list<W1: Write, W2: Write>(args: &ListArgs, out: &mut W1, err: &mut W2) -> i32 {
    let scan = scan_primary_sources();
    let filtered = filter_apps(&scan.apps, args.category, args.source.as_deref());
    let total_matched = filtered.len();
    let owned: Vec<InstalledApp> = match args.limit {
        Some(limit) => filtered.into_iter().take(limit).cloned().collect(),
        None => filtered.into_iter().cloned().collect(),
    };
    let kinds = collect_report_installer_kinds(&owned);
    let entries = build_report_entries_with_kinds(&owned, None, None, Some(&kinds));

    if args.json {
        let mut filter_parts = Vec::new();
        if let Some(c) = args.category {
            filter_parts.push(format!("分类={}", category_zh_label(c.to_core())));
        }
        if let Some(s) = args.source.as_deref().filter(|s| !s.trim().is_empty()) {
            filter_parts.push(format!("来源={}", s.trim()));
        }
        if let Some(limit) = args.limit {
            filter_parts.push(format!("限制={limit}"));
        }
        let meta = ReportMetadata {
            title: "Fast Uninstaller 软件列表".to_owned(),
            filter_summary: (!filter_parts.is_empty()).then(|| filter_parts.join(" · ")),
            ..Default::default()
        };
        let report = build_json_report(&entries, &meta);
        match serde_json::to_string_pretty(&report) {
            Ok(text) => {
                let _ = writeln!(out, "{text}");
                EXIT_OK
            }
            Err(e) => emit_cli_error(
                true,
                EXIT_GENERAL_ERROR,
                &format!("序列化 JSON 失败：{e}"),
                out,
                err,
            ),
        }
    } else if args.csv {
        let csv = export_csv(&entries);
        let _ = write!(out, "{csv}");
        EXIT_OK
    } else {
        print_apps_table(&owned, out);
        let _ = writeln!(
            out,
            "\n共输出 {} 项（命中 {} 项 / 扫描总计 {} 项，用时 {:.1} ms）",
            owned.len(),
            total_matched,
            scan.apps.len(),
            scan.elapsed.as_secs_f64() * 1000.0
        );
        EXIT_OK
    }
}

fn print_apps_table<W: Write>(apps: &[InstalledApp], out: &mut W) {
    let _ = writeln!(
        out,
        "{:<36} {:<16} {:<10} {:<14} {:<12} 标识/发布者",
        "名称", "版本", "大小", "来源", "安装日期"
    );
    let _ = writeln!(out, "{}", "-".repeat(104));
    for app in apps {
        let name = truncate_chars(app.display_name(), 34);
        let version = truncate_chars(non_dash(&app.version), 14);
        let size = {
            let s = app.size_display();
            if s.is_empty() { "-".to_owned() } else { s }
        };
        let source = format_app_source_short(app);
        let date = non_dash(&app.install_date).to_owned();
        let tail = if !app.package_id.trim().is_empty() {
            app.package_id.trim()
        } else if !app.publisher.trim().is_empty() {
            app.publisher.trim()
        } else {
            app.key_name.trim()
        };
        let _ = writeln!(
            out,
            "{:<36} {:<16} {:<10} {:<14} {:<12} {}",
            name,
            version,
            size,
            truncate_chars(&source, 12),
            date,
            truncate_chars(tail, 36)
        );
    }
}

#[derive(Debug, Serialize)]
struct SearchJsonResult {
    query: String,
    total_hits: usize,
    hits: Vec<SearchJsonHit>,
}

#[derive(Debug, Serialize)]
struct SearchJsonHit {
    score: u32,
    app: JsonAppItem,
}

fn cmd_search<W1: Write, W2: Write>(args: &SearchArgs, out: &mut W1, err: &mut W2) -> i32 {
    let query = args.query.trim();
    if query.is_empty() {
        return emit_cli_error(
            args.json,
            EXIT_INVALID_ARGS,
            "错误：搜索关键词不能为空",
            out,
            err,
        );
    }

    let scan = scan_primary_sources();
    let index = SearchIndex::new(&scan.apps);
    let mut hits = index.search_hits(query);
    let total_hits = hits.len();
    if let Some(limit) = args.limit {
        hits.truncate(limit);
    }

    if args.json {
        let matched_apps: Vec<InstalledApp> =
            hits.iter().map(|h| scan.apps[h.index].clone()).collect();
        let kinds = collect_report_installer_kinds(&matched_apps);
        let payload = SearchJsonResult {
            query: query.to_owned(),
            total_hits,
            hits: hits
                .iter()
                .zip(matched_apps.iter().zip(kinds.iter()))
                .map(|(h, (app, kind))| {
                    let entry = ReportEntry::from_app(app).with_installer_kind(*kind);
                    SearchJsonHit {
                        score: h.score,
                        app: JsonAppItem::from_entry(&entry),
                    }
                })
                .collect(),
        };
        match serde_json::to_string_pretty(&payload) {
            Ok(text) => {
                let _ = writeln!(out, "{text}");
                EXIT_OK
            }
            Err(e) => emit_cli_error(
                true,
                EXIT_GENERAL_ERROR,
                &format!("序列化搜索结果失败：{e}"),
                out,
                err,
            ),
        }
    } else {
        if hits.is_empty() {
            let _ = writeln!(out, "未找到匹配「{query}」的已安装软件。");
            return EXIT_OK;
        }
        let _ = writeln!(
            out,
            "{:<8} {:<34} {:<16} {:<12} 标识 / 注册表键",
            "匹配分", "名称", "版本", "来源"
        );
        let _ = writeln!(out, "{}", "-".repeat(100));
        for h in &hits {
            let app = &scan.apps[h.index];
            let id_col = if !app.package_id.trim().is_empty() {
                app.package_id.trim()
            } else {
                app.key_name.trim()
            };
            let _ = writeln!(
                out,
                "{:<8} {:<34} {:<16} {:<12} {}",
                h.score,
                truncate_chars(app.display_name(), 32),
                truncate_chars(non_dash(&app.version), 14),
                truncate_chars(&format_app_source_short(app), 10),
                truncate_chars(id_col, 36)
            );
        }
        let _ = writeln!(
            out,
            "\n共显示 {} 项（总命中 {} 项，检索词：「{query}」）",
            hits.len(),
            total_hits
        );
        EXIT_OK
    }
}

/// 目标软件解析结果（强制拦截多匹配，绝不猜测）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetMatch {
    /// 唯一命中对应 `apps` 下标。
    Unique(usize),
    /// 未找到任何匹配项。
    NotFound,
    /// 匹配到多个候选软件（返回下标列表）。
    Ambiguous(Vec<usize>),
}

/// 按给定名称、注册表路径、`package_id` 或 `key_name` 在软件列表中解析唯一目标；
/// 匹配到多个候选时返回 [`TargetMatch::Ambiguous`] 供调用方退出码 `2` 拦截。
pub fn resolve_target_app(apps: &[InstalledApp], target: &str) -> TargetMatch {
    let q = target.trim();
    if q.is_empty() {
        return TargetMatch::NotFound;
    }

    // 1) 强唯一字段精确匹配（registry_path / package_id / key_name），仅 1 项时直接定位
    let exact_registry: Vec<usize> = apps
        .iter()
        .enumerate()
        .filter(|(_, a)| {
            !a.registry_path.trim().is_empty() && a.registry_path.trim().eq_ignore_ascii_case(q)
        })
        .map(|(i, _)| i)
        .collect();
    if exact_registry.len() == 1 {
        return TargetMatch::Unique(exact_registry[0]);
    } else if exact_registry.len() > 1 {
        return TargetMatch::Ambiguous(exact_registry);
    }

    let exact_pkg: Vec<usize> = apps
        .iter()
        .enumerate()
        .filter(|(_, a)| {
            !a.package_id.trim().is_empty() && a.package_id.trim().eq_ignore_ascii_case(q)
        })
        .map(|(i, _)| i)
        .collect();
    if exact_pkg.len() == 1 {
        return TargetMatch::Unique(exact_pkg[0]);
    } else if exact_pkg.len() > 1 {
        return TargetMatch::Ambiguous(exact_pkg);
    }

    let exact_key: Vec<usize> = apps
        .iter()
        .enumerate()
        .filter(|(_, a)| !a.key_name.trim().is_empty() && a.key_name.trim().eq_ignore_ascii_case(q))
        .map(|(i, _)| i)
        .collect();
    if exact_key.len() == 1 {
        return TargetMatch::Unique(exact_key[0]);
    } else if exact_key.len() > 1 {
        return TargetMatch::Ambiguous(exact_key);
    }

    // 2) DisplayName 精确匹配（若同时存在 x86/x64 或 User/Machine 多实例，仍视为多匹配并拦截）
    let exact_name: Vec<usize> = apps
        .iter()
        .enumerate()
        .filter(|(_, a)| a.display_name().trim().eq_ignore_ascii_case(q))
        .map(|(i, _)| i)
        .collect();
    if exact_name.len() == 1 {
        return TargetMatch::Unique(exact_name[0]);
    } else if exact_name.len() > 1 {
        return TargetMatch::Ambiguous(exact_name);
    }

    // 3) 不区分大小写子串匹配（覆盖 name / key_name / package_id）
    let q_lc = q.to_lowercase();
    let substr_matches: Vec<usize> = apps
        .iter()
        .enumerate()
        .filter(|(_, a)| {
            a.display_name().to_lowercase().contains(&q_lc)
                || a.key_name.to_lowercase().contains(&q_lc)
                || a.package_id.to_lowercase().contains(&q_lc)
        })
        .map(|(i, _)| i)
        .collect();
    if substr_matches.len() == 1 {
        return TargetMatch::Unique(substr_matches[0]);
    } else if substr_matches.len() > 1 {
        return TargetMatch::Ambiguous(substr_matches);
    }

    // 4) 回退拼音与模糊搜索（仅当明确命中 1 条或给出全部高分候选时）
    let index = SearchIndex::new(apps);
    let hits = index.search_hits(q);
    match hits.len() {
        0 => TargetMatch::NotFound,
        1 => TargetMatch::Unique(hits[0].index),
        _ => TargetMatch::Ambiguous(hits.into_iter().map(|h| h.index).collect()),
    }
}

fn print_ambiguous_candidates<W: Write>(
    apps: &[InstalledApp],
    indices: &[usize],
    target: &str,
    err: &mut W,
) {
    let _ = writeln!(
        err,
        "匹配到多个与「{target}」相关的软件（共 {} 项），已中止以防误操作：",
        indices.len()
    );
    for (no, &idx) in indices.iter().enumerate() {
        let app = &apps[idx];
        let scope_str = app
            .scope
            .map(|s| s.to_string())
            .unwrap_or_else(|| app.source_kind.label().to_owned());
        let id_hint = if !app.registry_path.trim().is_empty() {
            app.registry_path.trim()
        } else if !app.package_id.trim().is_empty() {
            app.package_id.trim()
        } else {
            app.key_name.trim()
        };
        let _ = writeln!(
            err,
            "  [{}] {} | 版本: {} | 来源: {} | 精确标识: {}",
            no + 1,
            app.display_name(),
            non_dash(&app.version),
            scope_str,
            id_hint
        );
    }
    let _ = writeln!(
        err,
        "请使用完整软件名称、包 ID（package_id）或注册表路径精确指定单一软件。"
    );
}

#[derive(Debug, Serialize)]
struct InfoJsonOutput {
    app: JsonAppItem,
    installer_kind: String,
    silent_command_preview: String,
    modify_path: String,
    install_source: String,
    url_info_about: String,
    help_link: String,
    comments: String,
    flags: Vec<String>,
}

fn cmd_info<W1: Write, W2: Write>(args: &InfoArgs, out: &mut W1, err: &mut W2) -> i32 {
    let scan = scan_primary_sources();
    match resolve_target_app(&scan.apps, &args.target) {
        TargetMatch::Unique(idx) => {
            let app = &scan.apps[idx];
            let kind = detect(app);
            let silent_preview = silent_command(app, kind)
                .map(|s| s.format_command_line())
                .unwrap_or_default();
            let flags = collect_flag_names(app.flags);

            if args.json {
                let entry = ReportEntry::from_app(app).with_installer_kind(kind);
                let payload = InfoJsonOutput {
                    app: JsonAppItem::from_entry(&entry),
                    installer_kind: kind.label().to_owned(),
                    silent_command_preview: silent_preview,
                    modify_path: app.modify_path.clone(),
                    install_source: app.install_source.clone(),
                    url_info_about: app.url_info_about.clone(),
                    help_link: app.help_link.clone(),
                    comments: app.comments.clone(),
                    flags,
                };
                match serde_json::to_string_pretty(&payload) {
                    Ok(text) => {
                        let _ = writeln!(out, "{text}");
                        EXIT_OK
                    }
                    Err(e) => emit_cli_error(
                        true,
                        EXIT_GENERAL_ERROR,
                        &format!("序列化软件详情失败：{e}"),
                        out,
                        err,
                    ),
                }
            } else {
                print_app_detail_text(app, kind.label(), &silent_preview, &flags, out);
                EXIT_OK
            }
        }
        TargetMatch::NotFound => emit_cli_error(
            args.json,
            EXIT_GENERAL_ERROR,
            &format!("未找到匹配「{}」的已安装软件。", args.target),
            out,
            err,
        ),
        TargetMatch::Ambiguous(indices) => {
            emit_ambiguous_error(args.json, &scan.apps, &indices, &args.target, out, err)
        }
    }
}

/// 抽象 `leftovers` 只读扫描后端（供生产 CLI 与单测隔离复用）。
pub trait LeftoversBackend {
    /// 对目标软件执行只读残留扫描与安全裁决。
    fn scan_and_evaluate(
        &self,
        app: &InstalledApp,
        all_apps: &[InstalledApp],
    ) -> Result<EvaluatedLeftovers, String>;
}

struct RealLeftoversBackend;

impl LeftoversBackend for RealLeftoversBackend {
    fn scan_and_evaluate(
        &self,
        app: &InstalledApp,
        all_apps: &[InstalledApp],
    ) -> Result<EvaluatedLeftovers, String> {
        let scan_ctx =
            ScanContext::capture_current(all_apps.to_vec()).map_err(|e| e.to_string())?;
        let report = scan_leftovers(app, &scan_ctx);
        let safety_ctx = SafetyContext::from_scan_context(app, &scan_ctx);
        Ok(evaluate_leftovers(report.items, &safety_ctx))
    }
}

#[derive(Debug, Serialize)]
struct LeftoversJsonOutput {
    ok: bool,
    app: JsonAppItem,
    total_items: usize,
    summary: LeftoversSummaryJson,
    items: Vec<LeftoverItemJson>,
}

#[derive(Debug, Serialize)]
struct LeftoversSummaryJson {
    high_program_residue: usize,
    personal_data: usize,
    medium_suspected: usize,
    low_confidence: usize,
    blocked: usize,
}

#[derive(Debug, Serialize)]
struct LeftoverItemJson {
    id: String,
    kind: String,
    location: String,
    size_bytes: u64,
    confidence: String,
    data_nature: String,
    safety_group: String,
    allowed: bool,
    default_checked: bool,
    block_reason: String,
}

fn cmd_leftovers<W1: Write, W2: Write>(args: &LeftoversArgs, out: &mut W1, err: &mut W2) -> i32 {
    let scan = scan_primary_sources();
    let backend = RealLeftoversBackend;
    execute_leftovers_with(&scan.apps, args, &backend, out, err)
}

/// 依赖注入友好的 `leftovers` 只读残留扫描逻辑。
pub fn execute_leftovers_with<B: LeftoversBackend, W1: Write, W2: Write>(
    apps: &[InstalledApp],
    args: &LeftoversArgs,
    backend: &B,
    out: &mut W1,
    err: &mut W2,
) -> i32 {
    let idx = match resolve_target_app(apps, &args.target) {
        TargetMatch::Unique(i) => i,
        TargetMatch::NotFound => {
            return emit_cli_error(
                args.json,
                EXIT_GENERAL_ERROR,
                &format!("未找到匹配「{}」的已安装软件。", args.target),
                out,
                err,
            );
        }
        TargetMatch::Ambiguous(indices) => {
            return emit_ambiguous_error(args.json, apps, &indices, &args.target, out, err);
        }
    };

    let app = &apps[idx];
    let evaluated = match backend.scan_and_evaluate(app, apps) {
        Ok(ev) => ev,
        Err(e) => {
            return emit_cli_error(
                args.json,
                EXIT_GENERAL_ERROR,
                &format!("扫描残留失败：{e}"),
                out,
                err,
            );
        }
    };

    if args.json {
        let entry = ReportEntry::from_app(app);
        let payload = LeftoversJsonOutput {
            ok: true,
            app: JsonAppItem::from_entry(&entry),
            total_items: evaluated.items.len(),
            summary: LeftoversSummaryJson {
                high_program_residue: evaluated.high_program_residue.len(),
                personal_data: evaluated.personal_data.len(),
                medium_suspected: evaluated.medium_suspected.len(),
                low_confidence: evaluated.low_confidence.len(),
                blocked: evaluated.blocked.len(),
            },
            items: evaluated
                .items
                .iter()
                .map(|item_eval| LeftoverItemJson {
                    id: item_eval.item.id.clone(),
                    kind: item_eval.item.kind.label().to_owned(),
                    location: item_eval.item.location.display_path(),
                    size_bytes: item_eval.item.size_bytes,
                    confidence: format!("{:?}", item_eval.item.confidence),
                    data_nature: format!("{:?}", item_eval.item.data_nature),
                    safety_group: item_eval.group.label().to_owned(),
                    allowed: item_eval.verdict.allowed,
                    default_checked: item_eval.verdict.default_checked,
                    block_reason: if item_eval.verdict.allowed {
                        String::new()
                    } else {
                        item_eval.verdict.reasons.join("; ")
                    },
                })
                .collect(),
        };
        match serde_json::to_string_pretty(&payload) {
            Ok(text) => {
                let _ = writeln!(out, "{text}");
                EXIT_OK
            }
            Err(e) => emit_cli_error(
                true,
                EXIT_GENERAL_ERROR,
                &format!("序列化残留结果失败：{e}"),
                out,
                err,
            ),
        }
    } else {
        let _ = writeln!(out, "目标软件（只读残留评估）: {}", app.display_name());
        print_leftover_summary(&evaluated, false, out);
        let selected_set: HashSet<String> = select_leftovers_for_cli(&evaluated, false)
            .into_iter()
            .collect();
        print_leftover_items(&evaluated, &selected_set, out);
        EXIT_OK
    }
}

fn collect_flag_names(flags: AppFlags) -> Vec<String> {
    let mut out = Vec::new();
    if flags.contains(AppFlags::SYSTEM_COMPONENT) {
        out.push("SYSTEM_COMPONENT".to_owned());
    }
    if flags.contains(AppFlags::UPDATE_OR_HOTFIX) {
        out.push("UPDATE_OR_HOTFIX".to_owned());
    }
    if flags.contains(AppFlags::WINDOWS_INSTALLER) {
        out.push("WINDOWS_INSTALLER".to_owned());
    }
    if flags.contains(AppFlags::NO_REMOVE) {
        out.push("NO_REMOVE".to_owned());
    }
    if flags.contains(AppFlags::NO_MODIFY) {
        out.push("NO_MODIFY".to_owned());
    }
    if flags.contains(AppFlags::NO_REPAIR) {
        out.push("NO_REPAIR".to_owned());
    }
    if flags.contains(AppFlags::BROKEN_UNINSTALLER) {
        out.push("BROKEN_UNINSTALLER".to_owned());
    }
    if flags.contains(AppFlags::NO_DISPLAY_NAME) {
        out.push("NO_DISPLAY_NAME".to_owned());
    }
    out
}

fn print_app_detail_text<W: Write>(
    app: &InstalledApp,
    installer_label: &str,
    silent_preview: &str,
    flags: &[String],
    out: &mut W,
) {
    let scope_text = app
        .scope
        .map(|s| s.to_string())
        .unwrap_or_else(|| "-".to_owned());
    let size_text = {
        let s = app.size_display();
        if s.is_empty() { "-".to_owned() } else { s }
    };
    let date_text = if app.install_date.trim().is_empty() {
        "-".to_owned()
    } else if app.install_date_inferred {
        format!("{} (注册表写入时间推断)", app.install_date)
    } else {
        app.install_date.clone()
    };

    let _ = writeln!(out, "软件详情: {}", app.display_name());
    let _ = writeln!(out, "{}", "=".repeat(64));
    let _ = writeln!(out, "  名称:         {}", app.display_name());
    let _ = writeln!(out, "  键名:         {}", non_dash(&app.key_name));
    let _ = writeln!(out, "  发布者:       {}", non_dash(&app.publisher));
    let _ = writeln!(out, "  版本:         {}", non_dash(&app.version));
    let _ = writeln!(out, "  分类:         {}", category_zh_label(app.category()));
    let _ = writeln!(out, "  来源:         {}", format_app_source_short(app));
    let _ = writeln!(out, "  作用域:       {scope_text}");
    let _ = writeln!(out, "  估算大小:     {size_text}");
    let _ = writeln!(out, "  安装日期:     {date_text}");
    let _ = writeln!(out, "  最近使用:     {}", non_dash(&app.last_used_date));
    let _ = writeln!(out, "  安装器指纹:   {installer_label}");
    let _ = writeln!(out, "  数字签名:     {}", app.signature_status.label());
    if !app.signature_signer.trim().is_empty() {
        let _ = writeln!(out, "  签署者:       {}", app.signature_signer);
    }
    let _ = writeln!(out, "  包 ID:        {}", non_dash(&app.package_id));
    let _ = writeln!(out, "  安装目录:     {}", non_dash(&app.install_location));
    let _ = writeln!(out, "  注册表路径:   {}", non_dash(&app.registry_path));
    let _ = writeln!(out, "  卸载命令:     {}", non_dash(&app.uninstall_string));
    let _ = writeln!(
        out,
        "  静默卸载命令: {}",
        if !silent_preview.is_empty() {
            silent_preview
        } else {
            non_dash(&app.quiet_uninstall_string)
        }
    );
    let _ = writeln!(out, "  修改命令:     {}", non_dash(&app.modify_path));
    let _ = writeln!(out, "  安装源:       {}", non_dash(&app.install_source));
    let _ = writeln!(out, "  官网链接:     {}", non_dash(&app.url_info_about));
    let _ = writeln!(out, "  帮助链接:     {}", non_dash(&app.help_link));
    let _ = writeln!(out, "  备注:         {}", non_dash(&app.comments));
    let _ = writeln!(
        out,
        "  属性标志:     {}",
        if flags.is_empty() {
            "-".to_owned()
        } else {
            flags.join(" | ")
        }
    );
}

/// 根据 CLI `--include-user-data` 开关严格筛选本次允许清理的残留条目 ID：
/// - 默认（或传 `--keep-user-data`）只勾选 `verdict.allowed && verdict.default_checked` 的高置信程序残留；
/// - 只有显式指定 `include_user_data == true` 时，才额外纳入 [`SafetyGroup::PersonalData`] 中 `verdict.allowed` 的条目。
pub fn select_leftovers_for_cli(
    evaluated: &EvaluatedLeftovers,
    include_user_data: bool,
) -> Vec<String> {
    evaluated
        .items
        .iter()
        .filter(|entry| {
            if !entry.verdict.allowed {
                return false;
            }
            if entry.verdict.default_checked {
                return true;
            }
            include_user_data && entry.group == SafetyGroup::PersonalData
        })
        .map(|entry| entry.item.id.clone())
        .collect()
}

/// 抽象 `remove` 执行后端（真实系统后端与单测隔离后端共用同一编排与安全策略）。
pub trait RemoveBackend {
    /// 构建卸载命令规格与预检路径，或者判定为 UWP / Broken / Blocked。
    fn prepare(&self, app: &InstalledApp) -> UninstallPreflight;
    /// 按安装器指纹生成静默命令规格（可选）。
    fn build_silent_spec(&self, app: &InstalledApp) -> Option<CommandSpec>;
    /// 扫描当前占用进程。
    fn detect_lockers(&self, paths: &[PathBuf]) -> Vec<String>;
    /// 尝试关闭占用进程（仅非系统关键进程）。
    fn close_lockers(&self, paths: &[PathBuf]) -> Result<(), String>;
    /// 运行标准卸载命令并判定退出码与完成度（返回 `(exit_code, needs_reboot, incomplete_summary)`）。
    fn run_standard_uninstaller(
        &self,
        app: &InstalledApp,
        spec: &CommandSpec,
    ) -> Result<(u32, bool, Option<String>), i32>;
    /// 运行 UWP 卸载。
    fn run_uwp_uninstall(&self, package_full_name: &str) -> Result<String, i32>;
    /// 扫描并安全评估残留（只读，不修改磁盘）。
    fn scan_and_evaluate(
        &self,
        app: &InstalledApp,
        all_apps: &[InstalledApp],
    ) -> Result<EvaluatedLeftovers, String>;
    /// 执行经过安全引擎授权的清理事务。
    fn execute_cleanup_ids(
        &self,
        app: &InstalledApp,
        evaluated: &EvaluatedLeftovers,
        selected_ids: &[String],
        retention_policy: uninstaller_core::quarantine::RetentionPolicy,
    ) -> Result<(usize, usize, u64, String), i32>;
}

struct RealRemoveBackend {
    client: ElevatedClient,
    silent: bool,
}

impl RemoveBackend for RealRemoveBackend {
    fn prepare(&self, app: &InstalledApp) -> UninstallPreflight {
        prepare_uninstall(app, None)
    }

    fn build_silent_spec(&self, app: &InstalledApp) -> Option<CommandSpec> {
        let kind = detect(app);
        silent_command(app, kind)
    }

    fn detect_lockers(&self, paths: &[PathBuf]) -> Vec<String> {
        if paths.is_empty() {
            return Vec::new();
        }
        find_lockers(paths)
            .unwrap_or_default()
            .into_iter()
            .map(|l| {
                let crit = if l.is_critical_system {
                    " [系统关键进程-禁止关闭]"
                } else {
                    ""
                };
                format!("{} (PID {}){crit}", l.name, l.pid)
            })
            .collect()
    }

    fn close_lockers(&self, paths: &[PathBuf]) -> Result<(), String> {
        let lockers = find_lockers(paths).map_err(|e| e.to_string())?;
        let non_critical: Vec<_> = lockers
            .into_iter()
            .filter(|l| !l.is_critical_system)
            .collect();
        if non_critical.is_empty() {
            return Ok(());
        }
        shutdown_lockers(paths, &non_critical, false)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    fn run_standard_uninstaller(
        &self,
        app: &InstalledApp,
        spec: &CommandSpec,
    ) -> Result<(u32, bool, Option<String>), i32> {
        let opts = RunOptions::default();
        let outcome = match run_and_wait_tree(spec, &opts, Some(&self.client)) {
            Ok(out) => out,
            Err(UninstallError::ElevationRequired)
            | Err(UninstallError::Ipc(IpcError::ElevationCancelled)) => {
                return Err(EXIT_PERMISSION_DENIED);
            }
            Err(UninstallError::Win32 { code, .. })
            | Err(UninstallError::Ipc(IpcError::Win32 { code, .. }))
            | Err(UninstallError::Ipc(IpcError::RemoteError { code, .. }))
                if code == 5 || code == 740 =>
            {
                return Err(EXIT_PERMISSION_DENIED);
            }
            Err(_) => return Err(EXIT_GENERAL_ERROR),
        };

        let assessment = assess_uninstaller_completion(app, Some(spec), &outcome, None);
        let needs_reboot = outcome.root_exit_code == MSI_EXIT_REBOOT_REQUIRED
            || outcome.root_exit_code == MSI_EXIT_REBOOT_INITIATED;
        let incomplete_msg =
            if assessment.disposition == UninstallerStepDisposition::NeedsIncompleteConfirmation {
                Some(assessment.summary_text)
            } else {
                None
            };

        if outcome.root_exit_code != 0 && !needs_reboot {
            if self.silent {
                return Err(EXIT_GENERAL_ERROR);
            }
            if incomplete_msg.is_some() {
                return Err(EXIT_GENERAL_ERROR);
            }
        }

        Ok((outcome.root_exit_code, needs_reboot, incomplete_msg))
    }

    fn run_uwp_uninstall(&self, package_full_name: &str) -> Result<String, i32> {
        uninstall_uwp_package(package_full_name, false)
            .map(|r| r.message)
            .map_err(|err| match err {
                SourceError::UwpRemoveFailed { code, .. }
                    if code == 0x8007_0005 || (code & 0xFFFF) == 5 =>
                {
                    EXIT_PERMISSION_DENIED
                }
                _ => EXIT_GENERAL_ERROR,
            })
    }

    fn scan_and_evaluate(
        &self,
        app: &InstalledApp,
        all_apps: &[InstalledApp],
    ) -> Result<EvaluatedLeftovers, String> {
        let scan_ctx =
            ScanContext::capture_current(all_apps.to_vec()).map_err(|e| e.to_string())?;
        let report = scan_leftovers(app, &scan_ctx);
        let safety_ctx = SafetyContext::from_scan_context(app, &scan_ctx);
        Ok(evaluate_leftovers(report.items, &safety_ctx))
    }

    fn execute_cleanup_ids(
        &self,
        app: &InstalledApp,
        evaluated: &EvaluatedLeftovers,
        selected_ids: &[String],
        retention_policy: uninstaller_core::quarantine::RetentionPolicy,
    ) -> Result<(usize, usize, u64, String), i32> {
        let approved = evaluated
            .approve_by_ids(selected_ids)
            .map_err(|_| EXIT_GENERAL_ERROR)?;
        let plan = CleanupPlan::from_approved(app.clone(), approved);
        let opts = CleanupOptions {
            delete_mode: DeleteMode::Quarantine,
            retention_policy: Some(retention_policy),
            ..Default::default()
        };
        let rep = match execute_cleanup(plan, &opts, Some(&self.client)) {
            Ok(r) => r,
            Err(QuarantineError::ElevationRequired(_))
            | Err(QuarantineError::ElevationCancelled)
            | Err(QuarantineError::AccessDenied { .. }) => {
                return Err(EXIT_PERMISSION_DENIED);
            }
            Err(_) => return Err(EXIT_GENERAL_ERROR),
        };
        global_logger().log_best_effort(&LogEntry {
            app_name: app.display_name(),
            step: LogStep::QuarantineCleanup,
            outcome: if rep.failed_count > 0 {
                LogOutcome::Warning
            } else {
                LogOutcome::Success
            },
            tx_id: Some(&rep.manifest.tx_id),
            detail: &format!(
                "CLI 残留清理：成功 {} 项，失败 {} 项，释放 {}",
                rep.succeeded_count,
                rep.failed_count,
                format_bytes_human(rep.manifest.total_bytes_freed)
            ),
        });
        Ok((
            rep.succeeded_count,
            rep.failed_count,
            rep.manifest.total_bytes_freed,
            rep.manifest.tx_id,
        ))
    }
}

#[derive(Debug, Serialize)]
struct RemoveJsonOutput {
    ok: bool,
    exit_code: i32,
    dry_run: bool,
    app: JsonAppItem,
    installer_kind: String,
    command_preview: String,
    include_user_data: bool,
    needs_reboot: bool,
    tx_id: String,
    cleanup_succeeded: usize,
    cleanup_failed: usize,
    freed_bytes: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    planned_leftovers: Vec<RemovePlannedLeftoverJson>,
}

#[derive(Debug, Serialize)]
struct RemovePlannedLeftoverJson {
    id: String,
    action: String,
    group: String,
    kind: String,
    location: String,
}

fn cmd_remove<R: BufRead, W1: Write, W2: Write>(
    args: &RemoveArgs,
    interactive: bool,
    reader: &mut R,
    out: &mut W1,
    err: &mut W2,
) -> i32 {
    let scan = scan_primary_sources();
    let settings = AppSettings::load_default();
    let backend = RealRemoveBackend {
        client: ElevatedClient::new(),
        silent: args.silent,
    };
    execute_remove_with(
        &scan.apps,
        args,
        &backend,
        settings.retention_policy(),
        interactive,
        reader,
        out,
        err,
    )
}

/// 依赖注入友好的 `remove` / `uninstall` 主逻辑（供生产 CLI 与纯隔离单测共享）。
#[allow(clippy::too_many_arguments)]
pub fn execute_remove_with<B: RemoveBackend, R: BufRead, W1: Write, W2: Write>(
    apps: &[InstalledApp],
    args: &RemoveArgs,
    backend: &B,
    retention_policy: uninstaller_core::quarantine::RetentionPolicy,
    interactive: bool,
    reader: &mut R,
    out: &mut W1,
    err: &mut W2,
) -> i32 {
    let idx = match resolve_target_app(apps, &args.target) {
        TargetMatch::Unique(i) => i,
        TargetMatch::NotFound => {
            return emit_cli_error(
                args.json,
                EXIT_GENERAL_ERROR,
                &format!("未找到匹配「{}」的已安装软件。", args.target),
                out,
                err,
            );
        }
        TargetMatch::Ambiguous(indices) => {
            return emit_ambiguous_error(args.json, apps, &indices, &args.target, out, err);
        }
    };

    let app = &apps[idx];
    let app_name = app.display_name();
    let kind = detect(app);
    let preflight = backend.prepare(app);

    if let UninstallPreflight::Blocked { reason } = &preflight {
        return emit_cli_error(
            args.json,
            EXIT_GENERAL_ERROR,
            &format!("安全策略已阻止卸载「{app_name}」：{reason}"),
            out,
            err,
        );
    }

    let silent_spec = if args.silent {
        backend.build_silent_spec(app)
    } else {
        None
    };

    if args.dry_run {
        return run_remove_dry_run(
            app,
            apps,
            &preflight,
            silent_spec.as_ref(),
            kind,
            args,
            backend,
            out,
            err,
        );
    }

    if let UninstallPreflight::Standard { .. } = &preflight
        && args.silent
        && silent_spec.is_none()
    {
        return emit_cli_error(
            args.json,
            EXIT_GENERAL_ERROR,
            &format!(
                "「{app_name}」为 {} 安装器且未提供静默卸载参数，安全策略禁止盲传 /S。",
                kind.label()
            ),
            out,
            err,
        );
    }

    if !args.yes {
        if !interactive {
            return emit_cli_error(
                args.json,
                EXIT_CANCELLED,
                &format!(
                    "拒绝在非交互终端下无 `--yes` 执行真实卸载「{app_name}」（可先使用 `--dry-run` 演练）。"
                ),
                out,
                err,
            );
        }
        let _ = writeln!(out, "即将卸载软件: {app_name}");
        let _ = writeln!(out, "  版本:     {}", non_dash(&app.version));
        let _ = writeln!(out, "  安装目录: {}", non_dash(&app.install_location));
        let _ = writeln!(out, "  注册表键: {}", non_dash(&app.registry_path));
        if !confirm_prompt(reader, out, "确认继续卸载该软件？[y/N]: ") {
            return emit_cli_error(args.json, EXIT_CANCELLED, "用户取消卸载操作。", out, err);
        }
    }

    let mut needs_reboot = false;
    let command_preview = match preflight {
        UninstallPreflight::Blocked { reason } => {
            return emit_cli_error(
                args.json,
                EXIT_GENERAL_ERROR,
                &format!("安全策略已阻止卸载「{app_name}」：{reason}"),
                out,
                err,
            );
        }
        UninstallPreflight::Uwp { package_full_name } => {
            let preview = format!("RemovePackageAsync({package_full_name})");
            if !args.json {
                let _ = writeln!(out, "正在移除 UWP 应用包 {package_full_name}…");
            }
            match backend.run_uwp_uninstall(&package_full_name) {
                Ok(msg) => {
                    if !args.json {
                        let _ = writeln!(out, "{msg}");
                    }
                }
                Err(code) => {
                    return emit_cli_error(
                        args.json,
                        code,
                        &format!("卸载 UWP 应用「{app_name}」失败（退出码 {code}）"),
                        out,
                        err,
                    );
                }
            }
            preview
        }
        UninstallPreflight::BrokenUninstaller { prompt } => {
            if !args.json {
                let _ = writeln!(
                    out,
                    "警告：原卸载程序已缺失（{}），跳过原卸载器直接进入后续流程。",
                    prompt.reason
                );
                if !args.deep {
                    let _ = writeln!(
                        out,
                        "提示：请附加 `--deep` / `--clean-leftovers` 参数以扫描并清理残留文件与失效注册表项。"
                    );
                }
            }
            "skip-broken-uninstaller".to_owned()
        }
        UninstallPreflight::Standard {
            spec,
            precheck_paths,
        } => {
            let chosen_spec = if args.silent {
                match silent_spec {
                    Some(s) => s,
                    None => {
                        return emit_cli_error(
                            args.json,
                            EXIT_GENERAL_ERROR,
                            &format!(
                                "「{app_name}」为 {} 安装器且未提供静默卸载参数，安全策略禁止盲传 /S。",
                                kind.label()
                            ),
                            out,
                            err,
                        );
                    }
                }
            } else {
                spec
            };
            let preview = chosen_spec.format_command_line();

            let lockers = backend.detect_lockers(&precheck_paths);
            if !lockers.is_empty() {
                if !args.json {
                    let _ = writeln!(out, "检测到占用进程：{}", lockers.join(", "));
                }
                if let Err(warn) = backend.close_lockers(&precheck_paths) {
                    let _ = writeln!(err, "提示：部分占用进程未能关闭（{warn}）");
                }
            }

            if !args.json {
                let _ = writeln!(out, "正在运行卸载命令：{preview}");
            }
            match backend.run_standard_uninstaller(app, &chosen_spec) {
                Ok((exit_code, reboot_flag, incomplete_summary)) => {
                    needs_reboot = reboot_flag;
                    if let Some(summary) = incomplete_summary {
                        let _ = writeln!(err, "警告：{summary}");
                        if args.deep {
                            if args.yes {
                                // 即使指定了 `--yes`，在原卸载程序明确未完成时绝不自动进入深度强制清理，
                                // 避免在软件主体仍处于安装状态时误删文件或破坏系统状态。
                                return emit_cli_error(
                                    args.json,
                                    EXIT_GENERAL_ERROR,
                                    &format!(
                                        "原卸载程序似乎未完成（{summary}），已中止自动深度残留清理，防止误删仍在使用的软件文件。"
                                    ),
                                    out,
                                    err,
                                );
                            }
                            if !interactive
                                || !confirm_prompt(
                                    reader,
                                    out,
                                    "卸载似乎未完成，是否仍要扫描残留？[y/N]: ",
                                )
                            {
                                return emit_cli_error(
                                    args.json,
                                    EXIT_CANCELLED,
                                    "已取消残留扫描。",
                                    out,
                                    err,
                                );
                            }
                        }
                    } else if !args.json {
                        let _ = writeln!(out, "原卸载程序已退出（退出码 {exit_code}）。");
                    }
                }
                Err(code) => {
                    return emit_cli_error(
                        args.json,
                        code,
                        &format!("运行卸载程序失败（返回退出码 {code}）"),
                        out,
                        err,
                    );
                }
            }
            preview
        }
    };

    let mut tx_id = String::new();
    let mut cleanup_succeeded = 0usize;
    let mut cleanup_failed = 0usize;
    let mut freed_bytes = 0u64;

    if args.deep {
        let evaluated = match backend.scan_and_evaluate(app, apps) {
            Ok(ev) => ev,
            Err(e) => {
                return emit_cli_error(
                    args.json,
                    EXIT_GENERAL_ERROR,
                    &format!("扫描残留失败：{e}"),
                    out,
                    err,
                );
            }
        };

        let selected_ids = select_leftovers_for_cli(&evaluated, args.include_user_data);
        if !args.json {
            print_leftover_summary(&evaluated, args.include_user_data, out);
            if !args.yes {
                let selected_set: HashSet<String> = selected_ids.iter().cloned().collect();
                print_leftover_items(&evaluated, &selected_set, out);
            }
        }
        if selected_ids.is_empty() {
            if !args.json {
                let _ = writeln!(out, "无可自动勾选的残留清理项目。");
            }
        } else {
            let proceed = if args.yes {
                true
            } else if !interactive {
                false
            } else {
                confirm_prompt(
                    reader,
                    out,
                    &format!(
                        "确认将上述 {} 项残留移入事务隔离区？[y/N]: ",
                        selected_ids.len()
                    ),
                )
            };
            if !proceed {
                return emit_cli_error(
                    args.json,
                    EXIT_CANCELLED,
                    "已取消残留清理（原卸载动作已完成）。",
                    out,
                    err,
                );
            }
            match backend.execute_cleanup_ids(app, &evaluated, &selected_ids, retention_policy) {
                Ok((ok_cnt, fail_cnt, freed, created_tx_id)) => {
                    cleanup_succeeded = ok_cnt;
                    cleanup_failed = fail_cnt;
                    freed_bytes = freed;
                    tx_id = created_tx_id;
                    if !args.json {
                        let _ = writeln!(
                            out,
                            "残留清理完成：成功 {ok_cnt} 项，失败 {fail_cnt} 项，释放 {}（事务 ID: {tx_id}，可在 undo/quarantine 恢复）。",
                            format_bytes_human(freed)
                        );
                    }
                }
                Err(code) => {
                    return emit_cli_error(
                        args.json,
                        code,
                        &format!("执行残留清理失败（退出码 {code}）"),
                        out,
                        err,
                    );
                }
            }
        }
    }

    let final_code = if cleanup_failed > 0 {
        EXIT_GENERAL_ERROR
    } else if needs_reboot {
        EXIT_REBOOT_REQUIRED
    } else {
        EXIT_OK
    };

    if args.json {
        let entry = ReportEntry::from_app(app).with_installer_kind(kind);
        let payload = RemoveJsonOutput {
            ok: final_code == EXIT_OK || final_code == EXIT_REBOOT_REQUIRED,
            exit_code: final_code,
            dry_run: false,
            app: JsonAppItem::from_entry(&entry),
            installer_kind: kind.label().to_owned(),
            command_preview,
            include_user_data: args.include_user_data,
            needs_reboot,
            tx_id,
            cleanup_succeeded,
            cleanup_failed,
            freed_bytes,
            planned_leftovers: Vec::new(),
        };
        if let Ok(text) = serde_json::to_string_pretty(&payload) {
            let _ = writeln!(out, "{text}");
        }
    } else if needs_reboot {
        let _ = writeln!(out, "提示：卸载已完成，需要重启计算机以完成全部清理。");
    }

    final_code
}

#[allow(clippy::too_many_arguments)]
fn run_remove_dry_run<B: RemoveBackend, W1: Write, W2: Write>(
    app: &InstalledApp,
    apps: &[InstalledApp],
    preflight: &UninstallPreflight,
    silent_spec: Option<&CommandSpec>,
    kind: uninstaller_core::uninstall::InstallerKind,
    args: &RemoveArgs,
    backend: &B,
    out: &mut W1,
    err: &mut W2,
) -> i32 {
    let command_preview = match preflight {
        UninstallPreflight::Uwp { package_full_name } => {
            format!("RemovePackageAsync({package_full_name})")
        }
        UninstallPreflight::BrokenUninstaller { prompt } => {
            format!("跳过失效卸载器（{}）", prompt.reason)
        }
        UninstallPreflight::Standard { spec, .. } => {
            if args.silent {
                match silent_spec {
                    Some(s) => s.format_command_line(),
                    None => format!(
                        "（无可用静默参数，常规命令为 `{}`；实际执行 --silent 将被安全策略阻止）",
                        spec.format_command_line()
                    ),
                }
            } else {
                spec.format_command_line()
            }
        }
        UninstallPreflight::Blocked { reason } => format!("BLOCKED: {reason}"),
    };

    let evaluated_opt = if args.deep {
        match backend.scan_and_evaluate(app, apps) {
            Ok(ev) => Some(ev),
            Err(e) => {
                return emit_cli_error(
                    args.json,
                    EXIT_GENERAL_ERROR,
                    &format!("演练残留扫描失败：{e}"),
                    out,
                    err,
                );
            }
        }
    } else {
        None
    };

    let selected_ids: HashSet<String> = evaluated_opt
        .as_ref()
        .map(|ev| {
            select_leftovers_for_cli(ev, args.include_user_data)
                .into_iter()
                .collect()
        })
        .unwrap_or_default();

    if args.json {
        let planned_leftovers = evaluated_opt
            .as_ref()
            .map(|ev| {
                ev.items
                    .iter()
                    .map(|entry| {
                        let action = if !entry.verdict.allowed {
                            "blocked"
                        } else if selected_ids.contains(&entry.item.id) {
                            "clean"
                        } else {
                            "keep"
                        };
                        RemovePlannedLeftoverJson {
                            id: entry.item.id.clone(),
                            action: action.to_owned(),
                            group: entry.group.label().to_owned(),
                            kind: entry.item.kind.label().to_owned(),
                            location: entry.item.location.display_path(),
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        let entry = ReportEntry::from_app(app).with_installer_kind(kind);
        let payload = RemoveJsonOutput {
            ok: true,
            exit_code: EXIT_OK,
            dry_run: true,
            app: JsonAppItem::from_entry(&entry),
            installer_kind: kind.label().to_owned(),
            command_preview,
            include_user_data: args.include_user_data,
            needs_reboot: false,
            tx_id: String::new(),
            cleanup_succeeded: 0,
            cleanup_failed: 0,
            freed_bytes: 0,
            planned_leftovers,
        };
        match serde_json::to_string_pretty(&payload) {
            Ok(text) => {
                let _ = writeln!(out, "{text}");
                return EXIT_OK;
            }
            Err(e) => {
                return emit_cli_error(
                    true,
                    EXIT_GENERAL_ERROR,
                    &format!("序列化演练报告失败：{e}"),
                    out,
                    err,
                );
            }
        }
    }

    let app_name = app.display_name();
    let _ = writeln!(
        out,
        "[演练模式 --dry-run] 不会修改任何文件、注册表或运行卸载程序"
    );
    let _ = writeln!(out, "目标软件: {app_name}");
    let _ = writeln!(out, "  安装器指纹: {}", kind.label());
    let _ = writeln!(out, "  安装目录:   {}", non_dash(&app.install_location));
    let _ = writeln!(out, "  注册表键:   {}", non_dash(&app.registry_path));
    let _ = writeln!(
        out,
        "  个人数据策略: {}",
        if args.include_user_data {
            "包含个人数据组（--include-user-data 已启用）"
        } else {
            "严格保留个人数据组（默认 / --keep-user-data）"
        }
    );

    match preflight {
        UninstallPreflight::Uwp { package_full_name } => {
            let _ = writeln!(out, "拟执行卸载动作: 移除 UWP 应用包 `{package_full_name}`");
        }
        UninstallPreflight::BrokenUninstaller { prompt } => {
            let _ = writeln!(
                out,
                "拟执行卸载动作: 原卸载程序已失效（{}），将跳过原卸载器",
                prompt.reason
            );
        }
        UninstallPreflight::Standard { precheck_paths, .. } => {
            if args.silent {
                let _ = writeln!(out, "拟执行静默卸载命令: {command_preview}");
            } else {
                let _ = writeln!(out, "拟执行卸载命令: {command_preview}");
            }
            let _ = writeln!(
                out,
                "拟预检占用路径 ({} 个): {}",
                precheck_paths.len(),
                if precheck_paths.is_empty() {
                    "无".to_owned()
                } else {
                    precheck_paths
                        .iter()
                        .map(|p| p.display().to_string())
                        .collect::<Vec<_>>()
                        .join("; ")
                }
            );
        }
        UninstallPreflight::Blocked { reason } => {
            let _ = writeln!(out, "阻断原因: {reason}");
        }
    }

    if let Some(evaluated) = evaluated_opt {
        let _ = writeln!(
            out,
            "拟深度清理残留预览（只读扫描共 {} 项，拟移入隔离区 {} 项）：",
            evaluated.items.len(),
            selected_ids.len()
        );
        print_leftover_summary(&evaluated, args.include_user_data, out);
        print_leftover_items(&evaluated, &selected_ids, out);
    }

    EXIT_OK
}

fn print_leftover_items<W: Write>(
    evaluated: &EvaluatedLeftovers,
    selected_ids: &HashSet<String>,
    out: &mut W,
) {
    for entry in &evaluated.items {
        let marker = if !entry.verdict.allowed {
            "[已阻止]"
        } else if selected_ids.contains(&entry.item.id) {
            "[拟清理]"
        } else {
            "[保留]"
        };
        let _ = writeln!(
            out,
            "  {marker} [{}] {} -> {}",
            entry.group.label(),
            entry.item.kind.label(),
            entry.item.location.display_path()
        );
    }
}

fn print_leftover_summary<W: Write>(
    evaluated: &EvaluatedLeftovers,
    include_user_data: bool,
    out: &mut W,
) {
    let _ = writeln!(out, "残留安全评估结果（共 {} 项）：", evaluated.items.len());
    let _ = writeln!(
        out,
        "  - 高置信度程序残留: {} 项（默认勾选）",
        evaluated.high_program_residue.len()
    );
    let _ = writeln!(
        out,
        "  - 个人数据/存档:    {} 项（{}）",
        evaluated.personal_data.len(),
        if include_user_data {
            "已启用 --include-user-data，将纳入清理"
        } else {
            "默认强制保留"
        }
    );
    let _ = writeln!(
        out,
        "  - 中置信疑似项:     {} 项（CLI 自动模式不清理）",
        evaluated.medium_suspected.len()
    );
    let _ = writeln!(
        out,
        "  - 低置信弱命中:     {} 项（CLI 自动模式不清理）",
        evaluated.low_confidence.len()
    );
    let _ = writeln!(
        out,
        "  - 安全策略已阻止:   {} 项（只读禁止删除）",
        evaluated.blocked.len()
    );
}

fn confirm_prompt<R: BufRead, W: Write>(reader: &mut R, out: &mut W, prompt: &str) -> bool {
    let _ = write!(out, "{prompt}");
    let _ = out.flush();
    let mut line = String::new();
    match reader.read_line(&mut line) {
        Ok(0) | Err(_) => false,
        Ok(_) => {
            let ans = line.trim().to_ascii_lowercase();
            ans == "y" || ans == "yes"
        }
    }
}

#[derive(Debug, Serialize)]
struct UndoListJson {
    quarantine_root: String,
    total_bytes: u64,
    total_size_text: String,
    transactions: Vec<UndoTxSummaryJson>,
}

#[derive(Debug, Serialize)]
struct UndoTxSummaryJson {
    tx_id: String,
    app_name: String,
    created_at: String,
    status: String,
    delete_mode: String,
    total_bytes_freed: u64,
    item_count: usize,
    restorable_count: usize,
}

fn map_quarantine_error_exit(err: &QuarantineError) -> i32 {
    match err {
        QuarantineError::InvalidArgument(_) => EXIT_INVALID_ARGS,
        QuarantineError::ElevationRequired(_)
        | QuarantineError::ElevationCancelled
        | QuarantineError::AccessDenied { .. }
        | QuarantineError::Ipc(IpcError::ElevationCancelled) => EXIT_PERMISSION_DENIED,
        _ => EXIT_GENERAL_ERROR,
    }
}

#[derive(Debug, Serialize)]
struct UndoRestoreJson {
    ok: bool,
    exit_code: i32,
    tx_id: String,
    tx_status: String,
    aborted_due_to_conflicts: bool,
    restored_count: usize,
    skipped_count: usize,
    failed_count: usize,
}

#[derive(Debug, Serialize)]
struct UndoPurgeJson {
    ok: bool,
    exit_code: i32,
    tx_id: String,
    freed_bytes: u64,
    freed_size_text: String,
}

/// 执行 `undo` / `quarantine` 子命令（支持自定义隔离区根目录与可选提权客户端注入以便单元测试）。
pub fn cmd_undo<W1: Write, W2: Write>(
    args: &UndoArgs,
    quarantine_root: &Path,
    client: Option<&ElevatedClient>,
    out: &mut W1,
    err: &mut W2,
) -> i32 {
    match &args.action {
        UndoSubcommand::List { json } => {
            let txs = match list_transactions_in(quarantine_root) {
                Ok(t) => t,
                Err(e) => {
                    return emit_cli_error(
                        *json,
                        EXIT_GENERAL_ERROR,
                        &format!("读取隔离区事务列表失败：{e}"),
                        out,
                        err,
                    );
                }
            };
            let total_bytes = total_quarantine_size_in(quarantine_root).unwrap_or(0);
            if *json {
                let payload = UndoListJson {
                    quarantine_root: quarantine_root.display().to_string(),
                    total_bytes,
                    total_size_text: format_bytes_human(total_bytes),
                    transactions: txs
                        .iter()
                        .map(|t| UndoTxSummaryJson {
                            tx_id: t.tx_id.clone(),
                            app_name: t.app.display_name().to_owned(),
                            created_at: t.created_at_local.clone(),
                            status: t.status.label().to_owned(),
                            delete_mode: t.delete_mode.label().to_owned(),
                            total_bytes_freed: t.total_bytes_freed,
                            item_count: t.items.len(),
                            restorable_count: t.items.iter().filter(|i| i.is_restorable()).count(),
                        })
                        .collect(),
                };
                match serde_json::to_string_pretty(&payload) {
                    Ok(text) => {
                        let _ = writeln!(out, "{text}");
                        EXIT_OK
                    }
                    Err(e) => emit_cli_error(
                        true,
                        EXIT_GENERAL_ERROR,
                        &format!("序列化隔离区事务列表失败：{e}"),
                        out,
                        err,
                    ),
                }
            } else {
                let _ = writeln!(
                    out,
                    "隔离区目录: {}（共 {} 笔事务，总占用 {}）",
                    quarantine_root.display(),
                    txs.len(),
                    format_bytes_human(total_bytes)
                );
                if txs.is_empty() {
                    let _ = writeln!(out, "暂无隔离事务记录。");
                    return EXIT_OK;
                }
                let _ = writeln!(
                    out,
                    "{:<34} {:<20} {:<10} {:<10} {:<8} 软件名称",
                    "事务 ID", "时间", "状态", "大小", "条目数"
                );
                let _ = writeln!(out, "{}", "-".repeat(104));
                for t in &txs {
                    let _ = writeln!(
                        out,
                        "{:<34} {:<20} {:<10} {:<10} {:<8} {}",
                        t.tx_id,
                        t.created_at_local,
                        t.status.label(),
                        format_bytes_human(t.total_bytes_freed),
                        t.items.len(),
                        t.app.display_name()
                    );
                }
                EXIT_OK
            }
        }
        UndoSubcommand::Restore {
            tx_id,
            items,
            overwrite,
            json,
        } => {
            let opts = RestoreOptions {
                quarantine_root: Some(quarantine_root.to_path_buf()),
                conflict_policy: if *overwrite {
                    ConflictPolicy::Overwrite
                } else {
                    ConflictPolicy::Ask
                },
                dry_run: false,
                simulate_cross_volume: false,
            };
            let clean_items: Vec<String> = items
                .iter()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect();
            let res = if clean_items.is_empty() {
                restore_all_in(quarantine_root, tx_id, &opts, client)
            } else {
                restore_items_in(quarantine_root, tx_id, &clean_items, &opts, client)
            };

            match res {
                Ok(rep) => {
                    let code = if rep.aborted_due_to_conflicts || rep.failed_count > 0 {
                        EXIT_GENERAL_ERROR
                    } else {
                        EXIT_OK
                    };
                    if *json {
                        let payload = UndoRestoreJson {
                            ok: code == EXIT_OK,
                            exit_code: code,
                            tx_id: tx_id.clone(),
                            tx_status: rep.tx_status.label().to_owned(),
                            aborted_due_to_conflicts: rep.aborted_due_to_conflicts,
                            restored_count: rep.restored_count,
                            skipped_count: rep.skipped_count,
                            failed_count: rep.failed_count,
                        };
                        if let Ok(text) = serde_json::to_string_pretty(&payload) {
                            let _ = writeln!(out, "{text}");
                        }
                        return code;
                    }
                    if rep.aborted_due_to_conflicts {
                        let _ = writeln!(
                            err,
                            "还原中止：检测到 {} 处目标已重新创建，请附加 `--overwrite` 参数后重试。",
                            rep.conflicts.len()
                        );
                        for c in &rep.conflicts {
                            let _ = writeln!(err, "  - {}: {}", c.target, c.detail);
                        }
                        return code;
                    }
                    let _ = writeln!(
                        out,
                        "还原完成（事务 {tx_id}）：成功 {} 项，跳过 {} 项，失败 {} 项（状态：{}）",
                        rep.restored_count,
                        rep.skipped_count,
                        rep.failed_count,
                        rep.tx_status.label()
                    );
                    code
                }
                Err(e) => {
                    let code = map_quarantine_error_exit(&e);
                    emit_cli_error(
                        *json,
                        code,
                        &format!("还原事务「{tx_id}」失败：{e}"),
                        out,
                        err,
                    )
                }
            }
        }
        UndoSubcommand::Purge { tx_id, json } => match purge_in(quarantine_root, tx_id) {
            Ok(freed) => {
                if *json {
                    let payload = UndoPurgeJson {
                        ok: true,
                        exit_code: EXIT_OK,
                        tx_id: tx_id.clone(),
                        freed_bytes: freed,
                        freed_size_text: format_bytes_human(freed),
                    };
                    if let Ok(text) = serde_json::to_string_pretty(&payload) {
                        let _ = writeln!(out, "{text}");
                    }
                } else {
                    let _ = writeln!(
                        out,
                        "已彻底删除隔离区事务「{tx_id}」，释放磁盘空间 {}。",
                        format_bytes_human(freed)
                    );
                }
                EXIT_OK
            }
            Err(e) => {
                let code = map_quarantine_error_exit(&e);
                emit_cli_error(
                    *json,
                    code,
                    &format!("删除事务「{tx_id}」失败：{e}"),
                    out,
                    err,
                )
            }
        },
    }
}

fn cmd_export<W1: Write, W2: Write>(args: &ExportArgs, out: &mut W1, err: &mut W2) -> i32 {
    let scan = scan_primary_sources();
    let filtered_refs = filter_apps(&scan.apps, args.category, args.source.as_deref());
    let filtered: Vec<InstalledApp> = match args.limit {
        Some(limit) => filtered_refs.into_iter().take(limit).cloned().collect(),
        None => filtered_refs.into_iter().cloned().collect(),
    };

    let icons = if args.format == CliExportFormat::Html {
        Some(collect_report_icons(&filtered, 32, true))
    } else {
        None
    };
    let kinds = collect_report_installer_kinds(&filtered);

    let entries = build_report_entries_with_kinds(&filtered, None, icons.as_deref(), Some(&kinds));
    let mut filter_parts = Vec::new();
    if let Some(c) = args.category {
        filter_parts.push(format!("分类={}", category_zh_label(c.to_core())));
    }
    if let Some(s) = args.source.as_deref().filter(|s| !s.trim().is_empty()) {
        filter_parts.push(format!("来源={}", s.trim()));
    }
    if let Some(limit) = args.limit {
        filter_parts.push(format!("限制={limit}"));
    }
    let meta = ReportMetadata {
        title: "Fast Uninstaller 软件清单报告".to_owned(),
        filter_summary: (!filter_parts.is_empty()).then(|| filter_parts.join(" · ")),
        ..Default::default()
    };

    match write_report_to_file(&args.output, args.format.to_core(), &entries, &meta) {
        Ok(()) => {
            let _ = writeln!(
                out,
                "已导出 {} 条软件记录到 {}（格式：{}）",
                entries.len(),
                args.output.display(),
                args.format.to_core().as_str()
            );
            EXIT_OK
        }
        Err(e) => {
            let _ = writeln!(err, "导出报告失败：{e}");
            EXIT_GENERAL_ERROR
        }
    }
}

fn format_app_source_short(app: &InstalledApp) -> String {
    let base = match app.source_kind {
        SourceKind::Registry => app
            .scope
            .map(|s| match s {
                Scope::MachineX64 => "系统(64)".to_owned(),
                Scope::MachineX86 => "系统(32)".to_owned(),
                Scope::User => "用户".to_owned(),
            })
            .unwrap_or_else(|| "注册表".to_owned()),
        SourceKind::Uwp => "商店".to_owned(),
        SourceKind::Scoop => "Scoop".to_owned(),
        SourceKind::Chocolatey => "Choco".to_owned(),
        SourceKind::Winget => "Winget".to_owned(),
        SourceKind::Portable => "便携".to_owned(),
    };
    if app.source_badges.is_empty() {
        base
    } else {
        let extra: Vec<String> = app
            .source_badges
            .iter()
            .map(|b| b.trim())
            .filter(|b| !b.is_empty() && *b != "商店")
            .map(|b| format!("[{b}]"))
            .collect();
        if extra.is_empty() {
            base
        } else {
            format!("{base} {}", extra.join(""))
        }
    }
}

fn non_dash(s: &str) -> &str {
    let t = s.trim();
    if t.is_empty() { "-" } else { t }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        s.to_owned()
    } else if max_chars <= 1 {
        "…".to_owned()
    } else {
        let mut res: String = s.chars().take(max_chars - 1).collect();
        res.push('…');
        res
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::io::Cursor;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use clap::CommandFactory;

    use uninstaller_core::model::{
        Confidence, DataNature, Evidence, LeftoverItem, LeftoverKind, LeftoverLocation,
    };
    use uninstaller_core::quarantine::RetentionPolicy;
    use uninstaller_core::safety::{KnownFoldersBlacklist, evaluate_leftovers};

    use super::*;

    static CLI_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let unique = format!(
                "fu_cli_{tag}_{}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0),
                CLI_TEST_SEQ.fetch_add(1, Ordering::Relaxed)
            );
            let path = std::env::temp_dir().join(unique);
            std::fs::create_dir_all(&path).expect("创建 CLI 测试临时目录失败");
            Self { path }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    struct MockRemoveBackend {
        evaluated: EvaluatedLeftovers,
        uninstall_ran: RefCell<bool>,
        cleanup_ids_executed: RefCell<Vec<String>>,
        blocked_reason: Option<String>,
        cleanup_fail_count: usize,
        standard_result: Result<(u32, bool, Option<String>), i32>,
    }

    impl MockRemoveBackend {
        fn new(evaluated: EvaluatedLeftovers) -> Self {
            Self {
                evaluated,
                uninstall_ran: RefCell::new(false),
                cleanup_ids_executed: RefCell::new(Vec::new()),
                blocked_reason: None,
                cleanup_fail_count: 0,
                standard_result: Ok((0, false, None)),
            }
        }
    }

    impl RemoveBackend for MockRemoveBackend {
        fn prepare(&self, app: &InstalledApp) -> UninstallPreflight {
            if let Some(reason) = &self.blocked_reason {
                return UninstallPreflight::Blocked {
                    reason: reason.clone(),
                };
            }
            UninstallPreflight::Standard {
                spec: CommandSpec::from_installed_app(app).unwrap_or_default(),
                precheck_paths: vec![PathBuf::from(r"C:\Apps\Demo")],
            }
        }

        fn build_silent_spec(&self, app: &InstalledApp) -> Option<CommandSpec> {
            if app.uninstall_string.contains("unknown_installer") {
                return None;
            }
            Some(CommandSpec {
                file: app.uninstall_string.clone(),
                params: "/S".to_owned(),
                ..Default::default()
            })
        }

        fn detect_lockers(&self, _paths: &[PathBuf]) -> Vec<String> {
            Vec::new()
        }

        fn close_lockers(&self, _paths: &[PathBuf]) -> Result<(), String> {
            Ok(())
        }

        fn run_standard_uninstaller(
            &self,
            _app: &InstalledApp,
            _spec: &CommandSpec,
        ) -> Result<(u32, bool, Option<String>), i32> {
            *self.uninstall_ran.borrow_mut() = true;
            self.standard_result.clone()
        }

        fn run_uwp_uninstall(&self, _package_full_name: &str) -> Result<String, i32> {
            *self.uninstall_ran.borrow_mut() = true;
            Ok("ok".to_owned())
        }

        fn scan_and_evaluate(
            &self,
            _app: &InstalledApp,
            _all_apps: &[InstalledApp],
        ) -> Result<EvaluatedLeftovers, String> {
            Ok(self.evaluated.clone())
        }

        fn execute_cleanup_ids(
            &self,
            _app: &InstalledApp,
            _evaluated: &EvaluatedLeftovers,
            selected_ids: &[String],
            _retention_policy: RetentionPolicy,
        ) -> Result<(usize, usize, u64, String), i32> {
            *self.cleanup_ids_executed.borrow_mut() = selected_ids.to_vec();
            let ok = selected_ids.len().saturating_sub(self.cleanup_fail_count);
            Ok((ok, self.cleanup_fail_count, 1024, "mock_tx_01".to_owned()))
        }
    }

    struct MockLeftoversBackend {
        evaluated: EvaluatedLeftovers,
    }

    impl LeftoversBackend for MockLeftoversBackend {
        fn scan_and_evaluate(
            &self,
            _app: &InstalledApp,
            _all_apps: &[InstalledApp],
        ) -> Result<EvaluatedLeftovers, String> {
            Ok(self.evaluated.clone())
        }
    }

    fn sample_evaluated_with_personal() -> (InstalledApp, EvaluatedLeftovers) {
        let app = InstalledApp {
            key_name: "DemoGame".into(),
            scope: Some(Scope::User),
            registry_path: Scope::User.registry_path("DemoGame"),
            name: "Demo Game".into(),
            install_location: r"C:\Games\DemoGame".into(),
            uninstall_string: r"C:\Games\DemoGame\uninst.exe".into(),
            ..Default::default()
        };
        let items = vec![
            LeftoverItem {
                id: "high_cache".into(),
                kind: LeftoverKind::Dir,
                location: LeftoverLocation::Path(PathBuf::from(r"C:\Games\DemoGame\cache")),
                size_bytes: 2048,
                evidence: vec![Evidence::PathUnderInstallLocation],
                confidence: Confidence::High,
                data_nature: DataNature::ProgramResidue,
            },
            LeftoverItem {
                id: "personal_save".into(),
                kind: LeftoverKind::Dir,
                location: LeftoverLocation::Path(PathBuf::from(
                    r"C:\Users\Test\Documents\Saved Games\DemoGame",
                )),
                size_bytes: 4096,
                evidence: vec![Evidence::NameMatchesAppName {
                    matched_term: "DemoGame".into(),
                }],
                confidence: Confidence::High,
                data_nature: DataNature::PersonalData,
            },
            LeftoverItem {
                id: "med_suspected".into(),
                kind: LeftoverKind::Dir,
                location: LeftoverLocation::Path(PathBuf::from(r"C:\Temp\DemoGame")),
                size_bytes: 512,
                evidence: vec![Evidence::NameMatchesAppName {
                    matched_term: "DemoGame".into(),
                }],
                confidence: Confidence::Medium,
                data_nature: DataNature::ProgramResidue,
            },
        ];
        let ctx =
            SafetyContext::for_test(app.clone(), Vec::new(), KnownFoldersBlacklist::default());
        let evaluated = evaluate_leftovers(items, &ctx);
        (app, evaluated)
    }

    #[test]
    fn clap_debug_assert_and_all_subcommands_parse() {
        Cli::command().debug_assert();

        // --help 包含完整退出码约定（0..=5）
        let mut help_buf = Vec::new();
        Cli::command().write_long_help(&mut help_buf).unwrap();
        let help_text = String::from_utf8(help_buf).unwrap();
        assert!(help_text.contains("0  成功"));
        assert!(help_text.contains("1  一般错误"));
        assert!(help_text.contains("2  参数错误或匹配到多个候选软件"));
        assert!(help_text.contains("3  需要重启"));
        assert!(help_text.contains("4  用户取消"));
        assert!(help_text.contains("5  权限不足"));

        // 无参数走 GUI（返回 None）
        assert!(maybe_run_from_args_list(&[OsString::from("uninstaller.exe")]).is_none());

        // list (--limit / --category / --json / --csv)
        let c1 = Cli::try_parse_from([
            "fu",
            "list",
            "--json",
            "--category",
            "store",
            "--source",
            "uwp",
            "--limit",
            "10",
        ])
        .unwrap();
        assert!(matches!(
            c1.command,
            Commands::List(ListArgs {
                limit: Some(10),
                json: true,
                ..
            })
        ));
        let c1_csv = Cli::try_parse_from(["fu", "list", "--csv"]).unwrap();
        assert!(matches!(c1_csv.command, Commands::List(_)));

        // search
        let c2 = Cli::try_parse_from(["fu", "search", "qqyy", "--json", "--limit", "5"]).unwrap();
        assert!(matches!(c2.command, Commands::Search(_)));

        // info & alias inspect
        let c3 = Cli::try_parse_from(["fu", "inspect", "WeChat", "--json"]).unwrap();
        assert!(matches!(c3.command, Commands::Info(_)));

        // leftovers
        let c_left = Cli::try_parse_from(["fu", "leftovers", "WeChat", "--json"]).unwrap();
        assert!(matches!(
            c_left.command,
            Commands::Leftovers(LeftoversArgs { json: true, .. })
        ));

        // remove & alias uninstall + --clean-leftovers + --json
        let c4 = Cli::try_parse_from([
            "fu",
            "uninstall",
            "WeChat",
            "--silent",
            "--clean-leftovers",
            "--keep-user-data",
            "--dry-run",
            "--yes",
            "--json",
        ])
        .unwrap();
        assert!(matches!(
            c4.command,
            Commands::Remove(RemoveArgs {
                deep: true,
                silent: true,
                dry_run: true,
                yes: true,
                json: true,
                ..
            })
        ));

        // --keep-user-data 与 --include-user-data 互斥
        assert!(
            Cli::try_parse_from([
                "fu",
                "remove",
                "WeChat",
                "--keep-user-data",
                "--include-user-data",
            ])
            .is_err()
        );

        // undo / quarantine list / restore / purge
        let c5 = Cli::try_parse_from(["fu", "quarantine", "list", "--json"]).unwrap();
        assert!(matches!(c5.command, Commands::Undo(_)));
        let c6 = Cli::try_parse_from([
            "fu",
            "quarantine",
            "restore",
            "tx_01",
            "--items",
            "i1,i2",
            "--overwrite",
            "--json",
        ])
        .unwrap();
        assert!(matches!(c6.command, Commands::Undo(_)));
        let c7 = Cli::try_parse_from(["fu", "quarantine", "purge", "tx_01", "--json"]).unwrap();
        assert!(matches!(c7.command, Commands::Undo(_)));

        // export (-o 与 --out 均支持)
        let c8 = Cli::try_parse_from(["fu", "export", "--format", "html", "--out", "report.html"])
            .unwrap();
        assert!(matches!(c8.command, Commands::Export(_)));
        let c9 =
            Cli::try_parse_from(["fu", "export", "--format", "csv", "-o", "report.csv"]).unwrap();
        assert!(matches!(c9.command, Commands::Export(_)));
    }

    #[test]
    fn ambiguous_and_not_found_return_exact_exit_codes_2_and_3() {
        let apps = vec![
            InstalledApp {
                key_name: "VCRedist_x64".into(),
                scope: Some(Scope::MachineX64),
                registry_path: Scope::MachineX64.registry_path("VCRedist_x64"),
                name: "Microsoft Visual C++ 2022 Redistributable".into(),
                version: "14.40".into(),
                uninstall_string: r"C:\vc64\vc.exe".into(),
                ..Default::default()
            },
            InstalledApp {
                key_name: "VCRedist_x86".into(),
                scope: Some(Scope::MachineX86),
                registry_path: Scope::MachineX86.registry_path("VCRedist_x86"),
                name: "Microsoft Visual C++ 2022 Redistributable".into(),
                version: "14.40".into(),
                uninstall_string: r"C:\vc86\vc.exe".into(),
                ..Default::default()
            },
        ];

        assert!(matches!(
            resolve_target_app(&apps, "Microsoft Visual C++ 2022 Redistributable"),
            TargetMatch::Ambiguous(ref ids) if ids.len() == 2
        ));

        let (_, eval) = sample_evaluated_with_personal();
        let backend = MockRemoveBackend::new(eval.clone());

        // 1) 多匹配 -> 退出码 2（绝不猜测）
        let args = RemoveArgs {
            target: "Visual C++".into(),
            silent: true,
            deep: true,
            keep_user_data: false,
            include_user_data: false,
            dry_run: false,
            yes: true,
            json: true,
        };
        let mut reader = Cursor::new(Vec::<u8>::new());
        let mut out = Vec::new();
        let mut err = Vec::new();

        let code = execute_remove_with(
            &apps,
            &args,
            &backend,
            RetentionPolicy::default(),
            false,
            &mut reader,
            &mut out,
            &mut err,
        );
        assert_eq!(code, EXIT_INVALID_ARGS);
        assert!(!*backend.uninstall_ran.borrow());
        let err_str = String::from_utf8(err).unwrap();
        assert!(err_str.contains("匹配到多个"));
        assert!(err_str.contains("VCRedist_x64"));
        assert!(err_str.contains("VCRedist_x86"));
        let json_err: serde_json::Value =
            serde_json::from_str(&String::from_utf8(out).unwrap()).unwrap();
        assert_eq!(json_err["ok"], false);
        assert_eq!(json_err["exit_code"], EXIT_INVALID_ARGS);
        assert_eq!(json_err["candidates"].as_array().unwrap().len(), 2);

        // 2) 未找到目标软件 -> 退出码 1 (EXIT_GENERAL_ERROR)
        let nf_args = RemoveArgs {
            target: "CompletelyMissingApp".into(),
            ..args
        };
        let mut nf_out = Vec::new();
        let mut nf_err = Vec::new();
        let nf_code = execute_remove_with(
            &apps,
            &nf_args,
            &backend,
            RetentionPolicy::default(),
            false,
            &mut Cursor::new(Vec::<u8>::new()),
            &mut nf_out,
            &mut nf_err,
        );
        assert_eq!(nf_code, EXIT_GENERAL_ERROR);
        let nf_json: serde_json::Value =
            serde_json::from_str(&String::from_utf8(nf_out).unwrap()).unwrap();
        assert_eq!(nf_json["exit_code"], EXIT_GENERAL_ERROR);

        // 通过唯一精确注册表路径可以精确定位单一实例
        assert_eq!(
            resolve_target_app(&apps, &Scope::MachineX86.registry_path("VCRedist_x86")),
            TargetMatch::Unique(1)
        );
    }

    #[test]
    fn non_interactive_without_yes_refuses_and_returns_exit_code_4() {
        let (app, evaluated) = sample_evaluated_with_personal();
        let apps = vec![app];
        let backend = MockRemoveBackend::new(evaluated);
        let args = RemoveArgs {
            target: "Demo Game".into(),
            silent: true,
            deep: true,
            keep_user_data: false,
            include_user_data: false,
            dry_run: false,
            yes: false,
            json: true,
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        // 即使标准输入里有 "y\n"，在非交互终端（interactive = false）且无 --yes 时仍必须拒绝执行！
        let code = execute_remove_with(
            &apps,
            &args,
            &backend,
            RetentionPolicy::default(),
            false,
            &mut Cursor::new(b"y\n".to_vec()),
            &mut out,
            &mut err,
        );
        assert_eq!(code, EXIT_CANCELLED);
        assert!(!*backend.uninstall_ran.borrow());
        assert!(backend.cleanup_ids_executed.borrow().is_empty());
        let json_val: serde_json::Value =
            serde_json::from_str(&String::from_utf8(out).unwrap()).unwrap();
        assert_eq!(json_val["ok"], false);
        assert_eq!(json_val["exit_code"], EXIT_CANCELLED);
    }

    #[test]
    fn policy_blocked_partial_failure_reboot_and_permission_return_spec_exit_codes() {
        let (mut app, evaluated) = sample_evaluated_with_personal();
        let apps = vec![app.clone()];

        // 1) 安全策略阻断 preflight -> 退出码 1 (EXIT_GENERAL_ERROR)
        let mut blocked_backend = MockRemoveBackend::new(evaluated.clone());
        blocked_backend.blocked_reason = Some("命中受保护系统组件白名单".to_owned());
        let yes_args = RemoveArgs {
            target: "Demo Game".into(),
            silent: true,
            deep: true,
            keep_user_data: false,
            include_user_data: false,
            dry_run: false,
            yes: true,
            json: false,
        };
        let code_blocked = execute_remove_with(
            &apps,
            &yes_args,
            &blocked_backend,
            RetentionPolicy::default(),
            false,
            &mut Cursor::new(Vec::<u8>::new()),
            &mut Vec::new(),
            &mut Vec::new(),
        );
        assert_eq!(code_blocked, EXIT_GENERAL_ERROR);

        // 2) Unknown 安装器强制 --silent -> 退出码 1（禁止盲传 /S）
        app.uninstall_string = r"C:\Apps\unknown_installer.exe".into();
        let unknown_apps = vec![app];
        let unknown_backend = MockRemoveBackend::new(evaluated.clone());
        let code_unknown_silent = execute_remove_with(
            &unknown_apps,
            &yes_args,
            &unknown_backend,
            RetentionPolicy::default(),
            false,
            &mut Cursor::new(Vec::<u8>::new()),
            &mut Vec::new(),
            &mut Vec::new(),
        );
        assert_eq!(code_unknown_silent, EXIT_GENERAL_ERROR);
        assert!(!*unknown_backend.uninstall_ran.borrow());

        // 3) 残留清理部分失败（fail_cnt > 0）-> 退出码 1
        let mut partial_backend = MockRemoveBackend::new(evaluated.clone());
        partial_backend.cleanup_fail_count = 1;
        let code_partial = execute_remove_with(
            &apps,
            &yes_args,
            &partial_backend,
            RetentionPolicy::default(),
            false,
            &mut Cursor::new(Vec::<u8>::new()),
            &mut Vec::new(),
            &mut Vec::new(),
        );
        assert_eq!(code_partial, EXIT_GENERAL_ERROR);

        // 4) 需要重启（如 MSI 3010）-> 退出码 3 (EXIT_REBOOT_REQUIRED)
        let mut reboot_backend = MockRemoveBackend::new(evaluated.clone());
        reboot_backend.standard_result = Ok((MSI_EXIT_REBOOT_REQUIRED, true, None));
        let mut reboot_out = Vec::new();
        let code_reboot = execute_remove_with(
            &apps,
            &RemoveArgs {
                deep: false,
                json: true,
                ..yes_args.clone()
            },
            &reboot_backend,
            RetentionPolicy::default(),
            false,
            &mut Cursor::new(Vec::<u8>::new()),
            &mut reboot_out,
            &mut Vec::new(),
        );
        assert_eq!(code_reboot, EXIT_REBOOT_REQUIRED);
        let reboot_json: serde_json::Value =
            serde_json::from_str(&String::from_utf8(reboot_out).unwrap()).unwrap();
        assert_eq!(reboot_json["exit_code"], EXIT_REBOOT_REQUIRED);
        assert_eq!(reboot_json["needs_reboot"], true);

        // 5) 权限不足 / UAC 拒绝 -> 退出码 5 (EXIT_PERMISSION_DENIED)
        let mut perm_backend = MockRemoveBackend::new(evaluated);
        perm_backend.standard_result = Err(EXIT_PERMISSION_DENIED);
        let code_perm = execute_remove_with(
            &apps,
            &RemoveArgs {
                deep: false,
                ..yes_args
            },
            &perm_backend,
            RetentionPolicy::default(),
            false,
            &mut Cursor::new(Vec::<u8>::new()),
            &mut Vec::new(),
            &mut Vec::new(),
        );
        assert_eq!(code_perm, EXIT_PERMISSION_DENIED);
    }

    #[test]
    fn leftovers_command_supports_json_text_and_not_found() {
        let (app, evaluated) = sample_evaluated_with_personal();
        let apps = vec![app];
        let backend = MockLeftoversBackend { evaluated };

        // 1) JSON 输出
        let mut out_json = Vec::new();
        let mut err_json = Vec::new();
        let code_json = execute_leftovers_with(
            &apps,
            &LeftoversArgs {
                target: "Demo Game".into(),
                json: true,
            },
            &backend,
            &mut out_json,
            &mut err_json,
        );
        assert_eq!(code_json, EXIT_OK);
        let parsed: serde_json::Value =
            serde_json::from_str(&String::from_utf8(out_json).unwrap()).unwrap();
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["total_items"], 3);
        assert_eq!(parsed["summary"]["high_program_residue"], 1);
        assert_eq!(parsed["summary"]["personal_data"], 1);
        assert_eq!(parsed["summary"]["medium_suspected"], 1);

        // 2) 未找到 -> 退出码 1 (EXIT_GENERAL_ERROR)
        let code_nf = execute_leftovers_with(
            &apps,
            &LeftoversArgs {
                target: "NoSuchApp".into(),
                json: false,
            },
            &backend,
            &mut Vec::new(),
            &mut Vec::new(),
        );
        assert_eq!(code_nf, EXIT_GENERAL_ERROR);
    }

    #[test]
    fn keep_user_data_vs_include_user_data_and_dry_run_readonly() {
        let (app, evaluated) = sample_evaluated_with_personal();
        let apps = vec![app];

        // 1) select_leftovers_for_cli 策略校验
        let default_ids = select_leftovers_for_cli(&evaluated, false);
        assert_eq!(default_ids, vec!["high_cache"]);
        let with_personal_ids = select_leftovers_for_cli(&evaluated, true);
        assert!(with_personal_ids.contains(&"high_cache".to_owned()));
        assert!(with_personal_ids.contains(&"personal_save".to_owned()));
        assert!(!with_personal_ids.contains(&"med_suspected".to_owned()));

        // 2) --dry-run 只读（即使非交互且无 --yes 也允许只读预览），绝不执行卸载或清理
        let backend_dry = MockRemoveBackend::new(evaluated.clone());
        let dry_args = RemoveArgs {
            target: "Demo Game".into(),
            silent: true,
            deep: true,
            keep_user_data: true,
            include_user_data: false,
            dry_run: true,
            yes: false,
            json: false,
        };
        let mut r = Cursor::new(Vec::<u8>::new());
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = execute_remove_with(
            &apps,
            &dry_args,
            &backend_dry,
            RetentionPolicy::default(),
            false,
            &mut r,
            &mut out,
            &mut err,
        );
        assert_eq!(code, EXIT_OK);
        assert!(!*backend_dry.uninstall_ran.borrow());
        assert!(backend_dry.cleanup_ids_executed.borrow().is_empty());
        let out_str = String::from_utf8(out).unwrap();
        assert!(out_str.contains("[演练模式 --dry-run]"));
        assert!(out_str.contains("[拟清理]"));
        assert!(out_str.contains("[保留]"));

        // --dry-run --json 输出结构化计划
        let dry_json_args = RemoveArgs {
            json: true,
            ..dry_args
        };
        let mut dry_json_out = Vec::new();
        assert_eq!(
            execute_remove_with(
                &apps,
                &dry_json_args,
                &backend_dry,
                RetentionPolicy::default(),
                false,
                &mut Cursor::new(Vec::<u8>::new()),
                &mut dry_json_out,
                &mut Vec::new(),
            ),
            EXIT_OK
        );
        let dry_json: serde_json::Value =
            serde_json::from_str(&String::from_utf8(dry_json_out).unwrap()).unwrap();
        assert_eq!(dry_json["dry_run"], true);
        assert_eq!(dry_json["ok"], true);
        assert_eq!(dry_json["planned_leftovers"].as_array().unwrap().len(), 3);

        // 3) --yes 默认不删个人数据；--yes --include-user-data 才纳入个人数据
        let backend_yes = MockRemoveBackend::new(evaluated.clone());
        let yes_args = RemoveArgs {
            target: "Demo Game".into(),
            silent: true,
            deep: true,
            keep_user_data: true,
            include_user_data: false,
            dry_run: false,
            yes: true,
            json: false,
        };
        let mut out_yes = Vec::new();
        let mut err_yes = Vec::new();
        assert_eq!(
            execute_remove_with(
                &apps,
                &yes_args,
                &backend_yes,
                RetentionPolicy::default(),
                false,
                &mut Cursor::new(Vec::<u8>::new()),
                &mut out_yes,
                &mut err_yes,
            ),
            EXIT_OK
        );
        assert_eq!(
            *backend_yes.cleanup_ids_executed.borrow(),
            vec!["high_cache"]
        );

        let backend_inc = MockRemoveBackend::new(evaluated);
        let inc_args = RemoveArgs {
            target: "Demo Game".into(),
            silent: true,
            deep: true,
            keep_user_data: false,
            include_user_data: true,
            dry_run: false,
            yes: true,
            json: false,
        };
        let mut out_inc = Vec::new();
        let mut err_inc = Vec::new();
        assert_eq!(
            execute_remove_with(
                &apps,
                &inc_args,
                &backend_inc,
                RetentionPolicy::default(),
                false,
                &mut Cursor::new(Vec::<u8>::new()),
                &mut out_inc,
                &mut err_inc,
            ),
            EXIT_OK
        );
        let inc_executed = backend_inc.cleanup_ids_executed.borrow();
        assert!(inc_executed.contains(&"high_cache".to_owned()));
        assert!(inc_executed.contains(&"personal_save".to_owned()));
    }

    #[test]
    fn interactive_deep_remove_prints_leftover_list_and_respects_confirmation() {
        let (app, evaluated) = sample_evaluated_with_personal();
        let apps = vec![app];
        let args = RemoveArgs {
            target: "Demo Game".into(),
            silent: true,
            deep: true,
            keep_user_data: false,
            include_user_data: false,
            dry_run: false,
            yes: false,
            json: false,
        };

        // 1) 在第一次确认取消时返回 EXIT_CANCELLED (4)
        let backend_cancel = MockRemoveBackend::new(evaluated.clone());
        let mut out_cancel = Vec::new();
        let mut err_cancel = Vec::new();
        let code_cancel = execute_remove_with(
            &apps,
            &args,
            &backend_cancel,
            RetentionPolicy::default(),
            true,
            &mut Cursor::new(b"n\n".to_vec()),
            &mut out_cancel,
            &mut err_cancel,
        );
        assert_eq!(code_cancel, EXIT_CANCELLED);
        assert!(!*backend_cancel.uninstall_ran.borrow());

        // 2) 确认卸载但在残留清单确认时拒绝 -> 打印残留清单并返回 EXIT_CANCELLED (4)
        let backend_decline_deep = MockRemoveBackend::new(evaluated.clone());
        let mut out_dec = Vec::new();
        let mut err_dec = Vec::new();
        let code_dec = execute_remove_with(
            &apps,
            &args,
            &backend_decline_deep,
            RetentionPolicy::default(),
            true,
            &mut Cursor::new(b"y\nn\n".to_vec()),
            &mut out_dec,
            &mut err_dec,
        );
        assert_eq!(code_dec, EXIT_CANCELLED);
        assert!(*backend_decline_deep.uninstall_ran.borrow());
        assert!(
            backend_decline_deep
                .cleanup_ids_executed
                .borrow()
                .is_empty()
        );
        let out_dec_str = String::from_utf8(out_dec).unwrap();
        assert!(out_dec_str.contains("[拟清理]"));
        assert!(out_dec_str.contains(r"C:\Games\DemoGame\cache"));

        // 3) 两次均确认 -> 打印残留清单并清理高置信程序残留
        let backend_ok = MockRemoveBackend::new(evaluated);
        let mut out_ok = Vec::new();
        let mut err_ok = Vec::new();
        let code_ok = execute_remove_with(
            &apps,
            &args,
            &backend_ok,
            RetentionPolicy::default(),
            true,
            &mut Cursor::new(b"y\ny\n".to_vec()),
            &mut out_ok,
            &mut err_ok,
        );
        assert_eq!(code_ok, EXIT_OK);
        assert_eq!(
            *backend_ok.cleanup_ids_executed.borrow(),
            vec!["high_cache"]
        );
    }

    #[test]
    fn undo_subcommands_work_in_isolated_temp_quarantine() {
        let dir = TempDirGuard::new("undo");
        let q_root = dir.path.join("Quarantine");
        let app_dir = dir.path.join("AppDemo");
        std::fs::create_dir_all(&app_dir).unwrap();
        let target_file = app_dir.join("data.txt");
        std::fs::write(&target_file, b"quarantine-payload").unwrap();

        let app = InstalledApp {
            key_name: "AppDemo".into(),
            name: "App Demo".into(),
            install_location: app_dir.display().to_string(),
            ..Default::default()
        };
        let mut bl = KnownFoldersBlacklist::default();
        bl.add_protected_exact_dir(&dir.path, "temp root");
        let ctx = SafetyContext::for_test(app.clone(), Vec::new(), bl);
        let ev = evaluate_leftovers(
            vec![LeftoverItem {
                id: "item1".into(),
                kind: LeftoverKind::File,
                location: LeftoverLocation::Path(target_file.clone()),
                size_bytes: 18,
                evidence: vec![Evidence::PathUnderInstallLocation],
                confidence: Confidence::High,
                data_nature: DataNature::ProgramResidue,
            }],
            &ctx,
        );
        let rep = execute_cleanup(
            CleanupPlan::from_approved(app, ev.approve_all_allowed()),
            &CleanupOptions {
                quarantine_root: Some(q_root.clone()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert!(!target_file.exists());

        // 1) undo list
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code_list = cmd_undo(
            &UndoArgs {
                action: UndoSubcommand::List { json: true },
            },
            &q_root,
            None,
            &mut out,
            &mut err,
        );
        assert_eq!(code_list, EXIT_OK);
        let list_str = String::from_utf8(out).unwrap();
        assert!(list_str.contains(&rep.manifest.tx_id));

        // 2) undo restore
        let mut out_res = Vec::new();
        let mut err_res = Vec::new();
        let code_restore = cmd_undo(
            &UndoArgs {
                action: UndoSubcommand::Restore {
                    tx_id: rep.manifest.tx_id.clone(),
                    items: vec!["item1".to_owned()],
                    overwrite: true,
                    json: true,
                },
            },
            &q_root,
            None,
            &mut out_res,
            &mut err_res,
        );
        assert_eq!(code_restore, EXIT_OK);
        assert_eq!(std::fs::read(&target_file).unwrap(), b"quarantine-payload");

        // 3) undo purge
        let mut out_purge = Vec::new();
        let mut err_purge = Vec::new();
        let code_purge = cmd_undo(
            &UndoArgs {
                action: UndoSubcommand::Purge {
                    tx_id: rep.manifest.tx_id.clone(),
                    json: true,
                },
            },
            &q_root,
            None,
            &mut out_purge,
            &mut err_purge,
        );
        assert_eq!(code_purge, EXIT_OK);
        assert!(list_transactions_in(&q_root).unwrap().is_empty());

        // 4) 不存在的事务 ID -> 退出码 1 (EXIT_GENERAL_ERROR)
        let code_missing_restore = cmd_undo(
            &UndoArgs {
                action: UndoSubcommand::Restore {
                    tx_id: "non_existent_tx".into(),
                    items: Vec::new(),
                    overwrite: false,
                    json: false,
                },
            },
            &q_root,
            None,
            &mut Vec::new(),
            &mut Vec::new(),
        );
        assert_eq!(code_missing_restore, EXIT_GENERAL_ERROR);

        let code_missing_purge = cmd_undo(
            &UndoArgs {
                action: UndoSubcommand::Purge {
                    tx_id: "non_existent_tx".into(),
                    json: false,
                },
            },
            &q_root,
            None,
            &mut Vec::new(),
            &mut Vec::new(),
        );
        assert_eq!(code_missing_purge, EXIT_GENERAL_ERROR);
    }

    #[test]
    fn locate_flag_falls_through_to_gui_mode() {
        let args = vec![
            OsString::from("uninstaller.exe"),
            OsString::from("--locate"),
            OsString::from("C:\\Apps\\Demo\\demo.exe"),
        ];
        assert_eq!(maybe_run_from_args_list(&args), None);
    }

    #[test]
    fn unlock_command_falls_through_to_fast_path() {
        let args = vec![
            OsString::from("uninstaller.exe"),
            OsString::from("unlock"),
            OsString::from("C:\\Temp\\locked.dll"),
        ];
        assert_eq!(maybe_run_from_args_list(&args), None);
    }
}
