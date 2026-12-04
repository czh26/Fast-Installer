//! 操作日志模块：按日滚动纯文本日志记录与单文件 10MB×5 自动轮转。
//!
//! - 默认写入 `crate::cache::data_dir().join("logs")` 目录下的 `yyyy-MM-dd.log`；
//! - 单条日志以统一纯文本摘要格式记录：本地时间、软件名称、步骤、结果、可选事务 ID 及详情；
//! - 当日活跃文件达到上限（默认 10 MiB）时自动按 `.1.log` ~ `.5.log` 轮转保留最多 5 个历史分卷；
//! - 支持自定义日志目录与轮转阈值注入，方便单元测试完全隔离在临时目录中验证。

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use thiserror::Error;
use windows::Win32::System::SystemInformation::GetLocalTime;

use crate::cache::data_dir;

/// 日志目录子文件夹名。
pub const LOGS_DIR_NAME: &str = "logs";

/// 单个日志文件大小上限（10 MiB）。
pub const DEFAULT_MAX_LOG_FILE_BYTES: u64 = 10 * 1024 * 1024;

/// 单个日期最多保留的轮转备份分卷数量（5 份）。
pub const DEFAULT_MAX_LOG_BACKUPS: usize = 5;

static GLOBAL_LOGGER: OnceLock<OperationLogger> = OnceLock::new();

/// 操作日志记录过程中的错误类型。
#[derive(Debug, Error)]
pub enum LoggerError {
    /// 创建日志目录或写入日志文件失败。
    #[error("操作日志 I/O 失败：{0}")]
    Io(#[from] std::io::Error),

    /// 日志轮转阈值参数无效。
    #[error("日志配置参数无效：{0}")]
    InvalidConfig(String),
}

/// 卸载主流程中的标准操作步骤标识。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogStep {
    /// 卸载前方式评估与预检。
    Preflight,
    /// 缺失或失效卸载器风险引导。
    BrokenGuide,
    /// 卸载前文件占用进程探测。
    LockerPrecheck,
    /// 关闭占用目标安装目录的进程。
    LockerShutdown,
    /// 运行原 Win32/MSI 卸载器并等待进程树退出。
    Uninstaller,
    /// 通过 Windows PackageManager 卸载 UWP/MSIX 应用。
    UwpUninstall,
    /// 卸载器退出后的完成度判定（注册表键与安装目标核验）。
    CompletionCheck,
    /// 残留文件、快捷方式与注册表扫描。
    LeftoverScan,
    /// 零误删安全引擎裁决与 5 分组分类。
    SafetyVerdict,
    /// 用户确认清理项与删除模式。
    LeftoverConfirm,
    /// 执行事务隔离区 / 回收站 / 删除清理。
    QuarantineCleanup,
    /// 为锁定/拒访失败项登记重启后删除。
    RebootDelete,
    /// 在撤销中心执行整单或按条还原。
    UndoRestore,
    /// 其他自定义步骤名称。
    Custom(String),
}

impl LogStep {
    /// 返回用于日志文件与界面提示的简体中文步骤名称。
    pub fn label(&self) -> &str {
        match self {
            LogStep::Preflight => "卸载预检",
            LogStep::BrokenGuide => "缺失卸载器引导",
            LogStep::LockerPrecheck => "占用进程预检",
            LogStep::LockerShutdown => "关闭占用进程",
            LogStep::Uninstaller => "运行卸载器",
            LogStep::UwpUninstall => "UWP卸载",
            LogStep::CompletionCheck => "完成度判定",
            LogStep::LeftoverScan => "残留扫描",
            LogStep::SafetyVerdict => "安全裁决",
            LogStep::LeftoverConfirm => "清理确认",
            LogStep::QuarantineCleanup => "隔离清理",
            LogStep::RebootDelete => "重启后删除",
            LogStep::UndoRestore => "撤销还原",
            LogStep::Custom(s) => s.as_str(),
        }
    }
}

impl fmt::Display for LogStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// 单条操作日志的结果状态等级。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogOutcome {
    /// 普通状态信息。
    Info,
    /// 执行成功。
    Success,
    /// 存在部分警告或异常但未中止。
    Warning,
    /// 用户取消操作。
    Cancelled,
    /// 用户或策略跳过该步骤。
    Skipped,
    /// 执行失败。
    Failed,
}

impl LogOutcome {
    /// 返回简体中文结果状态文本。
    pub fn label(self) -> &'static str {
        match self {
            LogOutcome::Info => "信息",
            LogOutcome::Success => "成功",
            LogOutcome::Warning => "警告",
            LogOutcome::Cancelled => "已取消",
            LogOutcome::Skipped => "已跳过",
            LogOutcome::Failed => "失败",
        }
    }
}

impl fmt::Display for LogOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// 单条结构化操作日志输入参数。
#[derive(Debug, Clone)]
pub struct LogEntry<'a> {
    /// 关联软件显示名称。
    pub app_name: &'a str,
    /// 执行步骤。
    pub step: LogStep,
    /// 执行结果状态。
    pub outcome: LogOutcome,
    /// 关联的隔离事务 ID（未进入隔离事务阶段时为 `None`）。
    pub tx_id: Option<&'a str>,
    /// 详细说明摘要。
    pub detail: &'a str,
}

/// 线程安全的按日滚动与容量轮转操作日志记录器。
#[derive(Debug)]
pub struct OperationLogger {
    log_dir: PathBuf,
    max_file_bytes: u64,
    max_backups: usize,
    write_lock: Mutex<()>,
}

impl OperationLogger {
    /// 使用默认轮转策略（单文件 10 MiB × 5 份备份）创建指向指定目录的日志记录器。
    pub fn new(log_dir: impl Into<PathBuf>) -> Self {
        Self {
            log_dir: log_dir.into(),
            max_file_bytes: DEFAULT_MAX_LOG_FILE_BYTES,
            max_backups: DEFAULT_MAX_LOG_BACKUPS,
            write_lock: Mutex::new(()),
        }
    }

    /// 使用自定义日志目录、单文件上限字节数与最大轮转备份份数构造记录器（主要用于测试）。
    pub fn with_limits(
        log_dir: impl Into<PathBuf>,
        max_file_bytes: u64,
        max_backups: usize,
    ) -> Result<Self, LoggerError> {
        if max_file_bytes == 0 {
            return Err(LoggerError::InvalidConfig(
                "单文件最大字节数必须大于 0".to_owned(),
            ));
        }
        Ok(Self {
            log_dir: log_dir.into(),
            max_file_bytes,
            max_backups,
            write_lock: Mutex::new(()),
        })
    }

    /// 返回日志根目录路径。
    pub fn log_dir(&self) -> &Path {
        &self.log_dir
    }

    /// 返回当前本地日期对应的活跃日志文件路径（`<log_dir>\yyyy-MM-dd.log`）。
    pub fn current_file_path(&self) -> PathBuf {
        current_log_file_path_in(&self.log_dir)
    }

    /// 便捷方法：按字段直接写入一条操作日志，返回写入的当日日志文件路径。
    pub fn record(
        &self,
        app_name: &str,
        step: LogStep,
        outcome: LogOutcome,
        tx_id: Option<&str>,
        detail: &str,
    ) -> Result<PathBuf, LoggerError> {
        self.log_entry(&LogEntry {
            app_name,
            step,
            outcome,
            tx_id,
            detail,
        })
    }

    /// 便捷方法：按字段尽最大努力写入操作日志（磁盘异常时不中断调用方流程）。
    pub fn record_best_effort(
        &self,
        app_name: &str,
        step: LogStep,
        outcome: LogOutcome,
        tx_id: Option<&str>,
        detail: &str,
    ) {
        self.log_best_effort(&LogEntry {
            app_name,
            step,
            outcome,
            tx_id,
            detail,
        });
    }

    /// 将一条结构化记录原子追加写入当日日志文件，必要时先执行 10MB×5 轮转，返回实际写入的文件路径。
    pub fn log_entry(&self, entry: &LogEntry<'_>) -> Result<PathBuf, LoggerError> {
        let (date_str, timestamp) = capture_local_date_and_timestamp();
        self.log_entry_for_date(entry, &date_str, &timestamp)
    }

    /// 尽最大努力写入操作日志；若磁盘不可写则静默忽略而不中断主流程。
    pub fn log_best_effort(&self, entry: &LogEntry<'_>) {
        let _ = self.log_entry(entry);
    }

    /// 按显式日期与时间戳写入日志（供单元测试精确构造跨日或固定时间戳场景）。
    pub fn log_entry_for_date(
        &self,
        entry: &LogEntry<'_>,
        date_str: &str,
        timestamp: &str,
    ) -> Result<PathBuf, LoggerError> {
        let line = format_log_line(timestamp, entry);
        let line_bytes = line.as_bytes();

        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        fs::create_dir_all(&self.log_dir)?;

        let active_path = self.log_dir.join(format!("{date_str}.log"));
        self.rotate_if_needed(&active_path, date_str, line_bytes.len() as u64)?;

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&active_path)?;
        file.write_all(line_bytes)?;
        file.flush()?;

        Ok(active_path)
    }

    fn rotate_if_needed(
        &self,
        active_path: &Path,
        date_str: &str,
        incoming_bytes: u64,
    ) -> Result<(), LoggerError> {
        let Ok(meta) = fs::metadata(active_path) else {
            return Ok(());
        };
        let current_size = meta.len();
        if current_size == 0 || current_size.saturating_add(incoming_bytes) <= self.max_file_bytes {
            return Ok(());
        }

        if self.max_backups == 0 {
            let _ = fs::remove_file(active_path);
            return Ok(());
        }

        let oldest = self
            .log_dir
            .join(format!("{date_str}.{}.log", self.max_backups));
        if oldest.exists() {
            let _ = fs::remove_file(&oldest);
        }

        for idx in (1..self.max_backups).rev() {
            let src = self.log_dir.join(format!("{date_str}.{idx}.log"));
            let dst = self.log_dir.join(format!("{date_str}.{}.log", idx + 1));
            if src.exists() {
                if dst.exists() {
                    let _ = fs::remove_file(&dst);
                }
                fs::rename(&src, &dst)?;
            }
        }

        let first_backup = self.log_dir.join(format!("{date_str}.1.log"));
        if first_backup.exists() {
            let _ = fs::remove_file(&first_backup);
        }
        fs::rename(active_path, &first_backup)?;
        Ok(())
    }
}

/// 返回默认操作日志目录（`<data_dir>\logs`）。
pub fn default_log_dir() -> PathBuf {
    data_dir().join(LOGS_DIR_NAME)
}

/// 返回指定日志目录中今日对应的日志文件路径（`<log_dir>\yyyy-MM-dd.log`）。
pub fn current_log_file_path_in(log_dir: &Path) -> PathBuf {
    let (date_str, _) = capture_local_date_and_timestamp();
    log_dir.join(format!("{date_str}.log"))
}

/// 返回默认操作日志目录中今日对应的日志文件路径（`<data_dir>\logs\yyyy-MM-dd.log`）。
pub fn current_log_file_path() -> PathBuf {
    global_logger().current_file_path()
}

/// 返回进程级共享的默认 [`OperationLogger`] 实例。
pub fn global_logger() -> &'static OperationLogger {
    GLOBAL_LOGGER.get_or_init(|| OperationLogger::new(default_log_dir()))
}

/// 向进程级默认日志记录器写入一条操作记录。
pub fn log_operation(
    app_name: &str,
    step: LogStep,
    outcome: LogOutcome,
    tx_id: Option<&str>,
    detail: &str,
) -> Result<PathBuf, LoggerError> {
    global_logger().log_entry(&LogEntry {
        app_name,
        step,
        outcome,
        tx_id,
        detail,
    })
}

/// 尽最大努力向进程级默认日志记录器写入一条操作记录（不传播 I/O 错误）。
pub fn log_operation_best_effort(
    app_name: &str,
    step: LogStep,
    outcome: LogOutcome,
    tx_id: Option<&str>,
    detail: &str,
) {
    global_logger().log_best_effort(&LogEntry {
        app_name,
        step,
        outcome,
        tx_id,
        detail,
    });
}

fn format_log_line(timestamp: &str, entry: &LogEntry<'_>) -> String {
    let ts = sanitize_field(timestamp);
    let app = sanitize_or_dash(entry.app_name);
    let step = sanitize_or_dash(entry.step.label());
    let outcome = sanitize_or_dash(entry.outcome.label());
    let tx = entry
        .tx_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(sanitize_field)
        .unwrap_or_else(|| "-".to_owned());
    let detail = sanitize_field(entry.detail);

    if detail.is_empty() {
        format!("[{ts}] [软件={app}] [步骤={step}] [结果={outcome}] [事务ID={tx}]\r\n")
    } else {
        format!("[{ts}] [软件={app}] [步骤={step}] [结果={outcome}] [事务ID={tx}] {detail}\r\n")
    }
}

fn sanitize_or_dash(raw: &str) -> String {
    let cleaned = sanitize_field(raw);
    if cleaned.is_empty() {
        "-".to_owned()
    } else {
        cleaned
    }
}

fn sanitize_field(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.trim().chars() {
        if matches!(ch, '\r' | '\n' | '\0' | '\t') {
            if !out.ends_with(' ') {
                out.push(' ');
            }
        } else {
            out.push(ch);
        }
    }
    out.trim().to_owned()
}

fn capture_local_date_and_timestamp() -> (String, String) {
    // SAFETY: `GetLocalTime` 为无前置条件的线程安全 Win32 系统调用。
    let st = unsafe { GetLocalTime() };
    let date_str = format!("{:04}-{:02}-{:02}", st.wYear, st.wMonth, st.wDay);
    let timestamp = format!(
        "{date_str} {:02}:{:02}:{:02}.{:03}",
        st.wHour, st.wMinute, st.wSecond, st.wMilliseconds
    );
    (date_str, timestamp)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    static LOG_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempLogDir {
        path: PathBuf,
    }

    impl TempLogDir {
        fn new(tag: &str) -> Self {
            let seq = LOG_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let unique = format!(
                "fu_logger_{tag}_{}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0),
                seq
            );
            let path = std::env::temp_dir().join(unique);
            fs::create_dir_all(&path).expect("创建临时日志目录失败");
            Self { path }
        }
    }

    impl Drop for TempLogDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn writes_structured_daily_log_and_sanitizes_newlines() {
        let dir = TempLogDir::new("format");
        let logger = OperationLogger::new(&dir.path);

        let log_path = logger
            .log_entry_for_date(
                &LogEntry {
                    app_name: "Demo App\nName",
                    step: LogStep::QuarantineCleanup,
                    outcome: LogOutcome::Success,
                    tx_id: Some("20261204_120000_Demo_a1b2c3"),
                    detail: "隔离成功\r\n释放 4.2 MB",
                },
                "2026-12-04",
                "2026-12-04 12:00:00.123",
            )
            .expect("写入日志应当成功");

        assert_eq!(log_path, dir.path.join("2026-12-04.log"));
        let content = fs::read_to_string(&log_path).expect("读取日志文件失败");
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 1, "换行符应当被折叠以保持单行结构：{content}");
        let line = lines[0];
        assert!(line.contains("2026-12-04 12:00:00.123"));
        assert!(line.contains("[软件=Demo App Name]"));
        assert!(line.contains("[步骤=隔离清理]"));
        assert!(line.contains("[结果=成功]"));
        assert!(line.contains("[事务ID=20261204_120000_Demo_a1b2c3]"));
        assert!(line.contains("隔离成功 释放 4.2 MB"));
    }

    #[test]
    fn rotates_up_to_five_backups_when_exceeding_max_bytes() {
        let dir = TempLogDir::new("rotate");
        let logger = OperationLogger::with_limits(&dir.path, 160, 5).expect("创建轮转记录器失败");

        for i in 1..=12 {
            let detail = format!("第 {i:02} 次执行操作，记录足够长度以触发单文件上限轮转");
            logger
                .log_entry_for_date(
                    &LogEntry {
                        app_name: "RotateApp",
                        step: LogStep::LeftoverScan,
                        outcome: LogOutcome::Info,
                        tx_id: None,
                        detail: &detail,
                    },
                    "2026-12-04",
                    &format!("2026-12-04 12:00:{i:02}.000"),
                )
                .expect("轮转写入不应失败");
        }

        assert!(dir.path.join("2026-12-04.log").is_file());
        for idx in 1..=5 {
            assert!(
                dir.path.join(format!("2026-12-04.{idx}.log")).is_file(),
                "应当保留第 {idx} 份轮转日志"
            );
        }
        assert!(
            !dir.path.join("2026-12-04.6.log").exists(),
            "超过 5 份的旧分卷应当被淘汰"
        );

        let newest = fs::read_to_string(dir.path.join("2026-12-04.log")).unwrap();
        assert!(newest.contains("第 12 次执行操作"));
    }
}
