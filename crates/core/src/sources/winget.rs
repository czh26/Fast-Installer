//! Winget（Windows Package Manager）来源标注数据源。
//!
//! 定位（严格遵守 PLAN.md 2.2 与 P2-4 规范）：
//! - **只做「来源标注」**，不作为独立应用条目加入主列表；
//! - 通过后台低优先级执行 `winget list --source winget --accept-source-agreements`
//!   （`CREATE_NO_WINDOW`，带超时保护；若 `--source winget` 不可用则回退 `winget list --accept-source-agreements`），
//!   按 Unicode 东亚显示宽度切分列解析 `(Name, Id, Version)`，并将索引缓存至 `<cache_dir>\winget_index.bin`；
//! - 当主源（注册表 / UWP）条目匹配到 Winget 包时，附加 `["winget"]` 徽章与 `package_id`。
//!
//! # Winget 本地数据库调研结论（见 `inspect_local_state_dbs`）
//! `%LocalAppData%\Packages\Microsoft.DesktopAppInstaller_8wekyb3d8bbwe\LocalState` 下的
//! `Microsoft.Winget.Source_8wekyb3d8bbwe\installed.db`（258 KB）仅为 Winget 自身维护的
//! **Tracking Catalog**（仅记录通过 `winget install/upgrade/pin` 显式管理过的少数包），
//! 不包含用户通过独立安装包安装后再由 Winget 动态关联的软件（如 Antigravity、Bandizip、FlClash 等）；
//! 因此必须依赖 Winget 自身关联结果或后台异步 CLI 索引 + 本地磁盘缓存。

use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use unicode_width::UnicodeWidthChar;

use crate::cache::cache_dir;

use super::SourceError;

/// 创建子进程时隐藏控制台窗口（`CREATE_NO_WINDOW`）。
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Winget 索引缓存文件魔数与版本号头（`FUWG` + v1.0）。
pub const WINGET_CACHE_HEADER: [u8; 6] = *b"FUWG\x01\x00";

/// Winget 索引缓存默认文件名。
pub const WINGET_CACHE_FILE_NAME: &str = "winget_index.bin";

/// 默认 Winget 后台命令执行超时（避免异常卡死）。
pub const DEFAULT_WINGET_TIMEOUT: Duration = Duration::from_secs(20);

const MAX_CACHE_FILE_BYTES: u64 = 16 * 1024 * 1024;
static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// 解析后的单条 Winget 已安装包记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WingetEntry {
    /// Winget 展示名称。
    pub name: String,
    /// Winget 包 ID（如 `Git.Git`、`Bandisoft.Bandizip`）。
    pub id: String,
    /// 已安装版本字符串。
    pub version: String,
    /// 来源名（通常为 `winget`）。
    pub source: String,
}

/// `%LocalAppData%\...\Microsoft.DesktopAppInstaller_...\LocalState` 本地数据库检查信息（调研验证用）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WingetLocalDbInfo {
    /// `LocalState` 目录路径。
    pub local_state_dir: PathBuf,
    /// `LocalState` 目录是否存在。
    pub local_state_exists: bool,
    /// `Microsoft.Winget.Source_8wekyb3d8bbwe\installed.db` 路径及文件字节数。
    pub winget_installed_db_size: Option<u64>,
    /// `StoreEdgeFD\installed.db` 路径及文件字节数。
    pub store_installed_db_size: Option<u64>,
    /// `pinning.db` 路径及文件字节数。
    pub pinning_db_size: Option<u64>,
}

/// 返回默认 Winget 索引缓存文件路径（`<cache_dir>\winget_index.bin`）。
pub fn default_winget_cache_path() -> PathBuf {
    cache_dir().join(WINGET_CACHE_FILE_NAME)
}

/// 检查本机 `Microsoft.DesktopAppInstaller` `LocalState` 目录下的 SQLite 数据库文件情况（只读）。
pub fn inspect_local_state_dbs() -> WingetLocalDbInfo {
    let local_app_data = std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_default();
    let local_state_dir = local_app_data
        .join("Packages")
        .join("Microsoft.DesktopAppInstaller_8wekyb3d8bbwe")
        .join("LocalState");

    let file_size = |p: PathBuf| -> Option<u64> {
        fs::metadata(p)
            .ok()
            .filter(|m| m.is_file())
            .map(|m| m.len())
    };

    WingetLocalDbInfo {
        local_state_exists: local_state_dir.is_dir(),
        winget_installed_db_size: file_size(
            local_state_dir
                .join("Microsoft.Winget.Source_8wekyb3d8bbwe")
                .join("installed.db"),
        ),
        store_installed_db_size: file_size(
            local_state_dir.join("StoreEdgeFD").join("installed.db"),
        ),
        pinning_db_size: file_size(local_state_dir.join("pinning.db")),
        local_state_dir,
    }
}

/// 检测系统上是否存在可执行的 `winget.exe`。
pub fn is_winget_available() -> bool {
    resolve_winget_exe().is_some()
}

fn resolve_winget_exe() -> Option<PathBuf> {
    if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
        let windows_apps_winget = PathBuf::from(local)
            .join("Microsoft")
            .join("WindowsApps")
            .join("winget.exe");
        if windows_apps_winget.is_file() {
            return Some(windows_apps_winget);
        }
    }
    if let Some(path_env) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let candidate = dir.join("winget.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// 从磁盘加载缓存的 Winget 索引；文件不存在或损坏时静默返回空列表。
pub fn load_winget_cache(path: &Path) -> Vec<WingetEntry> {
    try_load_winget_cache(path).unwrap_or_default()
}

/// 从默认路径 `<cache_dir>\winget_index.bin` 加载缓存的 Winget 索引。
pub fn load_default_winget_cache() -> Vec<WingetEntry> {
    load_winget_cache(&default_winget_cache_path())
}

/// 严格从指定路径加载 Winget 索引缓存（校验魔数与版本号）。
pub fn try_load_winget_cache(path: &Path) -> Result<Vec<WingetEntry>, SourceError> {
    let mut file = File::open(path)?;
    let meta = file.metadata()?;
    if meta.len() > MAX_CACHE_FILE_BYTES {
        return Err(SourceError::Winget(format!(
            "winget 缓存体积过大：{} 字节",
            meta.len()
        )));
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.read_to_end(&mut bytes)?;
    if bytes.len() < WINGET_CACHE_HEADER.len() || bytes[..4] != WINGET_CACHE_HEADER[..4] {
        return Err(SourceError::Winget("winget 缓存魔数无效".to_owned()));
    }
    if bytes[4..6] != WINGET_CACHE_HEADER[4..6] {
        return Err(SourceError::Winget("winget 缓存版本号不匹配".to_owned()));
    }
    postcard::from_bytes(&bytes[WINGET_CACHE_HEADER.len()..])
        .map_err(|e| SourceError::Winget(format!("反序列化 winget 缓存失败：{e}")))
}

/// 将 Winget 索引原子写入磁盘缓存文件。
pub fn save_winget_cache(path: &Path, entries: &[WingetEntry]) -> Result<(), SourceError> {
    let payload = postcard::to_stdvec(entries)
        .map_err(|e| SourceError::Winget(format!("序列化 winget 缓存失败：{e}")))?;

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .unwrap_or("winget_index.bin");
    let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = path.with_file_name(format!("{file_name}.tmp.{}.{seq}", std::process::id()));

    let write_res = (|| -> Result<(), std::io::Error> {
        let mut f = File::create(&tmp_path)?;
        f.write_all(&WINGET_CACHE_HEADER)?;
        f.write_all(&payload)?;
        f.flush()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(SourceError::Io(e));
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(SourceError::Io(e));
    }
    Ok(())
}

/// 在后台低优先级运行 `winget list` 并更新 `<cache_dir>\winget_index.bin`；
/// 若本机未安装 `winget` 则优雅返回空列表。
pub fn refresh_winget_index(
    cache_path: Option<&Path>,
    timeout: Duration,
) -> Result<Vec<WingetEntry>, SourceError> {
    let Some(winget_exe) = resolve_winget_exe() else {
        return Ok(Vec::new());
    };

    // 优先查询本地索引化较好的 `--source winget`（通常 ~1s 完成，且避免卡在远程 msstore REST）；
    // 若自定义环境未配置名为 `winget` 的源而失败，则回退全量 `winget list --accept-source-agreements`。
    let started = Instant::now();
    let entries = match run_winget_list_command(
        &winget_exe,
        &[
            "list",
            "--source",
            "winget",
            "--accept-source-agreements",
            "--disable-interactivity",
        ],
        timeout,
    ) {
        Ok(list) if !list.is_empty() => list,
        _ => {
            let remaining = timeout.saturating_sub(started.elapsed());
            if remaining < Duration::from_secs(2) {
                return Ok(Vec::new());
            }
            run_winget_list_command(
                &winget_exe,
                &[
                    "list",
                    "--accept-source-agreements",
                    "--disable-interactivity",
                ],
                remaining,
            )
            .unwrap_or_default()
        }
    };

    if !entries.is_empty()
        && let Some(path) = cache_path
    {
        let _ = save_winget_cache(path, &entries);
    }

    Ok(entries)
}

fn run_winget_list_command(
    winget_exe: &Path,
    args: &[&str],
    timeout: Duration,
) -> Result<Vec<WingetEntry>, SourceError> {
    let mut child = Command::new(winget_exe)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| SourceError::Winget(format!("启动 winget 进程失败：{e}")))?;

    let stdout_handle = child.stdout.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            buf
        })
    });

    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let raw_bytes = stdout_handle
                    .and_then(|h| h.join().ok())
                    .unwrap_or_default();
                if !status.success() && raw_bytes.is_empty() {
                    return Ok(Vec::new());
                }
                let text = String::from_utf8_lossy(&raw_bytes);
                return Ok(parse_winget_list_output(&text));
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(SourceError::Winget(format!(
                        "winget list 执行超时（>{}s）",
                        timeout.as_secs()
                    )));
                }
                std::thread::sleep(Duration::from_millis(40));
            }
            Err(e) => {
                let _ = child.kill();
                return Err(SourceError::Winget(format!("等待 winget 进程失败：{e}")));
            }
        }
    }
}

/// 解析 `winget list` 标准输出文本为 [`WingetEntry`] 列表。
///
/// 关键处理：
/// 1. 清理控制台 `\r` 进度动画帧覆写，仅保留每行最后一个 `\r` 之后的有效文本；
/// 2. 通过 `---...` 分隔线定位表头，按 Unicode 东亚显示宽度（CJK 字符宽度为 2）提取各列起始位置；
/// 3. 过滤掉未关联到 Winget 仓库的内部伪 ID（`ARP\*` 与 `MSIX\*`），避免误打 `[winget]` 徽章。
pub fn parse_winget_list_output(output: &str) -> Vec<WingetEntry> {
    let cleaned_lines: Vec<&str> = output
        .lines()
        .map(|line| line.rsplit('\r').next().unwrap_or(line))
        .collect();

    let Some(sep_idx) = cleaned_lines.iter().position(|line| {
        let trimmed = line.trim();
        trimmed.len() >= 20 && trimmed.bytes().all(|b| b == b'-')
    }) else {
        return Vec::new();
    };
    if sep_idx == 0 {
        return Vec::new();
    }

    let header_line = cleaned_lines[sep_idx - 1];
    let Some(cols) = detect_winget_columns(header_line) else {
        return Vec::new();
    };

    let mut entries = Vec::new();
    for line in &cleaned_lines[sep_idx + 1..] {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // 跳过底部提示行（如 "2 个升级可用。" 或非表格尾部说明）
        if cols.id_start > display_width(line) {
            continue;
        }

        let name = slice_by_display_width(line, 0, Some(cols.id_start))
            .trim()
            .to_owned();
        let id_raw = slice_by_display_width(line, cols.id_start, cols.version_start)
            .trim()
            .to_owned();
        if name.is_empty() || id_raw.is_empty() || id_raw.contains(' ') {
            continue;
        }
        if id_raw.starts_with(r"ARP\") || id_raw.starts_with(r"MSIX\") {
            continue;
        }

        let version_end = cols.available_start.or(cols.source_start);
        let version = match cols.version_start {
            Some(vs) => slice_by_display_width(line, vs, version_end)
                .trim()
                .to_owned(),
            None => String::new(),
        };
        let source = match cols.source_start {
            Some(ss) => slice_by_display_width(line, ss, None).trim().to_owned(),
            None => "winget".to_owned(),
        };

        entries.push(WingetEntry {
            name,
            id: id_raw,
            version,
            source,
        });
    }

    entries
}

#[derive(Debug, Clone, Copy)]
struct WingetColumns {
    id_start: usize,
    version_start: Option<usize>,
    available_start: Option<usize>,
    source_start: Option<usize>,
}

fn detect_winget_columns(header: &str) -> Option<WingetColumns> {
    let mut tokens = Vec::new();
    let mut in_word = false;
    let mut word_start_byte = 0usize;
    let mut word_start_width = 0usize;
    let mut cur_width = 0usize;

    for (idx, ch) in header.char_indices() {
        let w = char_display_width(ch);
        if ch.is_whitespace() {
            if in_word {
                tokens.push((&header[word_start_byte..idx], word_start_width));
                in_word = false;
            }
        } else if !in_word {
            word_start_byte = idx;
            word_start_width = cur_width;
            in_word = true;
        }
        cur_width += w;
    }
    if in_word {
        tokens.push((&header[word_start_byte..], word_start_width));
    }

    if tokens.len() < 2 {
        return None;
    }

    let mut id_start = None;
    let mut version_start = None;
    let mut available_start = None;
    let mut source_start = None;

    for &(tok, col_w) in &tokens[1..] {
        if id_start.is_none() && (tok.eq_ignore_ascii_case("ID") || tok == "Id") {
            id_start = Some(col_w);
        } else if version_start.is_none() && (tok.eq_ignore_ascii_case("Version") || tok == "版本")
        {
            version_start = Some(col_w);
        } else if available_start.is_none()
            && (tok.eq_ignore_ascii_case("Available") || tok == "可用")
        {
            available_start = Some(col_w);
        } else if source_start.is_none() && (tok.eq_ignore_ascii_case("Source") || tok == "源") {
            source_start = Some(col_w);
        }
    }

    // 若本地化语言表头名称未知，回退到按顺序的第 2/3/4/5 列位置
    let id_col = id_start.or_else(|| tokens.get(1).map(|t| t.1))?;
    let ver_col = version_start.or_else(|| tokens.get(2).map(|t| t.1));

    Some(WingetColumns {
        id_start: id_col,
        version_start: ver_col,
        available_start,
        source_start,
    })
}

fn char_display_width(ch: char) -> usize {
    UnicodeWidthChar::width(ch).unwrap_or(1)
}

fn display_width(s: &str) -> usize {
    s.chars().map(char_display_width).sum()
}

fn slice_by_display_width(s: &str, start_col: usize, end_col: Option<usize>) -> &str {
    let mut cur_col = 0usize;
    let mut byte_start = s.len();
    let mut byte_end = s.len();
    let mut found_start = false;

    for (idx, ch) in s.char_indices() {
        let w = char_display_width(ch);
        if !found_start && cur_col >= start_col {
            byte_start = idx;
            found_start = true;
        }
        if let Some(end) = end_col
            && cur_col >= end
        {
            byte_end = idx;
            break;
        }
        cur_col += w;
    }

    if !found_start {
        return "";
    }
    &s[byte_start..byte_end.max(byte_start)]
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let unique = format!(
                "fu_p2_4_winget_{tag}_{}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0),
                TEST_SEQ.fetch_add(1, Ordering::Relaxed)
            );
            let path = std::env::temp_dir().join(unique);
            fs::create_dir_all(&path).expect("创建 Winget 测试目录失败");
            Self { path }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn parse_winget_list_handles_cjk_widths_spinners_and_filters_arp() {
        let sample = concat!(
            "   - \r   \\ \r   | \r",
            "名称                                                               ID                                     版本              可用\n",
            "-----------------------------------------------------------------------------------------------------------------------------------------------\n",
            "Antigravity 2.37.0                                                 Google.Antigravity                     2.37.0            \n",
            "微信                                                               Tencent.WeChat.Universal               4.1.15.53         4.2.1.11\n",
            "微信开发者工具 2.02.2609250                                        Tencent.WeixinDevTools                 2.02.2609250      2.02.2611301\n",
            "Google Chrome                                                      ARP\\User\\X64\\Google Chrome            158.0.8127.91     \n",
            "AV1 Video Extension                                                MSIX\\Microsoft.AV1VideoExtension_2.0   2.0.35.0          \n",
        );

        let parsed = parse_winget_list_output(sample);
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].name, "Antigravity 2.37.0");
        assert_eq!(parsed[0].id, "Google.Antigravity");
        assert_eq!(parsed[0].version, "2.37.0");

        assert_eq!(parsed[1].name, "微信");
        assert_eq!(parsed[1].id, "Tencent.WeChat.Universal");
        assert_eq!(parsed[1].version, "4.1.15.53");

        assert_eq!(parsed[2].name, "微信开发者工具 2.02.2609250");
        assert_eq!(parsed[2].id, "Tencent.WeixinDevTools");
        assert_eq!(parsed[2].version, "2.02.2609250");
    }

    #[test]
    fn winget_cache_roundtrip() {
        let dir = TempDirGuard::new("cache");
        let cache_file = dir.path.join("winget_index.bin");
        let entries = vec![WingetEntry {
            name: "Git".into(),
            id: "Git.Git".into(),
            version: "2.55.0.5".into(),
            source: "winget".into(),
        }];
        save_winget_cache(&cache_file, &entries).unwrap();
        let loaded = try_load_winget_cache(&cache_file).unwrap();
        assert_eq!(loaded, entries);
    }

    #[test]
    fn inspect_host_winget_local_state_readonly() {
        let info = inspect_local_state_dbs();
        println!(
            "[P2-4 Winget LocalState 调研] local_state_exists={}, winget_installed_db={:?}, store_db={:?}, pinning_db={:?}, winget_available={}",
            info.local_state_exists,
            info.winget_installed_db_size,
            info.store_installed_db_size,
            info.pinning_db_size,
            is_winget_available()
        );
    }
}
