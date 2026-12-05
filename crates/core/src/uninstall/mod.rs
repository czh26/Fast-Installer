//! 程序卸载调度与命令行解析模块。
//!
//! - [`detector`]：安装器类型指纹识别（MSI / NSIS / Inno / WiX Burn / InstallShield / Squirrel）与静默命令行构造；
//! - [`queue`]：批量串行静默/交互卸载队列引擎（占用预检、MSI 互斥锁等待与 1618 重试、分软件残留汇总与独立事务）；
//! - [`runner`]：基于 Windows Job Object 的进程树等待、MSI 互斥量探测、提权 Worker 委托与静默期兜底判定；
//! - 本模块继续导出历史公共函数 [`uninstall_command`]、[`split_command`]、[`expand_env`]，并保留已弃用的 [`launch_uninstaller`]。

pub mod detector;
pub mod queue;
pub mod runner;

pub use detector::{
    DirSignatures, InstallerKind, PeFingerprint, detect, detect_from_signals,
    extract_pe_fingerprint, extract_pe_fingerprint_from_bytes, inspect_dir_signatures,
    is_product_code_guid, silent_command, silent_command_with_pe,
};
pub use queue::{
    BatchAppCleanupOutcome, BatchAppCleanupSelection, BatchAppLeftovers, BatchBackend,
    BatchItemStatus, BatchLockerAction, BatchLockerPolicy, BatchLockerResolver, BatchQueueConfig,
    BatchQueueControl, BatchQueueEvent, BatchQueueItem, BatchQueueReport, BatchUninstallMode,
    INTERACTIVE_UNINSTALL_PROMPT, MSI_EXIT_ALREADY_RUNNING, MSI_EXIT_REBOOT_INITIATED,
    MSI_EXIT_REBOOT_REQUIRED, MSI_EXIT_SUCCESS, MSI_EXIT_USER_CANCELLED, RealBatchBackend,
    execute_batch_leftover_cleanups, map_uninstall_outcome, run_batch_queue,
    run_batch_queue_with_backend,
};
pub use runner::{
    CommandSpec, CompletionFallback, RunOptions, RunOutcome, UninstallCompletionStatus,
    UninstallError, is_msi_installer_busy, run_and_wait_tree, run_local_process_tree,
};

use windows::Win32::System::Environment::ExpandEnvironmentStringsW;
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::{HSTRING, PCWSTR, w};

use crate::model::InstalledApp;

/// 启动指定程序的卸载器（不等待其结束）。
///
/// 请改用 [`runner::run_and_wait_tree`]，以通过 Job Object 准确等待整个卸载进程树结束。
#[deprecated(note = "请改用 runner::run_and_wait_tree")]
pub fn launch_uninstaller(app: &InstalledApp) -> Result<(), String> {
    let (file, params) = uninstall_command(app)?;

    let file_h = HSTRING::from(file.as_str());
    let params_h = HSTRING::from(params.as_str());

    // SAFETY: 所有字符串参数在调用期间都有效。
    let ret = unsafe {
        ShellExecuteW(
            None,
            w!("open"),
            &file_h,
            if params.is_empty() {
                PCWSTR::null()
            } else {
                PCWSTR(params_h.as_ptr())
            },
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };

    // ShellExecute 返回值 > 32 表示成功
    let code = ret.0 as isize;
    if code > 32 {
        Ok(())
    } else {
        Err(format!(
            "启动卸载程序失败（错误码 {code}）：{file} {params}"
        ))
    }
}

/// 计算最终要执行的 `(可执行文件, 参数)`。
pub fn uninstall_command(app: &InstalledApp) -> Result<(String, String), String> {
    // MSI 程序：直接用系统目录锚定的 msiexec /x {GUID}，比注册表里的 UninstallString（常常是 /I 修改模式）更可靠且防劫持
    if app.is_msi && is_guid(&app.key_name) {
        return Ok((
            resolve_system32_exe("msiexec.exe"),
            format!("/x {}", app.key_name),
        ));
    }

    let raw = if !app.uninstall_string.is_empty() {
        &app.uninstall_string
    } else {
        &app.quiet_uninstall_string
    };
    if raw.is_empty() {
        return Err("该程序没有提供卸载命令".into());
    }

    let (file, params) = split_command(&expand_env(raw));
    Ok((file, params))
}

/// 将已知 Windows 系统可执行程序名锚定到 `%SystemRoot%\System32\<exe>`，防止 PATH / 当前目录劫持。
pub(crate) fn resolve_system32_exe(exe_name: &str) -> String {
    if let Some(sys_root) = std::env::var_os("SystemRoot").or_else(|| std::env::var_os("windir")) {
        let candidate = std::path::PathBuf::from(sys_root)
            .join("System32")
            .join(exe_name);
        if candidate.is_file() {
            return candidate.to_string_lossy().into_owned();
        }
    }
    exe_name.to_owned()
}

/// 把命令行拆成 `(可执行文件, 参数)`。
///
/// 注册表里的 UninstallString 格式五花八门：
/// - `"C:\Program Files\App\uninst.exe" /S`
/// - `C:\Program Files\App\uninst.exe /S`   ← 没加引号但路径有空格
/// - `MsiExec.exe /I{GUID}`
pub fn split_command(cmd: &str) -> (String, String) {
    let cmd = cmd.trim();

    // 1) 带引号
    if let Some(rest) = cmd.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return (rest[..end].to_owned(), rest[end + 1..].trim().to_owned());
        }
        return (rest.to_owned(), String::new());
    }

    // 2) 没引号：收集所有 ".exe" / ".bat" / ".cmd" 合法可执行边界（后跟空白或结尾），
    //    优先选择磁盘上真实存在的完整文件路径（防止目录名中偶然出现 ".exe" 片段或 C:\Program.exe 截断），
    //    若均不存在于磁盘则退回最早边界以兼容纯字符串路径解析。
    let lower = cmd.to_ascii_lowercase();
    let mut candidate_ends: Vec<usize> = Vec::new();
    for ext in [".exe", ".bat", ".cmd"] {
        let mut search_from = 0;
        while let Some(pos) = lower[search_from..].find(ext) {
            let end = search_from + pos + ext.len();
            if end == cmd.len() || cmd[end..].starts_with(char::is_whitespace) {
                candidate_ends.push(end);
            }
            search_from = end;
        }
    }
    if !candidate_ends.is_empty() {
        candidate_ends.sort_unstable();
        candidate_ends.dedup();
        if let Some(&existing_end) = candidate_ends
            .iter()
            .find(|&&end| std::path::Path::new(&cmd[..end]).is_file())
        {
            return (
                cmd[..existing_end].to_owned(),
                cmd[existing_end..].trim().to_owned(),
            );
        }
        let earliest = candidate_ends[0];
        return (
            cmd[..earliest].to_owned(),
            cmd[earliest..].trim().to_owned(),
        );
    }

    // 3) 无显式后缀但路径含空格：逐段探测磁盘上真实存在的 `<prefix>` 或 `<prefix>.exe`
    if cmd.contains('\\') || cmd.contains('/') {
        let mut ws_positions: Vec<usize> = cmd
            .char_indices()
            .filter_map(|(i, c)| c.is_whitespace().then_some(i))
            .collect();
        ws_positions.push(cmd.len());
        for &end in ws_positions.iter().rev() {
            let cand = cmd[..end].trim_end();
            if cand.is_empty() {
                continue;
            }
            let p = std::path::Path::new(cand);
            if p.is_file() {
                return (cand.to_owned(), cmd[end..].trim().to_owned());
            }
            let with_exe = format!("{cand}.exe");
            if std::path::Path::new(&with_exe).is_file() {
                return (with_exe, cmd[end..].trim().to_owned());
            }
        }
    }

    // 4) 兜底：按第一个空白拆分
    match cmd.split_once(char::is_whitespace) {
        Some((f, p)) => (f.to_owned(), p.trim().to_owned()),
        None => (cmd.to_owned(), String::new()),
    }
}

fn is_guid(s: &str) -> bool {
    s.len() == 38 && s.starts_with('{') && s.ends_with('}')
}

/// 展开 `%SystemRoot%` 之类的环境变量。
pub fn expand_env(s: &str) -> String {
    if !s.contains('%') {
        return s.to_owned();
    }
    let src = HSTRING::from(s);
    // SAFETY: 先询问所需长度，再分配缓冲区。
    unsafe {
        let needed = ExpandEnvironmentStringsW(&src, None);
        if needed == 0 {
            return s.to_owned();
        }
        let mut buf = vec![0u16; needed as usize];
        let written = ExpandEnvironmentStringsW(&src, Some(&mut buf));
        if written == 0 || written > needed {
            return s.to_owned();
        }
        String::from_utf16_lossy(&buf[..written as usize - 1]) // 去掉末尾的 \0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_quoted() {
        assert_eq!(
            split_command(r#""C:\Program Files\App\uninst.exe" /S"#),
            (r"C:\Program Files\App\uninst.exe".into(), "/S".into())
        );
    }

    #[test]
    fn split_unquoted_with_spaces() {
        assert_eq!(
            split_command(r"C:\Program Files\App\uninst.exe /S /x"),
            (r"C:\Program Files\App\uninst.exe".into(), "/S /x".into())
        );
    }

    #[test]
    fn split_msiexec() {
        assert_eq!(
            split_command("MsiExec.exe /I{1234}"),
            ("MsiExec.exe".into(), "/I{1234}".into())
        );
    }

    #[test]
    fn split_no_args() {
        assert_eq!(
            split_command(r"C:\App\uninstall.exe"),
            (r"C:\App\uninstall.exe".into(), String::new())
        );
    }

    #[test]
    fn split_unquoted_script_extensions() {
        assert_eq!(
            split_command(r"C:\Program Files\My App\uninst.bat /quiet"),
            (
                r"C:\Program Files\My App\uninst.bat".into(),
                "/quiet".into()
            )
        );
        assert_eq!(
            split_command(r#"C:\Tools\run.cmd "C:\App\a.exe""#),
            (r"C:\Tools\run.cmd".into(), r#""C:\App\a.exe""#.into())
        );
    }

    #[test]
    fn expand_env_vars() {
        let out = expand_env(r"%SystemRoot%\system32\cmd.exe");
        assert!(!out.contains('%'), "{out}");
    }
}
