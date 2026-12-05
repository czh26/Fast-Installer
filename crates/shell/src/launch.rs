//! 轻量级路径解析、Shell 选中项提取与异步进程启动模块。
//!
//! 本模块有意不依赖 `uninstaller-core` 或 `slint`，仅使用 Win32 基础 API
//! 完成命令拼接与 `CreateProcessW` 异步拉起，绝不阻塞 `explorer.exe` UI 线程。

use std::ffi::c_void;
use std::mem::size_of;
use std::path::{Path, PathBuf};

use windows::Win32::Foundation::{
    CloseHandle, E_INVALIDARG, ERROR_FILE_NOT_FOUND, HANDLE, HMODULE,
};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::LibraryLoader::{
    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
    GetModuleFileNameW, GetModuleHandleExW,
};
use windows::Win32::System::SystemServices::SFGAO_FILESYSTEM;
use windows::Win32::System::Threading::{
    CREATE_NEW_PROCESS_GROUP, CreateProcessW, DETACHED_PROCESS, PROCESS_INFORMATION, STARTUPINFOW,
};
use windows::Win32::UI::Shell::{IShellItemArray, SHStrDupW, SIGDN_FILESYSPATH};
use windows::core::{Error, HRESULT, PCWSTR, PWSTR, Result};

/// 默认主程序文件名（与 `uninstaller_shell.dll` 同目录部署）。
pub const UNINSTALLER_EXE_NAME: &str = "uninstaller.exe";

/// Win32 `CreateProcessW` 命令行字符上限（含结尾 NUL）。
const MAX_CREATE_PROCESS_CMD_CHARS: usize = 32_767;

/// 单批命令行切分时的安全 UTF-16 码元上限（预留 NUL 与前缀余量）。
pub const MAX_CMDLINE_UTF16_UNITS: usize = 32_000;

/// 单次从 `IShellItemArray` 提取路径的上限，防止异常上下文耗尽内存。
const MAX_SHELL_ITEMS: u32 = 4096;

/// RAII 包装：自动释放 `CoTaskMemAlloc` / `SHStrDupW` / `IShellItem::GetDisplayName` 分配的字符串内存。
struct CoTaskMemWideGuard(PWSTR);

impl Drop for CoTaskMemWideGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` 来自 `IShellItem::GetDisplayName(SIGDN_FILESYSPATH)` 的 COM 任务内存分配。
            unsafe {
                CoTaskMemFree(Some(self.0.0.cast::<c_void>()));
            }
            self.0 = PWSTR::null();
        }
    }
}

/// RAII 包装：确保 `CreateProcessW` 返回的进程与线程句柄在任何路径下都立即关闭。
struct OwnedProcessHandle(HANDLE);

impl Drop for OwnedProcessHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            // SAFETY: `self.0` 为 `CreateProcessW` 返回的有效内核对象句柄，仅在 `Drop` 关闭一次。
            unsafe {
                let _ = CloseHandle(self.0);
            }
            self.0 = HANDLE::default();
        }
    }
}

/// 使用 `SHStrDupW` 为 COM 出参分配 `CoTaskMem` UTF-16 字符串。
pub(crate) fn alloc_co_task_wide(text: &str) -> Result<PWSTR> {
    let wide: Vec<u16> = text
        .encode_utf16()
        .filter(|&u| u != 0)
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `wide` 为以 NUL 结尾的有效只读 UTF-16 缓冲区，`SHStrDupW` 通过 `CoTaskMemAlloc` 复制。
    unsafe { SHStrDupW(PCWSTR(wide.as_ptr())) }
}

/// 解析当前模块（`uninstaller_shell.dll` 或测试宿主）的完整磁盘路径。
pub fn resolve_current_module_path() -> Result<PathBuf> {
    let mut hmod = HMODULE::default();
    let fn_addr = resolve_current_module_path as *const () as *const u16;
    let flags =
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT;

    // SAFETY: `fn_addr` 指向当前已加载模块代码段中的静态函数地址；搭配 `UNCHANGED_REFCOUNT`
    // 不会增加模块引用计数，亦不会跨线程卸载当前正在执行的代码页。
    unsafe {
        GetModuleHandleExW(flags, PCWSTR(fn_addr), &mut hmod)?;
    }

    let mut buf_len = 512usize;
    loop {
        let mut buf = vec![0u16; buf_len];
        // SAFETY: `hmod` 为上述有效模块句柄，`buf` 为可写 UTF-16 切片。
        let written = unsafe { GetModuleFileNameW(Some(hmod), &mut buf) } as usize;
        if written == 0 {
            return Err(Error::from_thread());
        }
        if written < buf_len || buf_len >= MAX_CREATE_PROCESS_CMD_CHARS {
            let s = String::from_utf16_lossy(&buf[..written]);
            return Ok(PathBuf::from(s));
        }
        buf_len = (buf_len * 2).min(MAX_CREATE_PROCESS_CMD_CHARS);
    }
}

/// 从模块路径推导同级目录下的 `uninstaller.exe` 路径。
pub fn resolve_sibling_exe_path(module_path: &Path) -> Option<PathBuf> {
    let parent = module_path.parent()?;
    if parent.as_os_str().is_empty() {
        return None;
    }
    Some(parent.join(UNINSTALLER_EXE_NAME))
}

/// 获取与当前 DLL 同目录的主程序 `uninstaller.exe` 路径。
pub fn resolve_uninstaller_exe_path() -> Result<PathBuf> {
    let module_path = resolve_current_module_path()?;
    resolve_sibling_exe_path(&module_path)
        .ok_or_else(|| Error::from_hresult(HRESULT::from(ERROR_FILE_NOT_FOUND)))
}

/// 构造 `GetIcon` 返回的图标位置字符串：`<path-to-uninstaller.exe>,0`。
pub fn format_icon_location(exe_path: &Path) -> String {
    format!("{},0", exe_path.display())
}

/// 按 Windows `CommandLineToArgvW` 规则安全转义单个命令行参数。
///
/// 特别处理路径末尾反斜杠（如 `C:\`），避免闭合引号被转义成字面量 `"`。
pub fn quote_windows_arg(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 4);
    out.push('"');
    let mut backslashes = 0usize;

    for ch in arg.chars() {
        if ch == '\0' {
            continue;
        }
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            out.push(ch);
            backslashes = 0;
        }
    }

    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// 构造「解除占用」单条命令行：`"uninstaller.exe" unlock "<p1>" "<p2>" ...`。
pub fn build_unlock_command_line(exe_path: &Path, paths: &[PathBuf]) -> Option<String> {
    build_unlock_command_lines(exe_path, paths)
        .into_iter()
        .next()
}

/// 构造一条或多条「解除占用」命令行，当超长多选超出 `MAX_CMDLINE_UTF16_UNITS` 时自动分批，
/// 配合主程序 250ms 多选命名管道合并到同一个解锁窗口。
pub fn build_unlock_command_lines(exe_path: &Path, paths: &[PathBuf]) -> Vec<String> {
    if paths.is_empty() {
        return Vec::new();
    }
    let exe_str = exe_path.to_string_lossy();
    if exe_str.trim().is_empty() {
        return Vec::new();
    }
    let base = format!("{} unlock", quote_windows_arg(&exe_str));
    let base_utf16 = base.encode_utf16().count();
    let mut batches = Vec::new();
    let mut current = base.clone();
    let mut current_utf16 = base_utf16;
    let mut batch_args = 0usize;

    for path in paths {
        let p_str = path.to_string_lossy();
        if p_str.trim().is_empty() {
            continue;
        }
        let quoted = quote_windows_arg(&p_str);
        let addition_utf16 = 1 + quoted.encode_utf16().count();
        if batch_args > 0 && current_utf16 + addition_utf16 > MAX_CMDLINE_UTF16_UNITS {
            batches.push(current);
            current = base.clone();
            current_utf16 = base_utf16;
            batch_args = 0;
        }
        current.push(' ');
        current.push_str(&quoted);
        current_utf16 += addition_utf16;
        batch_args += 1;
    }

    if batch_args > 0 {
        batches.push(current);
    }
    batches
}

/// 构造「使用 Fast Uninstaller 卸载」定位命令行：`"uninstaller.exe" --locate "<p1>"`。
pub fn build_locate_command_line(exe_path: &Path, path: &Path) -> Option<String> {
    let exe_str = exe_path.to_string_lossy();
    let target_str = path.to_string_lossy();
    if exe_str.trim().is_empty() || target_str.trim().is_empty() {
        return None;
    }
    Some(format!(
        "{} --locate {}",
        quote_windows_arg(&exe_str),
        quote_windows_arg(&target_str)
    ))
}

/// 快速判定 `IShellItemArray` 中是否至少包含一个文件系统条目（仅检查 PIDL 的 `SFGAO_FILESYSTEM` 属性）。
///
/// 供 `IExplorerCommand::GetState(..., fOkToBeSlow = FALSE)` 在资源管理器 UI 线程调用，
/// 避免调用 `GetDisplayName(SIGDN_FILESYSPATH)` 触发离线 SMB 共享或云占位符同步阻塞 Explorer。
pub(crate) fn has_filesystem_item_fast(items: Option<&IShellItemArray>) -> Result<bool> {
    let Some(array) = items else {
        return Ok(false);
    };
    // SAFETY: `array` 为有效的 `IShellItemArray` 接口引用。
    let count = unsafe { array.GetCount()? }.min(MAX_SHELL_ITEMS);
    for idx in 0..count {
        // SAFETY: `idx < count` 在合法索引范围内。
        let Ok(item) = (unsafe { array.GetItemAt(idx) }) else {
            continue;
        };
        // SAFETY: 仅查询缓存的 `SFGAO_FILESYSTEM` 位标志，不触发网络或磁盘解析。
        if let Ok(attrs) = unsafe { item.GetAttributes(SFGAO_FILESYSTEM) }
            && (attrs & SFGAO_FILESYSTEM).0 != 0
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// 从 Explorer 传入的 `IShellItemArray` 中提取所有真实文件系统路径（`SIGDN_FILESYSPATH`）。
///
/// 虚拟节点（无文件系统路径）会被安全跳过；`max_items = Some(1)` 时在取得首个有效路径后立即停止。
pub(crate) fn extract_paths_from_shell_item_array(
    items: Option<&IShellItemArray>,
    max_items: Option<usize>,
) -> Result<Vec<PathBuf>> {
    let Some(array) = items else {
        return Ok(Vec::new());
    };
    if max_items == Some(0) {
        return Ok(Vec::new());
    }

    // SAFETY: `array` 为有效的 `IShellItemArray` 接口引用。
    let count = unsafe { array.GetCount()? }.min(MAX_SHELL_ITEMS);
    let mut paths = Vec::with_capacity((count as usize).min(max_items.unwrap_or(count as usize)));

    for idx in 0..count {
        // SAFETY: `idx < count` 在合法索引范围内。
        let Ok(item) = (unsafe { array.GetItemAt(idx) }) else {
            continue;
        };
        // SAFETY: `SIGDN_FILESYSPATH` 返回 `CoTaskMemAlloc` 分配的 UTF-16 路径，由守卫负责释放。
        let Ok(raw_pwstr) = (unsafe { item.GetDisplayName(SIGDN_FILESYSPATH) }) else {
            continue;
        };
        let guard = CoTaskMemWideGuard(raw_pwstr);
        if guard.0.is_null() {
            continue;
        }
        // SAFETY: `guard.0` 为 `GetDisplayName` 返回的以 NUL 结尾的 UTF-16 字符串。
        let path_str = unsafe { guard.0.to_string() }.unwrap_or_default();
        if !path_str.trim().is_empty() {
            paths.push(PathBuf::from(path_str));
            if let Some(limit) = max_items
                && paths.len() >= limit
            {
                break;
            }
        }
    }

    Ok(paths)
}

/// 通过 `CreateProcessW` 异步拉起子进程并立即释放句柄，绝不等待或阻塞 Explorer。
pub fn spawn_uninstaller_async(exe_path: &Path, command_line: &str) -> Result<()> {
    if !exe_path.is_file() {
        return Err(Error::from_hresult(HRESULT::from(ERROR_FILE_NOT_FOUND)));
    }

    let app_wide: Vec<u16> = exe_path
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut cmd_wide: Vec<u16> = command_line
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    if cmd_wide.len() > MAX_CREATE_PROCESS_CMD_CHARS {
        return Err(Error::from_hresult(E_INVALIDARG));
    }

    let cwd_wide: Option<Vec<u16>> =
        exe_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| {
                p.as_os_str()
                    .to_string_lossy()
                    .encode_utf16()
                    .chain(std::iter::once(0))
                    .collect()
            });
    let cwd_pcwstr = match cwd_wide.as_ref() {
        Some(buf) => PCWSTR(buf.as_ptr()),
        None => PCWSTR::null(),
    };

    let startup = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut proc_info = PROCESS_INFORMATION::default();

    // SAFETY: `app_wide` 为以 NUL 结尾的只读可执行路径，`cmd_wide` 为可变 NUL 结尾命令行缓冲，
    // `cwd_pcwstr` 若非空则指向有效的 NUL 结尾工作目录，`startup` 与 `proc_info` 均已在当前栈帧初始化；
    // 创建后立即由 RAII 守卫关闭内核句柄，绝不等待子进程结束。
    unsafe {
        CreateProcessW(
            PCWSTR(app_wide.as_ptr()),
            Some(PWSTR(cmd_wide.as_mut_ptr())),
            None,
            None,
            false,
            DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP,
            None,
            cwd_pcwstr,
            &startup,
            &mut proc_info,
        )?;
    }

    let _proc_guard = OwnedProcessHandle(proc_info.hProcess);
    let _thread_guard = OwnedProcessHandle(proc_info.hThread);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_sibling_and_missing_exe_error_behave_safely() {
        assert_eq!(
            resolve_sibling_exe_path(Path::new(r"C:\Apps\FastUninstaller\uninstaller_shell.dll")),
            Some(PathBuf::from(r"C:\Apps\FastUninstaller\uninstaller.exe"))
        );
        assert_eq!(
            resolve_sibling_exe_path(Path::new("uninstaller_shell.dll")),
            None
        );

        assert_eq!(quote_windows_arg("a\0b"), r#""ab""#);

        let missing = std::env::temp_dir().join(format!(
            "fu_nonexistent_{}_{}.exe",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let err = spawn_uninstaller_async(&missing, r#""uninstaller.exe" --locate "C:\foo""#)
            .expect_err("缺失目标可执行文件应返回错误而非 panic");
        assert_eq!(err.code(), HRESULT::from(ERROR_FILE_NOT_FOUND));
    }
}
