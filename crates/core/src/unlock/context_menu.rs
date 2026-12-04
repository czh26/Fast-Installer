//! Explorer 经典静态右键菜单（「解除占用」）注册与移除辅助模块。
//!
//! # 注册位置选择：`HKCU\Software\Classes` vs `HKLM\Software\Classes` 与 `HasLUAShield` 权衡
//! 1. **为什么默认写入 `HKCU\Software\Classes` 而不是 `HKLM\Software\Classes`**：
//!    - Windows Shell 会自动把 `HKCU\Software\Classes` 与 `HKLM\Software\Classes` 合并呈现为 `HKEY_CLASSES_ROOT`（`HKCR`）；
//!    - 写入 `HKCU\Software\Classes\*\shell\FastUnlock` 与 `HKCU\Software\Classes\Directory\shell\FastUnlock`
//!      **完全不需要管理员权限**，用户在设置页开关时不会触发突兀的 UAC 提权弹窗，也兼容标准受限账户与便携使用场景；
//!    - 缺点是仅对当前桌面登录用户生效，若需全机所有账户统一生效才需提权写 `HKLM\Software\Classes`。
//! 2. **为什么默认不强制添加 `HasLUAShield` 盾牌图标**：
//!    - 本工具采用「`asInvoker` 极速无 UAC 启动 + 按需提权 Worker」双进程架构：右键点击「解除占用」后会直接
//!      `< 30ms` 弹出独立小窗口并立即展示 Restart Manager（普通权限）探测结果，同时保留资源管理器拖放兼容性（UIPI）；
//!    - 仅当用户在小窗口内点击「深度扫描（需要管理员）」或操作受权限限制的目标时，才按需弹出一次 UAC；
//!    - 若静态菜单入口直接挂载 `HasLUAShield`，会向用户暗示“点击立刻弹 UAC”，与本工具秒开无阻塞定位不符。
//!      （若未来单独提供“以管理员身份直接深度解除”二级菜单项，可仅在那一子项上配置 `HasLUAShield`。）

use std::path::Path;

use windows::Win32::UI::Shell::{SHCNE_ASSOCCHANGED, SHCNF_IDLIST, SHChangeNotify};
use windows_registry::{CURRENT_USER, Key};

use super::rm::UnlockError;

/// 右键菜单注册使用的默认动词子键名称。
pub const CONTEXT_MENU_VERB: &str = "FastUnlock";

/// 默认菜单显示文案（`MUIVerb`）。
pub const CONTEXT_MENU_LABEL: &str = "解除占用";

/// 生产环境默认根键（位于 `HKEY_CURRENT_USER` 下）。
pub const DEFAULT_CLASSES_ROOT: &str = r"Software\Classes";

/// Explorer 静态右键菜单当前注册状态。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextMenuStatus {
    /// 文件项（`*\shell\FastUnlock`）是否已注册
    pub file_entry_registered: bool,
    /// 目录项（`Directory\shell\FastUnlock`）是否已注册
    pub directory_entry_registered: bool,
    /// 已配置的菜单命令行（若存在）
    pub registered_command: Option<String>,
    /// 已配置的图标值（若存在）
    pub registered_icon: Option<String>,
}

impl ContextMenuStatus {
    /// 文件与目录两项均已注册时返回 `true`。
    pub fn is_fully_registered(&self) -> bool {
        self.file_entry_registered && self.directory_entry_registered
    }
}

/// 生成标准的菜单命令字符串：`"<exe_path>" unlock "%1"`。
pub fn format_unlock_shell_command(exe_path: &Path) -> String {
    format!("\"{}\" unlock \"%1\"", exe_path.display())
}

/// 生成标准的菜单图标字符串：`"<exe_path>",0`。
pub fn format_unlock_shell_icon(exe_path: &Path) -> String {
    format!("\"{}\",0", exe_path.display())
}

/// 向当前用户的 `HKCU\Software\Classes` 注册经典右键菜单「解除占用」。
pub fn register_explorer_context_menu(exe_path: &Path) -> Result<ContextMenuStatus, UnlockError> {
    register_explorer_context_menu_at(DEFAULT_CLASSES_ROOT, exe_path, true)
}

/// 从当前用户的 `HKCU\Software\Classes` 移除经典右键菜单「解除占用」。
pub fn unregister_explorer_context_menu() -> Result<(), UnlockError> {
    unregister_explorer_context_menu_at(DEFAULT_CLASSES_ROOT, true)
}

/// 查询当前用户的 `HKCU\Software\Classes` 中「解除占用」右键菜单注册状态。
pub fn query_explorer_context_menu_status() -> ContextMenuStatus {
    query_explorer_context_menu_status_at(DEFAULT_CLASSES_ROOT)
}

/// 在指定 `HKCU` 子根路径（如测试专用 `Software\FastUninstallerTest\<id>\Classes`）下写入右键菜单项。
///
/// `notify_shell` 控制是否在变更后调用 `SHChangeNotify(SHCNE_ASSOCCHANGED, ...)`；单元测试应传 `false`。
pub fn register_explorer_context_menu_at(
    hkcu_classes_root: &str,
    exe_path: &Path,
    notify_shell: bool,
) -> Result<ContextMenuStatus, UnlockError> {
    let base_clean = hkcu_classes_root.trim().trim_matches('\\');
    if base_clean.is_empty() {
        return Err(UnlockError::InvalidArgument(
            "注册表 Classes 根路径不能为空".to_owned(),
        ));
    }
    let exe_str = exe_path.to_string_lossy();
    if exe_str.trim().is_empty() {
        return Err(UnlockError::InvalidArgument(
            "可执行文件路径不能为空".to_owned(),
        ));
    }

    let command_value = format_unlock_shell_command(exe_path);
    let icon_value = format_unlock_shell_icon(exe_path);

    for target_class in ["*", "Directory"] {
        let verb_subkey = format!(r"{base_clean}\{target_class}\shell\{CONTEXT_MENU_VERB}");
        let verb_key = CURRENT_USER
            .create(&verb_subkey)
            .map_err(|e| UnlockError::Win32 {
                context: "RegCreateKeyExW(FastUnlock)",
                code: e.code().0 as u32,
                message: e.message(),
            })?;

        // 同时设置默认值与 MUIVerb，兼顾经典壳层与多语言资源显示。
        set_reg_sz(&verb_key, "", CONTEXT_MENU_LABEL, "RegSetValueExW(Default)")?;
        set_reg_sz(
            &verb_key,
            "MUIVerb",
            CONTEXT_MENU_LABEL,
            "RegSetValueExW(MUIVerb)",
        )?;
        set_reg_sz(&verb_key, "Icon", &icon_value, "RegSetValueExW(Icon)")?;

        let cmd_key = verb_key.create("command").map_err(|e| UnlockError::Win32 {
            context: "RegCreateKeyExW(FastUnlock\\command)",
            code: e.code().0 as u32,
            message: e.message(),
        })?;
        set_reg_sz(&cmd_key, "", &command_value, "RegSetValueExW(command)")?;
    }

    if notify_shell {
        notify_shell_assoc_changed();
    }

    Ok(query_explorer_context_menu_status_at(base_clean))
}

/// 从指定 `HKCU` 子根路径移除「解除占用」右键菜单项（若不存在则幂等成功）。
pub fn unregister_explorer_context_menu_at(
    hkcu_classes_root: &str,
    notify_shell: bool,
) -> Result<(), UnlockError> {
    let base_clean = hkcu_classes_root.trim().trim_matches('\\');
    if base_clean.is_empty() {
        return Err(UnlockError::InvalidArgument(
            "注册表 Classes 根路径不能为空".to_owned(),
        ));
    }

    for target_class in ["*", "Directory"] {
        let shell_subkey = format!(r"{base_clean}\{target_class}\shell");
        if let Ok(shell_key) = CURRENT_USER.options().read().write().open(&shell_subkey) {
            let _ = shell_key.remove_tree(CONTEXT_MENU_VERB);
        }
    }

    if notify_shell {
        notify_shell_assoc_changed();
    }

    Ok(())
}

/// 查询指定 `HKCU` 子根路径下「解除占用」右键菜单注册状态。
pub fn query_explorer_context_menu_status_at(hkcu_classes_root: &str) -> ContextMenuStatus {
    let base_clean = hkcu_classes_root.trim().trim_matches('\\');
    let file_verb = format!(r"{base_clean}\*\shell\{CONTEXT_MENU_VERB}");
    let dir_verb = format!(r"{base_clean}\Directory\shell\{CONTEXT_MENU_VERB}");

    let file_cmd_key = CURRENT_USER.open(format!(r"{file_verb}\command")).ok();
    let dir_cmd_key = CURRENT_USER.open(format!(r"{dir_verb}\command")).ok();

    let registered_command = file_cmd_key
        .as_ref()
        .and_then(|k| k.get_string("").ok())
        .or_else(|| dir_cmd_key.as_ref().and_then(|k| k.get_string("").ok()));
    let registered_icon = CURRENT_USER
        .open(&file_verb)
        .ok()
        .and_then(|k| k.get_string("Icon").ok());

    ContextMenuStatus {
        file_entry_registered: file_cmd_key.is_some(),
        directory_entry_registered: dir_cmd_key.is_some(),
        registered_command,
        registered_icon,
    }
}

fn set_reg_sz(
    key: &Key,
    name: &str,
    value: &str,
    context: &'static str,
) -> Result<(), UnlockError> {
    key.set_string(name, value).map_err(|e| UnlockError::Win32 {
        context,
        code: e.code().0 as u32,
        message: e.message(),
    })
}

fn notify_shell_assoc_changed() {
    // SAFETY: 标准无副作用外壳关联刷新通知。
    unsafe {
        SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, None, None);
    }
}

/// 仅供隔离测试使用的清理辅助：删除 `HKCU\Software\FastUninstallerTest\<leaf>` 测试子树。
pub fn remove_hkcu_test_subtree(leaf: &str) -> Result<(), UnlockError> {
    let clean = leaf.trim();
    if clean.is_empty()
        || clean.contains('\\')
        || clean.contains('/')
        || clean == "."
        || clean == ".."
    {
        return Err(UnlockError::InvalidArgument(format!(
            "非法的测试注册表子键名：{leaf}"
        )));
    }
    if let Ok(parent) = CURRENT_USER
        .options()
        .read()
        .write()
        .open(r"Software\FastUninstallerTest")
    {
        let _ = parent.remove_tree(clean);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    struct TestRegRootGuard {
        root_rel: String,
    }

    impl TestRegRootGuard {
        fn new(tag: &str) -> Self {
            let unique = format!(
                "p3_2_menu_{tag}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos())
            );
            let root_rel = format!(r"Software\FastUninstallerTest\{unique}");
            let _ = CURRENT_USER
                .create(&root_rel)
                .expect("创建测试注册表根失败");
            Self { root_rel }
        }

        fn classes_path(&self) -> String {
            format!(r"{}\Classes", self.root_rel)
        }
    }

    impl Drop for TestRegRootGuard {
        fn drop(&mut self) {
            if let Ok(parent) = CURRENT_USER
                .options()
                .read()
                .write()
                .open(r"Software\FastUninstallerTest")
                && let Some(leaf) = self.root_rel.rsplit('\\').next()
            {
                let _ = parent.remove_tree(leaf);
            }
        }
    }

    #[test]
    fn context_menu_registers_queries_and_unregisters_cleanly_in_isolated_hkcu_test_key() {
        let guard = TestRegRootGuard::new("basic");
        let classes_root = guard.classes_path();
        let fake_exe = PathBuf::from(r"C:\Program Files\Fast Uninstaller\uninstaller.exe");

        let before = query_explorer_context_menu_status_at(&classes_root);
        assert!(!before.is_fully_registered());

        let registered = register_explorer_context_menu_at(&classes_root, &fake_exe, false)
            .expect("注册右键菜单应当成功");
        assert!(registered.is_fully_registered());
        assert_eq!(
            registered.registered_command.as_deref(),
            Some(r#""C:\Program Files\Fast Uninstaller\uninstaller.exe" unlock "%1""#)
        );
        assert_eq!(
            registered.registered_icon.as_deref(),
            Some(r#""C:\Program Files\Fast Uninstaller\uninstaller.exe",0"#)
        );

        let star_key = CURRENT_USER
            .open(format!(r"{classes_root}\*\shell\{CONTEXT_MENU_VERB}"))
            .expect("应存在 *\\shell\\FastUnlock 键");
        assert_eq!(star_key.get_string("MUIVerb").unwrap(), CONTEXT_MENU_LABEL);
        assert_eq!(star_key.get_string("").unwrap(), CONTEXT_MENU_LABEL);

        let dir_cmd = CURRENT_USER
            .open(format!(
                r"{classes_root}\Directory\shell\{CONTEXT_MENU_VERB}\command"
            ))
            .expect("应存在 Directory\\shell\\FastUnlock\\command 键");
        assert_eq!(
            dir_cmd.get_string("").unwrap(),
            r#""C:\Program Files\Fast Uninstaller\uninstaller.exe" unlock "%1""#
        );

        unregister_explorer_context_menu_at(&classes_root, false).expect("移除右键菜单应当成功");
        let after = query_explorer_context_menu_status_at(&classes_root);
        assert!(!after.file_entry_registered);
        assert!(!after.directory_entry_registered);
        assert!(!after.is_fully_registered());
    }
}
