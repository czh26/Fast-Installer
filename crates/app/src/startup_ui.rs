//! 启动项管理器与 Explorer 右键菜单管理器 UI 映射及过滤/统计控制器。

use uninstaller_core::model::SignatureStatus;
use uninstaller_core::startup::{ContextMenuItem, StartupItem, StartupSourceKind};

/// 供 UI 显示过滤后的启动项计数统计。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StartupSummaryCounts {
    pub total: usize,
    pub enabled: usize,
    pub disabled: usize,
    pub broken: usize,
}

/// 供 UI 显示过滤后的右键菜单计数统计。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ContextMenuSummaryCounts {
    pub total: usize,
    pub enabled: usize,
    pub broken: usize,
}

/// 按标签筛选与关键词过滤启动项，返回保留的原切片下标列表。
///
/// `source_filter`:
/// - `0`: 全部
/// - `1`: 注册表启动
/// - `2`: 启动文件夹
/// - `3`: 计划任务
/// - `4`: 系统服务
/// - `5`: 仅看已启用
/// - `6`: 仅看断链无效目标
pub fn filter_startup_indices(
    items: &[StartupItem],
    source_filter: i32,
    query: &str,
) -> Vec<usize> {
    let q = query.trim().to_ascii_lowercase();
    let mut out = Vec::new();
    for (idx, item) in items.iter().enumerate() {
        let matches_filter = match source_filter {
            1 => item.source_kind == StartupSourceKind::RegistryRun,
            2 => item.source_kind == StartupSourceKind::StartupFolder,
            3 => item.source_kind == StartupSourceKind::ScheduledTask,
            4 => item.source_kind == StartupSourceKind::AutoService,
            5 => item.enabled,
            6 => !item.target_exists,
            _ => true,
        };
        if !matches_filter {
            continue;
        }
        if !q.is_empty() {
            let hay_name = item.name.to_ascii_lowercase();
            let hay_cmd = item.command.to_ascii_lowercase();
            let hay_pub = item
                .publisher
                .as_deref()
                .unwrap_or_default()
                .to_ascii_lowercase();
            let hay_app = item
                .associated_app_name
                .as_deref()
                .unwrap_or_default()
                .to_ascii_lowercase();
            let hay_src = item.source_label.to_ascii_lowercase();
            if !hay_name.contains(&q)
                && !hay_cmd.contains(&q)
                && !hay_pub.contains(&q)
                && !hay_app.contains(&q)
                && !hay_src.contains(&q)
            {
                continue;
            }
        }
        out.push(idx);
    }
    out
}

/// 汇总全量启动项各状态计数。
pub fn summarize_startup_items(items: &[StartupItem]) -> StartupSummaryCounts {
    let mut counts = StartupSummaryCounts {
        total: items.len(),
        ..Default::default()
    };
    for it in items {
        if it.enabled {
            counts.enabled += 1;
        } else {
            counts.disabled += 1;
        }
        if !it.target_exists {
            counts.broken += 1;
        }
    }
    counts
}

/// 按类型/作用域与关键词过滤 Explorer 右键菜单扩展，返回原切片下标列表。
///
/// `filter_mode`:
/// - `0`: 全部
/// - `1`: 静态菜单 (shell)
/// - `2`: COM 扩展 (shellex)
/// - `3`: 仅看断链/失效项
/// - `4`: 当前用户 (HKCU)
/// - `5`: 所有用户 (HKLM)
pub fn filter_context_menu_indices(
    items: &[ContextMenuItem],
    filter_mode: i32,
    query: &str,
) -> Vec<usize> {
    let q = query.trim().to_ascii_lowercase();
    let mut out = Vec::new();
    for (idx, item) in items.iter().enumerate() {
        let matches_filter = match filter_mode {
            1 => item.kind == uninstaller_core::startup::ContextMenuKind::StaticShell,
            2 => item.kind == uninstaller_core::startup::ContextMenuKind::ComHandler,
            3 => item.is_broken,
            4 => item.scope == uninstaller_core::startup::ContextMenuScope::CurrentUser,
            5 => item.scope == uninstaller_core::startup::ContextMenuScope::AllUsers,
            _ => true,
        };
        if !matches_filter {
            continue;
        }
        if !q.is_empty() {
            let hay_label = item.label.to_ascii_lowercase();
            let hay_key = item.key_name.to_ascii_lowercase();
            let hay_raw = item.raw_target.to_ascii_lowercase();
            let hay_pub = item
                .publisher
                .as_deref()
                .unwrap_or_default()
                .to_ascii_lowercase();
            let hay_app = item
                .associated_app_name
                .as_deref()
                .unwrap_or_default()
                .to_ascii_lowercase();
            let hay_cont = item.container_label.to_ascii_lowercase();
            if !hay_label.contains(&q)
                && !hay_key.contains(&q)
                && !hay_raw.contains(&q)
                && !hay_pub.contains(&q)
                && !hay_app.contains(&q)
                && !hay_cont.contains(&q)
            {
                continue;
            }
        }
        out.push(idx);
    }
    out
}

/// 汇总右键菜单条目计数。
pub fn summarize_context_menu_items(items: &[ContextMenuItem]) -> ContextMenuSummaryCounts {
    let mut counts = ContextMenuSummaryCounts {
        total: items.len(),
        ..Default::default()
    };
    for it in items {
        if it.enabled {
            counts.enabled += 1;
        }
        if it.is_broken {
            counts.broken += 1;
        }
    }
    counts
}

/// 将 [`SignatureStatus`] + 发布者格式化为面向用户展示的简体中文字符串。
pub fn format_signature_label(status: SignatureStatus, publisher: Option<&str>) -> String {
    match (status, publisher) {
        (SignatureStatus::Valid, Some(p)) if !p.trim().is_empty() => format!("已签名 · {p}"),
        (SignatureStatus::Valid, _) => "有效数字签名".to_owned(),
        (SignatureStatus::Unsigned, _) => "未签名".to_owned(),
        (SignatureStatus::Invalid, _) => "签名无效/已破坏".to_owned(),
        (SignatureStatus::Unknown, Some(p)) if !p.trim().is_empty() => p.to_owned(),
        (SignatureStatus::Unknown, _) => "未校验".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uninstaller_core::ipc::{RegistryHive, RegistryView};
    use uninstaller_core::model::LeftoverLocation;
    use uninstaller_core::startup::{ContextMenuKind, ContextMenuScope};

    #[test]
    fn filters_startup_and_context_menu_items_cleanly() {
        let items = vec![
            StartupItem {
                id: "1".into(),
                name: "FastHelper".into(),
                command: r"C:\Apps\FastHelper\helper.exe".into(),
                target_path: None,
                target_exists: true,
                publisher: Some("Acme Corp".into()),
                signature_status: SignatureStatus::Valid,
                associated_app_name: Some("Fast Suite".into()),
                enabled: true,
                source_label: "当前用户注册表 Run".into(),
                source_kind: StartupSourceKind::RegistryRun,
                location: LeftoverLocation::Registry {
                    hive: RegistryHive::Hkcu,
                    view: RegistryView::Native64,
                    key_path: r"Software\Microsoft\Windows\CurrentVersion\Run".into(),
                    value_name: Some("FastHelper".into()),
                },
                needs_elevation: false,
                approved_key: None,
                approved_value_name: None,
                delayed_auto_start: false,
            },
            StartupItem {
                id: "2".into(),
                name: "GhostTool".into(),
                command: r"C:\Deleted\ghost.exe".into(),
                target_path: None,
                target_exists: false,
                publisher: None,
                signature_status: SignatureStatus::Unknown,
                associated_app_name: None,
                enabled: false,
                source_label: "当前用户启动文件夹".into(),
                source_kind: StartupSourceKind::StartupFolder,
                location: LeftoverLocation::Path(r"C:\Temp\Ghost.lnk".into()),
                needs_elevation: false,
                approved_key: None,
                approved_value_name: None,
                delayed_auto_start: false,
            },
        ];

        assert_eq!(filter_startup_indices(&items, 0, ""), vec![0, 1]);
        assert_eq!(filter_startup_indices(&items, 6, ""), vec![1]);
        assert_eq!(filter_startup_indices(&items, 0, "acme"), vec![0]);

        let cm = vec![ContextMenuItem {
            id: "cm1".into(),
            label: "使用 7-Zip 打开".into(),
            key_name: "7-Zip".into(),
            raw_target: r"C:\Program Files\7-Zip\7zG.exe".into(),
            target_path: None,
            clsid: None,
            target_exists: true,
            is_broken: false,
            publisher: None,
            signature_status: SignatureStatus::Unknown,
            associated_app_name: Some("7-Zip".into()),
            enabled: true,
            container_label: "所有文件右键菜单 (*)".into(),
            kind: ContextMenuKind::StaticShell,
            scope: ContextMenuScope::AllUsers,
            location: LeftoverLocation::Registry {
                hive: RegistryHive::Hklm,
                view: RegistryView::Native64,
                key_path: r"SOFTWARE\Classes\*\shell\7-Zip".into(),
                value_name: None,
            },
            blocked_key_override: None,
            needs_elevation: true,
        }];
        assert_eq!(filter_context_menu_indices(&cm, 5, "7-zip"), vec![0]);
        assert!(filter_context_menu_indices(&cm, 3, "").is_empty());
    }
}
