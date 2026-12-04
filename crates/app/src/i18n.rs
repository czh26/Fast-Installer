//! 界面多语言框架（`zh-CN` / `en-US` 预留与持久化接入）。
//!
//! # 架构说明
//! 1. Slint `.slint` 界面中的核心文本已接入 `@tr("...")` 国际化工件标记（便于后续使用
//!    `slint-tr-extractor` 导出 `.pot` 并配合 `slint::select_bundled_translation` 挂载完整翻译包）；
//! 2. 运行期配置通过 [`uninstaller_core::AppLanguage`] 持久化在 `<data_dir>\settings.json`；
//! 3. 当前版本提供 `zh-CN`（完整简体中文）与 `en-US` 框架切换及设置/状态文案预览。

use uninstaller_core::AppLanguage;

/// 根据当前语言返回用于界面顶部/设置页反馈的本地化文案片段。
pub fn language_switch_notice(lang: AppLanguage) -> &'static str {
    match lang {
        AppLanguage::ZhCn => "当前语言：简体中文 (zh-CN)",
        AppLanguage::EnUs => {
            "Language set to English (en-US) — i18n @tr framework ready; core labels will follow full PO catalog."
        }
    }
}

/// 根据当前语言返回设置抽屉标题文本（演示与核心语言枚举联动）。
pub fn settings_drawer_title(lang: AppLanguage) -> &'static str {
    match lang {
        AppLanguage::ZhCn => "应用设置",
        AppLanguage::EnUs => "Application Settings",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn i18n_helpers_cover_zh_and_en() {
        assert_eq!(settings_drawer_title(AppLanguage::ZhCn), "应用设置");
        assert_eq!(
            settings_drawer_title(AppLanguage::EnUs),
            "Application Settings"
        );
        assert!(language_switch_notice(AppLanguage::ZhCn).contains("zh-CN"));
        assert!(language_switch_notice(AppLanguage::EnUs).contains("en-US"));
    }
}
