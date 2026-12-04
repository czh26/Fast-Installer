//! FFI 恐慌防火墙（Panic Firewall）。
//!
//! Windows 资源管理器（`explorer.exe`）会直接以进程内 COM DLL 形式加载 `uninstaller_shell.dll`；
//! 一旦 Rust `panic!` 跨越 `extern "system"` ABI 边界，便属于未定义行为或直接导致宿主崩溃。
//! 本模块配合根 `Cargo.toml` 中的 `[profile.release-shell]`（`panic = "unwind"`），
//! 将所有导出函数与 COM 接口实现方法全部包裹在 `catch_unwind` 中，发生 panic 时统一收敛为 `E_FAIL`。

use std::panic::{AssertUnwindSafe, catch_unwind};

use windows::Win32::Foundation::E_FAIL;
use windows::core::{Error, HRESULT, Result};

/// 在 FFI / COM 边界拦截一切 panic，发生异常时稳定返回 [`E_FAIL`]。
#[inline]
pub(crate) fn ffi_guard<F>(f: F) -> HRESULT
where
    F: FnOnce() -> HRESULT,
{
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(hr) => hr,
        Err(_) => E_FAIL,
    }
}

/// 在返回 [`windows::core::Result`] 的 COM trait 方法边界拦截 panic，转换为 `Err(E_FAIL)`。
#[inline]
pub(crate) fn ffi_guard_result<T, F>(f: F) -> Result<T>
where
    F: FnOnce() -> Result<T>,
{
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(res) => res,
        Err(_) => Err(Error::from_hresult(E_FAIL)),
    }
}

#[cfg(test)]
pub(crate) mod test_hooks {
    use std::cell::Cell;

    thread_local! {
        static INJECT_PANIC: Cell<bool> = const { Cell::new(false) };
    }

    /// RAII 作用域：仅在当前测试线程的下一组受保护调用中触发模拟 panic。
    pub(crate) struct PanicInjectionGuard;

    impl PanicInjectionGuard {
        pub(crate) fn activate() -> Self {
            INJECT_PANIC.with(|flag| flag.set(true));
            Self
        }
    }

    impl Drop for PanicInjectionGuard {
        fn drop(&mut self) {
            INJECT_PANIC.with(|flag| flag.set(false));
        }
    }

    #[inline]
    pub(crate) fn maybe_trigger_test_panic(site: &'static str) {
        let should_panic = INJECT_PANIC.with(|flag| flag.replace(false));
        if should_panic {
            panic!("模拟 COM/FFI 边界 panic（位置：{site}）");
        }
    }
}

#[cfg(not(test))]
pub(crate) mod test_hooks {
    #[inline(always)]
    pub(crate) fn maybe_trigger_test_panic(_site: &'static str) {}
}
