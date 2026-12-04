//! COM 套间初始化与 `VARIANT` 的 RAII 安全封装。

use std::mem::ManuallyDrop;

use windows::Win32::Foundation::{RPC_E_CHANGED_MODE, S_FALSE, S_OK};
use windows::Win32::System::Com::{
    COINIT, COINIT_APARTMENTTHREADED, COINIT_MULTITHREADED, CoInitializeEx, CoUninitialize,
};
use windows::Win32::System::Variant::{
    VARIANT, VARIANT_0, VARIANT_0_0, VARIANT_0_0_0, VT_DISPATCH, VT_I4, VT_UNKNOWN, VariantClear,
};
use windows::core::Interface;

/// COM 套间守卫（RAII）：仅当当前线程由本守卫成功调用 `CoInitializeEx` 时在 `Drop` 中配对 `CoUninitialize`。
///
/// 兼容当前线程已处于不同套间模式（返回 `RPC_E_CHANGED_MODE`）的场景：此时不报错且不在析构时误释放。
pub(crate) struct ComApartmentGuard {
    should_uninit: bool,
}

impl ComApartmentGuard {
    /// 以单线程套间（STA）初始化当前线程 COM。
    pub(crate) fn init_sta() -> Result<Self, String> {
        Self::init(COINIT_APARTMENTTHREADED)
    }

    /// 以多线程套间（MTA）初始化当前线程 COM。
    #[allow(dead_code)]
    pub(crate) fn init_mta() -> Result<Self, String> {
        Self::init(COINIT_MULTITHREADED)
    }

    fn init(coinit: COINIT) -> Result<Self, String> {
        // SAFETY: 在当前线程初始化 COM 套间；返回 `S_OK`/`S_FALSE` 时标记需在 Drop 中配对释放，
        // 返回 `RPC_E_CHANGED_MODE` 时表示线程已由外部初始化为兼容套间，无需也不应 `CoUninitialize`。
        let hr = unsafe { CoInitializeEx(None, coinit) };
        if hr == S_OK || hr == S_FALSE {
            Ok(Self {
                should_uninit: true,
            })
        } else if hr == RPC_E_CHANGED_MODE {
            Ok(Self {
                should_uninit: false,
            })
        } else {
            Err(format!(
                "CoInitializeEx 失败（HRESULT {:#010x}）",
                hr.0 as u32
            ))
        }
    }
}

impl Drop for ComApartmentGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            // SAFETY: 当前线程确由本守卫成功初始化过一次 COM，与之配对调用 `CoUninitialize`。
            unsafe {
                CoUninitialize();
            }
        }
    }
}

/// 持有 Win32 `VARIANT` 并在 `Drop` 时自动调用 `VariantClear` 释放底层 COM/BSTR 资源。
#[derive(Default)]
pub(crate) struct OwnedVariant(pub(crate) VARIANT);

impl OwnedVariant {
    /// 若当前 `VARIANT` 携带 `VT_DISPATCH` 或 `VT_UNKNOWN`，尝试通过 `QueryInterface` 转换为目标接口 `T`。
    pub(crate) fn cast_interface<T: Interface>(&self) -> Option<T> {
        // SAFETY: 读取联合体标签 `vt` 前仅读取 C-ABI 结构体固定偏移；随后按 `vt` 判别式安全读取对应指针字段。
        unsafe {
            let inner = &*self.0.Anonymous.Anonymous;
            if inner.vt == VT_DISPATCH {
                let disp = inner.Anonymous.pdispVal.as_ref()?;
                disp.cast::<T>().ok()
            } else if inner.vt == VT_UNKNOWN {
                let unk = inner.Anonymous.punkVal.as_ref()?;
                unk.cast::<T>().ok()
            } else {
                None
            }
        }
    }
}

impl Drop for OwnedVariant {
    fn drop(&mut self) {
        // SAFETY: `self.0` 为有效 `VARIANT`（包含默认 `VT_EMPTY` 或由 COM 接口写入的值），`VariantClear` 安全释放其内容。
        unsafe {
            let _ = VariantClear(&mut self.0);
        }
    }
}

/// 将 Win32 `BSTR` 转换为 UTF-8 `String`（`windows-strings 0.101` 的 `BSTR` 不实现 `Display`，统一经切片解码）。
pub(crate) fn bstr_to_string(bstr: &windows::core::BSTR) -> String {
    String::from_utf16_lossy(bstr)
}

/// 构造一个栈上 `VT_I4` 整数 `VARIANT`（无堆分配，常用于 COM 集合 1-based 索引）。
pub(crate) fn variant_i32(value: i32) -> VARIANT {
    VARIANT {
        Anonymous: VARIANT_0 {
            Anonymous: ManuallyDrop::new(VARIANT_0_0 {
                vt: VT_I4,
                wReserved1: 0,
                wReserved2: 0,
                wReserved3: 0,
                Anonymous: VARIANT_0_0_0 { lVal: value },
            }),
        },
    }
}
