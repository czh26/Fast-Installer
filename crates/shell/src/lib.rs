//! Windows 11 原生一级右键菜单 COM 外壳扩展 DLL（`uninstaller_shell.dll`）。
//!
//! # 架构定位
//! - 通过稀疏包（Sparse Package）的 `windows.fileExplorerContextMenus` 与 `com:SurrogateServer`
//!   向 Windows 11 资源管理器暴露一级菜单入口「Fast Uninstaller」及其两个子命令：
//!   1. 「解除占用」：收集选中全部文件系统路径，异步调用 `"uninstaller.exe" unlock "<p1>" ...`；
//!   2. 「使用 Fast Uninstaller 卸载」：取首个选中路径，异步调用 `"uninstaller.exe" --locate "<p1>"`。
//! - 所有导出函数与 COM 接口方法入口均受 [`guard`] 恐慌防火墙保护，配合 `[profile.release-shell]`
//!   的 `panic = "unwind"` 设置，确保任何内部异常绝不穿透 FFI 边界杀死 `explorer.exe`。

pub mod guard;
pub mod launch;

use std::ffi::c_void;
use std::ptr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use windows::Win32::Foundation::{
    CLASS_E_CLASSNOTAVAILABLE, CLASS_E_NOAGGREGATION, E_INVALIDARG, E_NOTIMPL, E_POINTER, S_FALSE,
    S_OK,
};
use windows::Win32::System::Com::{IBindCtx, IClassFactory, IClassFactory_Impl};
use windows::Win32::UI::Shell::{
    ECF_DEFAULT, ECF_HASSUBCOMMANDS, ECS_ENABLED, ECS_HIDDEN, IEnumExplorerCommand,
    IEnumExplorerCommand_Impl, IExplorerCommand, IExplorerCommand_Impl, IShellItemArray,
};
use windows::core::{
    BOOL, Error, GUID, HRESULT, IUnknown, Interface, PWSTR, Ref, Result, implement,
};

use guard::test_hooks::maybe_trigger_test_panic;
use guard::{ffi_guard, ffi_guard_result};
use launch::{
    alloc_co_task_wide, build_locate_command_line, build_unlock_command_lines,
    extract_paths_from_shell_item_array, format_icon_location, has_filesystem_item_fast,
    resolve_uninstaller_exe_path, spawn_uninstaller_async,
};

/// 根菜单 `IExplorerCommand` CLSID：`{9F4C6A2E-7D1B-4E92-A8C3-5B4A91E0F401}`。
pub const CLSID_FAST_UNINSTALLER_MENU: GUID =
    GUID::from_u128(0x9f4c6a2e_7d1b_4e92_a8c3_5b4a91e0f401);

/// 子命令 1（解除占用）CLSID：`{9F4C6A2E-7D1B-4E92-A8C3-5B4A91E0F402}`。
pub const CLSID_UNLOCK_SUBCOMMAND: GUID = GUID::from_u128(0x9f4c6a2e_7d1b_4e92_a8c3_5b4a91e0f402);

/// 子命令 2（使用 Fast Uninstaller 卸载）CLSID：`{9F4C6A2E-7D1B-4E92-A8C3-5B4A91E0F403}`。
pub const CLSID_LOCATE_SUBCOMMAND: GUID = GUID::from_u128(0x9f4c6a2e_7d1b_4e92_a8c3_5b4a91e0f403);

/// 根菜单显示标题。
pub const MENU_TITLE_ROOT: &str = "Fast Uninstaller";
/// 根菜单悬浮提示。
pub const MENU_TOOLTIP_ROOT: &str = "使用 Fast Uninstaller 解除占用或彻底卸载";
/// 子命令 1 显示标题。
pub const MENU_TITLE_UNLOCK: &str = "解除占用";
/// 子命令 1 悬浮提示。
pub const MENU_TOOLTIP_UNLOCK: &str = "探测并安全解除选中文件或目录的进程占用";
/// 子命令 2 显示标题。
pub const MENU_TITLE_LOCATE: &str = "使用 Fast Uninstaller 卸载";
/// 子命令 2 悬浮提示。
pub const MENU_TOOLTIP_LOCATE: &str = "在 Fast Uninstaller 中定位并彻底卸载对应程序";

static ACTIVE_OBJECTS: AtomicUsize = AtomicUsize::new(0);
static LOCK_COUNT: AtomicUsize = AtomicUsize::new(0);

/// COM 对象存活计数守卫：构造时加一，析构时减一，供 `DllCanUnloadNow` 判断卸载时机。
struct ActiveObjectCounter;

impl ActiveObjectCounter {
    fn new() -> Self {
        ACTIVE_OBJECTS.fetch_add(1, Ordering::AcqRel);
        Self
    }
}

impl Drop for ActiveObjectCounter {
    fn drop(&mut self) {
        let _ = ACTIVE_OBJECTS.try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            Some(n.saturating_sub(1))
        });
    }
}

/// 命令节点类型（根级父菜单 / 解除占用 / 定位并卸载）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandKind {
    /// 根菜单节点（携带 `ECF_HASSUBCOMMANDS` 与两个子命令）
    Root,
    /// 子命令 1：「解除占用」
    Unlock,
    /// 子命令 2：「使用 Fast Uninstaller 卸载」
    Locate,
}

impl CommandKind {
    fn from_clsid(clsid: &GUID) -> Option<Self> {
        if *clsid == CLSID_FAST_UNINSTALLER_MENU {
            Some(Self::Root)
        } else if *clsid == CLSID_UNLOCK_SUBCOMMAND {
            Some(Self::Unlock)
        } else if *clsid == CLSID_LOCATE_SUBCOMMAND {
            Some(Self::Locate)
        } else {
            None
        }
    }

    fn title(self) -> &'static str {
        match self {
            Self::Root => MENU_TITLE_ROOT,
            Self::Unlock => MENU_TITLE_UNLOCK,
            Self::Locate => MENU_TITLE_LOCATE,
        }
    }

    fn tooltip(self) -> &'static str {
        match self {
            Self::Root => MENU_TOOLTIP_ROOT,
            Self::Unlock => MENU_TOOLTIP_UNLOCK,
            Self::Locate => MENU_TOOLTIP_LOCATE,
        }
    }

    fn canonical_clsid(self) -> GUID {
        match self {
            Self::Root => CLSID_FAST_UNINSTALLER_MENU,
            Self::Unlock => CLSID_UNLOCK_SUBCOMMAND,
            Self::Locate => CLSID_LOCATE_SUBCOMMAND,
        }
    }

    fn flags(self) -> u32 {
        match self {
            Self::Root => ECF_HASSUBCOMMANDS.0 as u32,
            Self::Unlock | Self::Locate => ECF_DEFAULT.0 as u32,
        }
    }
}

/// 实现 `IClassFactory`，负责实例化根级及子命令 `IExplorerCommand` COM 对象。
#[implement(IClassFactory)]
pub struct FastUninstallerClassFactory {
    kind: CommandKind,
    _counter: ActiveObjectCounter,
}

impl FastUninstallerClassFactory {
    /// 创建指定命令类型的类厂实例。
    pub fn new(kind: CommandKind) -> Self {
        Self {
            kind,
            _counter: ActiveObjectCounter::new(),
        }
    }
}

impl IClassFactory_Impl for FastUninstallerClassFactory_Impl {
    // `windows` crate 生成的 `IClassFactory_Impl::CreateInstance` 签名为非 `unsafe fn` 且包含原始指针参数。
    #[allow(clippy::not_unsafe_ptr_arg_deref)]
    fn CreateInstance(
        &self,
        punkouter: Ref<IUnknown>,
        riid: *const GUID,
        ppvobject: *mut *mut c_void,
    ) -> Result<()> {
        ffi_guard_result(|| {
            maybe_trigger_test_panic("IClassFactory::CreateInstance");
            if ppvobject.is_null() {
                return Err(Error::from_hresult(E_POINTER));
            }
            // SAFETY: 已确认 `ppvobject` 非空，按 COM 规范先将输出指针置空。
            unsafe {
                *ppvobject = ptr::null_mut();
            }
            if !punkouter.is_null() {
                return Err(Error::from_hresult(CLASS_E_NOAGGREGATION));
            }
            if riid.is_null() {
                return Err(Error::from_hresult(E_INVALIDARG));
            }

            let obj: IUnknown = ExplorerCommand::new(self.kind).into();
            // SAFETY: `riid` 与 `ppvobject` 均经非空校验且有效可写。
            unsafe { obj.query(riid, ppvobject) }.ok()
        })
    }

    fn LockServer(&self, flock: BOOL) -> Result<()> {
        ffi_guard_result(|| {
            maybe_trigger_test_panic("IClassFactory::LockServer");
            if flock.as_bool() {
                LOCK_COUNT.fetch_add(1, Ordering::AcqRel);
            } else {
                let _ = LOCK_COUNT.try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                    Some(n.saturating_sub(1))
                });
            }
            Ok(())
        })
    }
}

/// 实现 Win11 `IExplorerCommand` 右键菜单命令节点。
#[implement(IExplorerCommand)]
pub struct ExplorerCommand {
    kind: CommandKind,
    _counter: ActiveObjectCounter,
}

impl ExplorerCommand {
    /// 创建一个新的 `ExplorerCommand` COM 对象。
    pub fn new(kind: CommandKind) -> Self {
        Self {
            kind,
            _counter: ActiveObjectCounter::new(),
        }
    }
}

impl IExplorerCommand_Impl for ExplorerCommand_Impl {
    fn GetTitle(&self, _psiitemarray: Ref<IShellItemArray>) -> Result<PWSTR> {
        ffi_guard_result(|| {
            maybe_trigger_test_panic("IExplorerCommand::GetTitle");
            alloc_co_task_wide(self.kind.title())
        })
    }

    fn GetIcon(&self, _psiitemarray: Ref<IShellItemArray>) -> Result<PWSTR> {
        ffi_guard_result(|| {
            maybe_trigger_test_panic("IExplorerCommand::GetIcon");
            let exe_path = resolve_uninstaller_exe_path()?;
            alloc_co_task_wide(&format_icon_location(&exe_path))
        })
    }

    fn GetToolTip(&self, _psiitemarray: Ref<IShellItemArray>) -> Result<PWSTR> {
        ffi_guard_result(|| {
            maybe_trigger_test_panic("IExplorerCommand::GetToolTip");
            alloc_co_task_wide(self.kind.tooltip())
        })
    }

    fn GetCanonicalName(&self) -> Result<GUID> {
        ffi_guard_result(|| {
            maybe_trigger_test_panic("IExplorerCommand::GetCanonicalName");
            Ok(self.kind.canonical_clsid())
        })
    }

    fn GetState(&self, psiitemarray: Ref<IShellItemArray>, foktobeslow: BOOL) -> Result<u32> {
        ffi_guard_result(|| {
            maybe_trigger_test_panic("IExplorerCommand::GetState");
            if let Some(arr) = psiitemarray.as_ref() {
                if !foktobeslow.as_bool() {
                    if !has_filesystem_item_fast(Some(arr))? {
                        return Ok(ECS_HIDDEN.0 as u32);
                    }
                    return Ok(ECS_ENABLED.0 as u32);
                }
                if extract_paths_from_shell_item_array(Some(arr), Some(1))?.is_empty() {
                    return Ok(ECS_HIDDEN.0 as u32);
                }
            }
            Ok(ECS_ENABLED.0 as u32)
        })
    }

    fn Invoke(&self, psiitemarray: Ref<IShellItemArray>, _pbc: Ref<IBindCtx>) -> Result<()> {
        ffi_guard_result(|| {
            maybe_trigger_test_panic("IExplorerCommand::Invoke");
            match self.kind {
                CommandKind::Root => Ok(()),
                CommandKind::Unlock => {
                    let paths = extract_paths_from_shell_item_array(psiitemarray.as_ref(), None)?;
                    if paths.is_empty() {
                        return Ok(());
                    }
                    let exe_path = resolve_uninstaller_exe_path()?;
                    for cmd in build_unlock_command_lines(&exe_path, &paths) {
                        spawn_uninstaller_async(&exe_path, &cmd)?;
                    }
                    Ok(())
                }
                CommandKind::Locate => {
                    let paths =
                        extract_paths_from_shell_item_array(psiitemarray.as_ref(), Some(1))?;
                    let Some(first) = paths.first() else {
                        return Ok(());
                    };
                    let exe_path = resolve_uninstaller_exe_path()?;
                    if let Some(cmd) = build_locate_command_line(&exe_path, first) {
                        spawn_uninstaller_async(&exe_path, &cmd)?;
                    }
                    Ok(())
                }
            }
        })
    }

    fn GetFlags(&self) -> Result<u32> {
        ffi_guard_result(|| {
            maybe_trigger_test_panic("IExplorerCommand::GetFlags");
            Ok(self.kind.flags())
        })
    }

    fn EnumSubCommands(&self) -> Result<IEnumExplorerCommand> {
        ffi_guard_result(|| {
            maybe_trigger_test_panic("IExplorerCommand::EnumSubCommands");
            match self.kind {
                CommandKind::Root => {
                    let enumerator =
                        ExplorerCommandEnum::new(vec![CommandKind::Unlock, CommandKind::Locate], 0);
                    Ok(enumerator.into())
                }
                CommandKind::Unlock | CommandKind::Locate => Err(Error::from_hresult(E_NOTIMPL)),
            }
        })
    }
}

/// 实现 `IEnumExplorerCommand`，按顺序枚举根菜单下的两个子命令。
#[implement(IEnumExplorerCommand)]
pub struct ExplorerCommandEnum {
    items: Vec<CommandKind>,
    index: Mutex<usize>,
    _counter: ActiveObjectCounter,
}

impl ExplorerCommandEnum {
    fn new(items: Vec<CommandKind>, start_index: usize) -> Self {
        let clamped = start_index.min(items.len());
        Self {
            items,
            index: Mutex::new(clamped),
            _counter: ActiveObjectCounter::new(),
        }
    }
}

impl IEnumExplorerCommand_Impl for ExplorerCommandEnum_Impl {
    // `windows` crate 生成的 `IEnumExplorerCommand_Impl::Next` 签名为非 `unsafe fn` 且包含原始指针参数。
    #[allow(clippy::not_unsafe_ptr_arg_deref)]
    fn Next(
        &self,
        celt: u32,
        puicommand: *mut Option<IExplorerCommand>,
        pceltfetched: *mut u32,
    ) -> HRESULT {
        ffi_guard(|| {
            maybe_trigger_test_panic("IEnumExplorerCommand::Next");
            if puicommand.is_null() {
                return E_POINTER;
            }
            if celt > 1 && pceltfetched.is_null() {
                return E_INVALIDARG;
            }
            if !pceltfetched.is_null() {
                // SAFETY: 已校验 `pceltfetched` 非空，按 COM 规范先清零输出计数。
                unsafe {
                    *pceltfetched = 0;
                }
            }
            if celt == 0 {
                return S_OK;
            }

            let mut pos = self.index.lock().unwrap_or_else(|e| e.into_inner());
            let available = self.items.len().saturating_sub(*pos);
            let fetched = (celt as usize).min(available);

            for offset in 0..fetched {
                let cmd: IExplorerCommand = ExplorerCommand::new(self.items[*pos + offset]).into();
                // SAFETY: 调用方承诺 `puicommand` 至少能容纳 `celt` 个槽位；使用 `ptr::write`
                // 避免读取并析构未初始化的输出内存。
                unsafe {
                    puicommand.add(offset).write(Some(cmd));
                }
            }
            *pos += fetched;

            if !pceltfetched.is_null() {
                // SAFETY: `pceltfetched` 非空且可写。
                unsafe {
                    *pceltfetched = fetched as u32;
                }
            }

            if fetched == celt as usize {
                S_OK
            } else {
                S_FALSE
            }
        })
    }

    fn Skip(&self, celt: u32) -> Result<()> {
        ffi_guard_result(|| {
            maybe_trigger_test_panic("IEnumExplorerCommand::Skip");
            let mut pos = self.index.lock().unwrap_or_else(|e| e.into_inner());
            let available = self.items.len().saturating_sub(*pos);
            let step = (celt as usize).min(available);
            *pos += step;
            if step == celt as usize {
                Ok(())
            } else {
                Err(Error::from_hresult(S_FALSE))
            }
        })
    }

    fn Reset(&self) -> Result<()> {
        ffi_guard_result(|| {
            maybe_trigger_test_panic("IEnumExplorerCommand::Reset");
            let mut pos = self.index.lock().unwrap_or_else(|e| e.into_inner());
            *pos = 0;
            Ok(())
        })
    }

    fn Clone(&self) -> Result<IEnumExplorerCommand> {
        ffi_guard_result(|| {
            maybe_trigger_test_panic("IEnumExplorerCommand::Clone");
            let current = *self.index.lock().unwrap_or_else(|e| e.into_inner());
            Ok(ExplorerCommandEnum::new(self.items.clone(), current).into())
        })
    }
}

/// COM DLL 导出入口：返回请求 CLSID 对应的 `IClassFactory`。
///
/// # Safety
/// 调用方须遵守 COM `DllGetClassObject` 协议：若指针非空，则 `rclsid`、`riid` 必须可读，
/// `ppv` 必须指向可写的 `*mut c_void` 槽位。
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllGetClassObject(
    rclsid: *const GUID,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    ffi_guard(|| {
        maybe_trigger_test_panic("DllGetClassObject");
        if ppv.is_null() {
            return E_POINTER;
        }
        // SAFETY: 已校验 `ppv` 非空且按 COM 规范可写。
        unsafe {
            *ppv = ptr::null_mut();
        }
        if rclsid.is_null() || riid.is_null() {
            return E_INVALIDARG;
        }

        // SAFETY: 已校验 `rclsid` 非空。
        let clsid = unsafe { *rclsid };
        let Some(kind) = CommandKind::from_clsid(&clsid) else {
            return CLASS_E_CLASSNOTAVAILABLE;
        };

        let factory: IClassFactory = FastUninstallerClassFactory::new(kind).into();
        // SAFETY: `riid` 与 `ppv` 均已非空校验。
        unsafe { factory.query(riid, ppv) }
    })
}

/// COM DLL 导出入口：当无活动对象且服务器未锁定时返回 `S_OK` 允许卸载。
#[unsafe(no_mangle)]
pub extern "system" fn DllCanUnloadNow() -> HRESULT {
    ffi_guard(|| {
        maybe_trigger_test_panic("DllCanUnloadNow");
        if ACTIVE_OBJECTS.load(Ordering::Acquire) == 0 && LOCK_COUNT.load(Ordering::Acquire) == 0 {
            S_OK
        } else {
            S_FALSE
        }
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::time::{SystemTime, UNIX_EPOCH};

    use windows::Win32::Foundation::E_FAIL;
    use windows::Win32::System::Com::{
        COINIT_APARTMENTTHREADED, CoInitializeEx, CoTaskMemFree, CoUninitialize,
    };
    use windows::Win32::UI::Shell::Common::ITEMIDLIST;
    use windows::Win32::UI::Shell::{
        ILFree, IShellItemArray, SHCreateShellItemArrayFromIDLists, SHParseDisplayName,
    };
    use windows::core::PCWSTR;

    use super::guard::test_hooks::PanicInjectionGuard;
    use super::launch::{MAX_CMDLINE_UTF16_UNITS, build_unlock_command_line, quote_windows_arg};
    use super::*;

    static COM_LIFECYCLE_LOCK: Mutex<()> = Mutex::new(());

    struct ComAptGuard {
        should_uninit: bool,
    }

    impl ComAptGuard {
        fn new() -> Self {
            // SAFETY: 在当前测试线程初始化 COM STA，析构时成对调用 `CoUninitialize`。
            let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
            Self {
                should_uninit: hr.is_ok(),
            }
        }
    }

    impl Drop for ComAptGuard {
        fn drop(&mut self) {
            if self.should_uninit {
                // SAFETY: 与成功初始化的 `CoInitializeEx` 成对释放。
                unsafe {
                    CoUninitialize();
                }
            }
        }
    }

    struct TempFilesGuard {
        dir: PathBuf,
    }

    impl TempFilesGuard {
        fn new(tag: &str) -> Self {
            let unique = format!(
                "fu_shell_test_{tag}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos())
            );
            let dir = std::env::temp_dir().join(unique);
            fs::create_dir_all(&dir).expect("创建壳层测试临时目录失败");
            Self { dir }
        }
    }

    impl Drop for TempFilesGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn take_co_task_pwstr(pwstr: PWSTR) -> String {
        assert!(!pwstr.is_null(), "COM 出参 PWSTR 不应为空");
        // SAFETY: `pwstr` 由被测 COM 接口以 `CoTaskMemAlloc` 分配并移交所有权给调用方。
        let text = unsafe { pwstr.to_string() }.expect("UTF-16 解码失败");
        // SAFETY: 调用方负责释放 `CoTaskMemAlloc` 字符串。
        unsafe {
            CoTaskMemFree(Some(pwstr.0.cast::<c_void>()));
        }
        text
    }

    fn create_shell_item_array(paths: &[PathBuf]) -> IShellItemArray {
        let mut pidls: Vec<*mut ITEMIDLIST> = Vec::with_capacity(paths.len());
        for p in paths {
            let wide: Vec<u16> = p
                .as_os_str()
                .to_string_lossy()
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let mut pidl: *mut ITEMIDLIST = ptr::null_mut();
            // SAFETY: `wide` 为 NUL 结尾有效路径，`pidl` 由 `SHParseDisplayName` 分配并在下方统一 `ILFree`。
            unsafe {
                SHParseDisplayName(PCWSTR(wide.as_ptr()), None, &mut pidl, 0, None)
                    .expect("SHParseDisplayName 解析测试路径失败");
            }
            pidls.push(pidl);
        }
        let const_pidls: Vec<*const ITEMIDLIST> = pidls.iter().map(|p| p.cast_const()).collect();
        // SAFETY: `const_pidls` 全部为有效 PIDL 指针。
        let array = unsafe { SHCreateShellItemArrayFromIDLists(&const_pidls) }
            .expect("SHCreateShellItemArrayFromIDLists 构造失败");
        for pidl in pidls {
            // SAFETY: 释放由 `SHParseDisplayName` 返回的 PIDL。
            unsafe {
                ILFree(Some(pidl.cast_const()));
            }
        }
        array
    }

    #[test]
    fn dll_get_class_object_factory_and_explorer_command_hierarchy() {
        let _serial = COM_LIFECYCLE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _com = ComAptGuard::new();

        // 1) 参数与未知 CLSID 防御检查
        let mut raw_ptr: *mut c_void = ptr::null_mut();
        // SAFETY: 测试传入空指针与未知 CLSID 验证 COM 错误码。
        unsafe {
            assert_eq!(
                DllGetClassObject(
                    &CLSID_FAST_UNINSTALLER_MENU,
                    &IClassFactory::IID,
                    ptr::null_mut()
                ),
                E_POINTER
            );
            assert_eq!(
                DllGetClassObject(ptr::null(), &IClassFactory::IID, &mut raw_ptr),
                E_INVALIDARG
            );
            let unknown_clsid = GUID::from_u128(0x11111111_2222_3333_4444_555555555555);
            assert_eq!(
                DllGetClassObject(&unknown_clsid, &IClassFactory::IID, &mut raw_ptr),
                CLASS_E_CLASSNOTAVAILABLE
            );
            assert!(raw_ptr.is_null());
        }

        // 2) 通过 DllGetClassObject 获取 IClassFactory 并创建根级 IExplorerCommand
        {
            // SAFETY: `raw_ptr` 将接收拥有引用计数的 `IClassFactory` 指针。
            let hr = unsafe {
                DllGetClassObject(
                    &CLSID_FAST_UNINSTALLER_MENU,
                    &IClassFactory::IID,
                    &mut raw_ptr,
                )
            };
            assert_eq!(hr, S_OK);
            assert!(!raw_ptr.is_null());

            // SAFETY: `DllGetClassObject` 成功时交出一次 `AddRef` 后的 `IClassFactory`。
            let factory = unsafe { IClassFactory::from_raw(raw_ptr) };
            assert_eq!(DllCanUnloadNow(), S_FALSE);

            // 禁止 COM 聚合
            let dummy_outer: IUnknown = ExplorerCommand::new(CommandKind::Unlock).into();
            let agg_err = unsafe { factory.CreateInstance::<_, IExplorerCommand>(&dummy_outer) }
                .expect_err("应拒绝 COM 聚合");
            assert_eq!(agg_err.code(), CLASS_E_NOAGGREGATION);

            // LockServer 计数生效
            unsafe {
                factory.LockServer(true).expect("LockServer(true) 失败");
            }
            let root: IExplorerCommand =
                unsafe { factory.CreateInstance(None) }.expect("CreateInstance 应返回根命令");
            unsafe {
                factory.LockServer(false).expect("LockServer(false) 失败");
            }

            // 3) 校验根命令元数据
            let title = take_co_task_pwstr(unsafe { root.GetTitle(None) }.unwrap());
            assert_eq!(title, "Fast Uninstaller");

            let icon = take_co_task_pwstr(unsafe { root.GetIcon(None) }.unwrap());
            assert!(
                icon.ends_with("uninstaller.exe,0"),
                "GetIcon 应返回 <path-to-uninstaller.exe>,0，实际为: {icon}"
            );

            let tooltip = take_co_task_pwstr(unsafe { root.GetToolTip(None) }.unwrap());
            assert_eq!(tooltip, MENU_TOOLTIP_ROOT);

            let canonical = unsafe { root.GetCanonicalName() }.unwrap();
            assert_eq!(canonical, CLSID_FAST_UNINSTALLER_MENU);

            let state = unsafe { root.GetState(None, false) }.unwrap();
            assert_eq!(state, ECS_ENABLED.0 as u32);

            let flags = unsafe { root.GetFlags() }.unwrap();
            assert_eq!(flags, 0x0001);
            assert_eq!(flags, ECF_HASSUBCOMMANDS.0 as u32);

            // 4) 枚举两个子命令及 Reset / Skip / Clone 行为
            let sub_enum = unsafe { root.EnumSubCommands() }.expect("应返回子命令枚举器");
            let mut batch: [Option<IExplorerCommand>; 3] = [None, None, None];
            let mut fetched = 0u32;
            let hr_next = unsafe { sub_enum.Next(&mut batch, Some(&mut fetched)) };
            assert_eq!(hr_next, S_FALSE);
            assert_eq!(fetched, 2);

            let sub1 = batch[0].as_ref().expect("应存在第一个子命令");
            let sub2 = batch[1].as_ref().expect("应存在第二个子命令");
            assert!(batch[2].is_none());

            assert_eq!(
                take_co_task_pwstr(unsafe { sub1.GetTitle(None) }.unwrap()),
                "解除占用"
            );
            assert_eq!(
                unsafe { sub1.GetCanonicalName() }.unwrap(),
                CLSID_UNLOCK_SUBCOMMAND
            );
            assert_eq!(unsafe { sub1.GetFlags() }.unwrap(), ECF_DEFAULT.0 as u32);
            assert_eq!(
                unsafe { sub1.EnumSubCommands() }.unwrap_err().code(),
                E_NOTIMPL
            );

            assert_eq!(
                take_co_task_pwstr(unsafe { sub2.GetTitle(None) }.unwrap()),
                "使用 Fast Uninstaller 卸载"
            );
            assert_eq!(
                unsafe { sub2.GetCanonicalName() }.unwrap(),
                CLSID_LOCATE_SUBCOMMAND
            );
            assert_eq!(unsafe { sub2.GetFlags() }.unwrap(), ECF_DEFAULT.0 as u32);

            // 验证 Reset / Skip / Clone
            unsafe { sub_enum.Reset() }.unwrap();
            let cloned = unsafe { sub_enum.Clone() }.unwrap();
            unsafe { sub_enum.Skip(1) }.unwrap();

            let mut one_after_skip = [None];
            let mut one_fetched = 0u32;
            assert_eq!(
                unsafe { sub_enum.Next(&mut one_after_skip, Some(&mut one_fetched)) },
                S_OK
            );
            assert_eq!(one_fetched, 1);
            assert_eq!(
                take_co_task_pwstr(
                    unsafe { one_after_skip[0].as_ref().unwrap().GetTitle(None) }.unwrap()
                ),
                "使用 Fast Uninstaller 卸载"
            );

            let mut cloned_first = [None];
            let mut cloned_fetched = 0u32;
            assert_eq!(
                unsafe { cloned.Next(&mut cloned_first, Some(&mut cloned_fetched)) },
                S_OK
            );
            assert_eq!(
                take_co_task_pwstr(
                    unsafe { cloned_first[0].as_ref().unwrap().GetTitle(None) }.unwrap()
                ),
                "解除占用"
            );
        }

        // 5) 验证两个子命令 CLSID 也可直接通过 DllGetClassObject 实例化
        for (clsid, expected_title) in [
            (CLSID_UNLOCK_SUBCOMMAND, MENU_TITLE_UNLOCK),
            (CLSID_LOCATE_SUBCOMMAND, MENU_TITLE_LOCATE),
        ] {
            let mut sub_factory_ptr: *mut c_void = ptr::null_mut();
            // SAFETY: `sub_factory_ptr` 接收 `DllGetClassObject` 交出的 `IClassFactory`。
            let hr_sub =
                unsafe { DllGetClassObject(&clsid, &IClassFactory::IID, &mut sub_factory_ptr) };
            assert_eq!(hr_sub, S_OK);
            assert!(!sub_factory_ptr.is_null());
            // SAFETY: `DllGetClassObject` 成功时交出一次 `AddRef` 后的 `IClassFactory`。
            let sub_factory = unsafe { IClassFactory::from_raw(sub_factory_ptr) };
            let sub_cmd: IExplorerCommand = unsafe { sub_factory.CreateInstance(None) }
                .expect("子命令 CLSID CreateInstance 应成功");
            assert_eq!(
                take_co_task_pwstr(unsafe { sub_cmd.GetTitle(None) }.unwrap()),
                expected_title
            );
            assert_eq!(unsafe { sub_cmd.GetCanonicalName() }.unwrap(), clsid);
        }

        // 所有 COM 引用与锁释放后，DllCanUnloadNow 应返回 S_OK
        assert_eq!(DllCanUnloadNow(), S_OK);
    }

    #[test]
    fn shell_item_array_multi_path_extraction_and_command_line_building() {
        let _com = ComAptGuard::new();
        let temp = TempFilesGuard::new("paths");
        let file1 = temp.dir.join("locked file 1.txt");
        let file2 = temp.dir.join("中文目录").join("target_app.exe");
        fs::create_dir_all(file2.parent().unwrap()).unwrap();
        fs::write(&file1, b"a").unwrap();
        fs::write(&file2, b"b").unwrap();

        let item_array = create_shell_item_array(&[file1.clone(), file2.clone()]);
        let root: IExplorerCommand = ExplorerCommand::new(CommandKind::Root).into();
        assert_eq!(
            unsafe { root.GetState(&item_array, false) }.unwrap(),
            ECS_ENABLED.0 as u32
        );

        let extracted_all = extract_paths_from_shell_item_array(Some(&item_array), None)
            .expect("提取多选文件路径失败");
        assert_eq!(extracted_all, vec![file1.clone(), file2.clone()]);

        let extracted_one = extract_paths_from_shell_item_array(Some(&item_array), Some(1))
            .expect("提取首个路径失败");
        assert_eq!(extracted_one, vec![file1.clone()]);
        assert!(
            extract_paths_from_shell_item_array(None, None)
                .unwrap()
                .is_empty()
        );
        assert!(
            extract_paths_from_shell_item_array(Some(&item_array), Some(0))
                .unwrap()
                .is_empty()
        );

        let fake_exe = PathBuf::from(r"C:\Program Files\Fast Uninstaller\uninstaller.exe");
        let unlock_cmd = build_unlock_command_line(&fake_exe, &extracted_all).unwrap();
        assert_eq!(
            unlock_cmd,
            format!(
                r#""C:\Program Files\Fast Uninstaller\uninstaller.exe" unlock "{}" "{}""#,
                file1.display(),
                file2.display()
            )
        );

        let locate_cmd = build_locate_command_line(&fake_exe, &extracted_one[0]).unwrap();
        assert_eq!(
            locate_cmd,
            format!(
                r#""C:\Program Files\Fast Uninstaller\uninstaller.exe" --locate "{}""#,
                file1.display()
            )
        );

        // 末尾带反斜杠路径（如盘符根目录 C:\）必须转义尾部反斜杠以防破坏引号
        assert_eq!(quote_windows_arg(r"C:\"), r#""C:\\""#);
        assert_eq!(
            quote_windows_arg(r#"D:\With "Quote"\sub\"#),
            r#""D:\With \"Quote\"\sub\\""#
        );

        // 超长多选自动分批，单批绝不超过 MAX_CMDLINE_UTF16_UNITS
        let long_dir = r"D:\very_long_folder_segment_for_batch_split_test\".repeat(8);
        let many_paths: Vec<PathBuf> = (0..160)
            .map(|i| PathBuf::from(format!("{long_dir}file_{i:04}.lock")))
            .collect();
        let split_cmds = build_unlock_command_lines(&fake_exe, &many_paths);
        assert!(split_cmds.len() >= 2, "超长多选应当拆分成多批命令行");
        for cmd in &split_cmds {
            assert!(cmd.encode_utf16().count() <= MAX_CMDLINE_UTF16_UNITS);
            assert!(cmd.contains(" unlock "));
        }
    }

    #[test]
    fn ffi_panic_firewall_catches_panics_and_returns_e_fail() {
        let _serial = COM_LIFECYCLE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _com = ComAptGuard::new();

        // 1) 直接测试 ffi_guard / ffi_guard_result
        let hr = ffi_guard(|| -> HRESULT {
            panic!("direct ffi_guard panic");
        });
        assert_eq!(hr, E_FAIL);

        let res: Result<u32> = ffi_guard_result(|| -> Result<u32> {
            panic!("direct ffi_guard_result panic");
        });
        assert_eq!(res.unwrap_err().code(), E_FAIL);

        // 2) 通过真实 COM vtable 触发模拟 panic，验证不会跨越 FFI 边界崩溃宿主
        let factory: IClassFactory = FastUninstallerClassFactory::new(CommandKind::Root).into();
        {
            let _inject = PanicInjectionGuard::activate();
            let err = unsafe { factory.CreateInstance::<_, IExplorerCommand>(None) }
                .expect_err("CreateInstance panic 应转为 E_FAIL");
            assert_eq!(err.code(), E_FAIL);
        }
        {
            let _inject = PanicInjectionGuard::activate();
            let err =
                unsafe { factory.LockServer(true) }.expect_err("LockServer panic 应转为 E_FAIL");
            assert_eq!(err.code(), E_FAIL);
        }

        let cmd: IExplorerCommand = ExplorerCommand::new(CommandKind::Root).into();
        {
            let _inject = PanicInjectionGuard::activate();
            let err = unsafe { cmd.GetTitle(None) }.expect_err("GetTitle panic 应转为 E_FAIL");
            assert_eq!(err.code(), E_FAIL);
        }
        {
            let _inject = PanicInjectionGuard::activate();
            let err = unsafe { cmd.GetIcon(None) }.expect_err("GetIcon panic 应转为 E_FAIL");
            assert_eq!(err.code(), E_FAIL);
        }
        {
            let _inject = PanicInjectionGuard::activate();
            let err = unsafe { cmd.GetToolTip(None) }.expect_err("GetToolTip panic 应转为 E_FAIL");
            assert_eq!(err.code(), E_FAIL);
        }
        {
            let _inject = PanicInjectionGuard::activate();
            let err = unsafe { cmd.GetCanonicalName() }
                .expect_err("GetCanonicalName panic 应转为 E_FAIL");
            assert_eq!(err.code(), E_FAIL);
        }
        {
            let _inject = PanicInjectionGuard::activate();
            let err =
                unsafe { cmd.GetState(None, false) }.expect_err("GetState panic 应转为 E_FAIL");
            assert_eq!(err.code(), E_FAIL);
        }
        {
            let _inject = PanicInjectionGuard::activate();
            let err = unsafe { cmd.Invoke(None, None) }.expect_err("Invoke panic 应转为 E_FAIL");
            assert_eq!(err.code(), E_FAIL);
        }
        {
            let _inject = PanicInjectionGuard::activate();
            let err = unsafe { cmd.GetFlags() }.expect_err("GetFlags panic 应转为 E_FAIL");
            assert_eq!(err.code(), E_FAIL);
        }

        let sub_enum = unsafe { cmd.EnumSubCommands() }.unwrap();
        {
            let _inject = PanicInjectionGuard::activate();
            let err =
                unsafe { cmd.EnumSubCommands() }.expect_err("EnumSubCommands panic 应转为 E_FAIL");
            assert_eq!(err.code(), E_FAIL);
        }
        {
            let _inject = PanicInjectionGuard::activate();
            let mut out = [None];
            let mut fetched = 0u32;
            let hr_next = unsafe { sub_enum.Next(&mut out, Some(&mut fetched)) };
            assert_eq!(hr_next, E_FAIL);
        }
        {
            let _inject = PanicInjectionGuard::activate();
            let err = unsafe { sub_enum.Skip(1) }.expect_err("Skip panic 应转为 E_FAIL");
            assert_eq!(err.code(), E_FAIL);
        }
        {
            let _inject = PanicInjectionGuard::activate();
            let err = unsafe { sub_enum.Reset() }.expect_err("Reset panic 应转为 E_FAIL");
            assert_eq!(err.code(), E_FAIL);
        }
        {
            let _inject = PanicInjectionGuard::activate();
            let err = unsafe { sub_enum.Clone() }.expect_err("Clone panic 应转为 E_FAIL");
            assert_eq!(err.code(), E_FAIL);
        }

        // 3) DllGetClassObject / DllCanUnloadNow panic 拦截
        {
            let _inject = PanicInjectionGuard::activate();
            let mut out_ptr: *mut c_void = ptr::null_mut();
            let hr_get = unsafe {
                DllGetClassObject(
                    &CLSID_FAST_UNINSTALLER_MENU,
                    &IClassFactory::IID,
                    &mut out_ptr,
                )
            };
            assert_eq!(hr_get, E_FAIL);
        }
        {
            let _inject = PanicInjectionGuard::activate();
            assert_eq!(DllCanUnloadNow(), E_FAIL);
        }
    }
}
