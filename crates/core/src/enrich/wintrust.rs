//! 基于 Win32 `WinVerifyTrust` 的本地离线数字签名校验器。
//!
//! 关键工程约束：
//! - **绝不联网阻塞**：强制传入 `WTD_UI_NONE`、`fdwRevocationChecks = WTD_REVOKE_NONE`
//!   以及 `dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL`；
//! - 支持嵌入式 Authenticode PE 签名（`WTD_CHOICE_FILE`）与 Windows Security Catalog 目录签名
//!   （当 `WTD_CHOICE_FILE` 返回 `TRUST_E_NOSIGNATURE` 时自动查询系统 `.cat` 目录）；
//! - 每次调用结束后必须成对执行 `WTD_STATEACTION_CLOSE` 释放 `hWVTStateData`（RAII 守卫）；
//! - 校验结果按 `(文件路径, mtime, size)` 持久化缓存至 `<cache_dir>\signatures.bin`。

use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::ErrorKind;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};

use windows::Win32::Foundation::{
    CRYPT_E_FILE_ERROR, HANDLE, HWND, TRUST_E_NOSIGNATURE, TRUST_E_PROVIDER_UNKNOWN,
    TRUST_E_SUBJECT_FORM_UNKNOWN,
};
use windows::Win32::Security::Cryptography::Catalog::{
    CATALOG_INFO, CryptCATAdminAcquireContext, CryptCATAdminAcquireContext2,
    CryptCATAdminCalcHashFromFileHandle, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext,
};
use windows::Win32::Security::Cryptography::{CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW};
use windows::Win32::Security::WinTrust::{
    DRIVER_ACTION_VERIFY, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA,
    WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG,
    WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE, WTD_UICONTEXT_EXECUTE, WTHelperGetProvSignerFromChain,
    WTHelperProvDataFromStateData, WinVerifyTrust,
};
use windows::core::{GUID, PCWSTR, w};

use crate::model::{InstalledApp, SignatureStatus};
use crate::uninstall::{expand_env, split_command};

use super::EnrichError;
use super::dir_size::is_protected_dir_for_size;
use super::icons::{parse_display_icon, resolve_icon_file_path};

const GENERIC_HOST_EXES: &[&str] = &[
    "msiexec.exe",
    "rundll32.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "control.exe",
    "regsvr32.exe",
    "sdbinst.exe",
];

/// 单次数字签名校验结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureCheckResult {
    /// 验证状态（`Valid` / `Unsigned` / `Invalid` / `Unknown`）。
    pub status: SignatureStatus,
    /// 可选签署者显示名称（证书主题简单名称）。
    pub signer: Option<String>,
}

/// 为指定 [`InstalledApp`] 解析待校验的主可执行文件或卸载程序路径。
pub fn resolve_signature_target_exe(app: &InstalledApp) -> Option<PathBuf> {
    if let Some(p) = find_primary_exe_in_install_dir(app) {
        return Some(p);
    }

    if let Some(src) = parse_display_icon(&app.display_icon)
        && let Some(resolved) = resolve_icon_file_path(&src.path)
        && is_verifiable_pe_path(&resolved)
        && !is_generic_host_exe_path(&resolved)
    {
        return Some(resolved);
    }

    for cmd in [
        &app.uninstall_string,
        &app.quiet_uninstall_string,
        &app.modify_path,
    ] {
        if cmd.trim().is_empty() {
            continue;
        }
        let expanded = expand_env(cmd);
        let (exe, _) = split_command(&expanded);
        let exe_trimmed = exe.trim().trim_matches('"');
        if exe_trimmed.is_empty() {
            continue;
        }
        if let Some(resolved) = resolve_icon_file_path(Path::new(exe_trimmed))
            && is_verifiable_pe_path(&resolved)
            && !is_generic_host_exe_path(&resolved)
        {
            return Some(resolved);
        }
    }

    None
}

fn is_verifiable_pe_path(path: &Path) -> bool {
    path.is_file()
        && path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("exe") || ext.eq_ignore_ascii_case("dll"))
}

fn is_generic_host_exe_path(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    GENERIC_HOST_EXES.contains(&name.as_str())
}

fn find_primary_exe_in_install_dir(app: &InstalledApp) -> Option<PathBuf> {
    let raw_loc = app.install_location.trim().trim_matches('"').trim();
    if raw_loc.is_empty() {
        return None;
    }
    let expanded = expand_env(raw_loc);
    let dir = Path::new(expanded.trim());
    if !dir.is_dir() || is_protected_dir_for_size(dir) {
        return None;
    }

    let app_name_lc = app.display_name().to_ascii_lowercase();
    let key_name_lc = app.key_name.to_ascii_lowercase();

    let mut candidates = collect_exes(dir);
    if candidates.is_empty() {
        for sub_name in ["bin", "app"] {
            let sub = dir.join(sub_name);
            if sub.is_dir() {
                candidates.extend(collect_exes(&sub));
            }
        }
    }

    candidates.sort_by(|a, b| {
        score_exe_candidate(b, &app_name_lc, &key_name_lc)
            .cmp(&score_exe_candidate(a, &app_name_lc, &key_name_lc))
            .then_with(|| a.0.cmp(&b.0))
    });

    candidates.into_iter().next().map(|(p, _)| p)
}

fn collect_exes(dir: &Path) -> Vec<(PathBuf, u64)> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_file() {
            continue;
        }
        let path = entry.path();
        if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
        {
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            out.push((path, size));
        }
    }
    out
}

fn score_exe_candidate(item: &(PathBuf, u64), app_name_lc: &str, key_name_lc: &str) -> (u8, u64) {
    let (path, size) = item;
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let is_uninst = stem.starts_with("unins")
        || stem.contains("uninstall")
        || stem == "setup"
        || stem.starts_with("update")
        || stem.starts_with("crash")
        || stem.starts_with("vc_redist");
    let rank = if !stem.is_empty()
        && ((stem.len() >= 2 && app_name_lc.contains(&stem))
            || (!key_name_lc.is_empty() && key_name_lc.contains(&stem)))
    {
        2
    } else if !is_uninst {
        1
    } else {
        0
    };
    (rank, *size)
}

struct WinTrustStateGuard {
    action_id: GUID,
    data: WINTRUST_DATA,
    needs_close: bool,
}

impl WinTrustStateGuard {
    fn new(action_id: GUID, data: WINTRUST_DATA) -> Self {
        Self {
            action_id,
            data,
            needs_close: false,
        }
    }

    fn verify(&mut self) -> i32 {
        self.data.dwStateAction = WTD_STATEACTION_VERIFY;
        // SAFETY: `action_id` 与 `data`（及其内部指向的栈上结构体与宽字符串）在本次调用期间全程有效；
        // `needs_close` 标志确保离开作用域时成对执行 `WTD_STATEACTION_CLOSE`。
        let ret = unsafe {
            WinVerifyTrust(
                HWND::default(),
                &mut self.action_id,
                (&mut self.data as *mut WINTRUST_DATA).cast(),
            )
        };
        self.needs_close = true;
        ret
    }

    fn extract_signer_name(&self) -> Option<String> {
        let state = self.data.hWVTStateData;
        if state.is_invalid() || state.0.is_null() {
            return None;
        }
        // SAFETY: `state` 为 `WTD_STATEACTION_VERIFY` 成功且尚未关闭的 `hWVTStateData`。
        let prov_data = unsafe { WTHelperProvDataFromStateData(state) };
        if prov_data.is_null() {
            return None;
        }
        // SAFETY: `prov_data` 非空，请求主签名者（索引 0，非副署）。
        let signer = unsafe { WTHelperGetProvSignerFromChain(prov_data, 0, false, 0) };
        if signer.is_null() {
            return None;
        }
        // SAFETY: `signer` 非空且由 `hWVTStateData` 持有生命周期。
        let (cert_count, cert_chain) = unsafe { ((*signer).csCertChain, (*signer).pasCertChain) };
        if cert_count == 0 || cert_chain.is_null() {
            return None;
        }
        // SAFETY: `cert_chain` 至少包含 1 个元素，首元素为叶子签署者证书。
        let p_cert = unsafe { (*cert_chain).pCert };
        if p_cert.is_null() {
            return None;
        }

        // SAFETY: `p_cert` 指向有效 `CERT_CONTEXT`，先查询长度再读取简单展示名。
        let needed =
            unsafe { CertGetNameStringW(p_cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, None) };
        if needed <= 1 {
            return None;
        }
        let mut buf = vec![0u16; needed as usize];
        // SAFETY: `buf` 长度等于所需字符数。
        let written = unsafe {
            CertGetNameStringW(
                p_cert,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                0,
                None,
                Some(&mut buf),
            )
        };
        if written <= 1 {
            return None;
        }
        let s = String::from_utf16_lossy(&buf[..(written as usize - 1)])
            .trim()
            .to_owned();
        if s.is_empty() { None } else { Some(s) }
    }
}

impl Drop for WinTrustStateGuard {
    fn drop(&mut self) {
        if self.needs_close {
            self.data.dwStateAction = WTD_STATEACTION_CLOSE;
            // SAFETY: 与 `WTD_STATEACTION_VERIFY` 成对释放 `hWVTStateData` 状态句柄。
            unsafe {
                let _ = WinVerifyTrust(
                    HWND::default(),
                    &mut self.action_id,
                    (&mut self.data as *mut WINTRUST_DATA).cast(),
                );
            }
        }
    }
}

struct CatAdminGuard(isize);

impl Drop for CatAdminGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: `self.0` 由 `CryptCATAdminAcquireContext*` 成功分配。
            unsafe {
                let _ = CryptCATAdminReleaseContext(self.0, 0);
            }
        }
    }
}

struct CatInfoGuard {
    admin: isize,
    info: isize,
}

impl Drop for CatInfoGuard {
    fn drop(&mut self) {
        if self.admin != 0 && self.info != 0 {
            // SAFETY: `self.info` 由 `CryptCATAdminEnumCatalogFromHash` 返回且隶属 `self.admin`。
            unsafe {
                let _ = CryptCATAdminReleaseCatalogContext(self.admin, self.info, 0);
            }
        }
    }
}

/// 对指定文件执行本地离线 `WinVerifyTrust` 校验（不联网吊销检查、不弹任何 UI）。
///
/// 若文件无法打开（例如受权限保护或已删除），返回 [`SignatureStatus::Unknown`]，避免误判为无签名。
pub fn verify_file_signature(path: &Path) -> Result<SignatureCheckResult, EnrichError> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(err)
            if matches!(
                err.kind(),
                ErrorKind::NotFound | ErrorKind::PermissionDenied
            ) =>
        {
            return Ok(SignatureCheckResult {
                status: SignatureStatus::Unknown,
                signer: None,
            });
        }
        Err(_) => {
            return Ok(SignatureCheckResult {
                status: SignatureStatus::Unknown,
                signer: None,
            });
        }
    };

    let wide_path: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wide_path.as_ptr()),
        hFile: HANDLE::default(),
        pgKnownSubject: std::ptr::null_mut(),
    };

    let wt_data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL,
        dwUIContext: WTD_UICONTEXT_EXECUTE,
        ..Default::default()
    };

    let mut guard = WinTrustStateGuard::new(WINTRUST_ACTION_GENERIC_VERIFY_V2, wt_data);
    let code = guard.verify();

    if code == 0 {
        return Ok(SignatureCheckResult {
            status: SignatureStatus::Valid,
            signer: guard.extract_signer_name(),
        });
    }

    if code == TRUST_E_NOSIGNATURE.0 {
        drop(guard);
        if let Some(cat_res) = verify_catalog_signature(&file, &wide_path) {
            return Ok(cat_res);
        }
        return Ok(SignatureCheckResult {
            status: SignatureStatus::Unsigned,
            signer: None,
        });
    }

    if code == TRUST_E_SUBJECT_FORM_UNKNOWN.0
        || code == TRUST_E_PROVIDER_UNKNOWN.0
        || code == CRYPT_E_FILE_ERROR.0
    {
        return Ok(SignatureCheckResult {
            status: SignatureStatus::Unknown,
            signer: None,
        });
    }

    Ok(SignatureCheckResult {
        status: SignatureStatus::Invalid,
        signer: None,
    })
}

fn verify_catalog_signature(file: &File, file_wide: &[u16]) -> Option<SignatureCheckResult> {
    let h_file = HANDLE(file.as_raw_handle());

    for use_sha256 in [true, false] {
        let mut h_admin: isize = 0;
        let ok = if use_sha256 {
            // SAFETY: 请求 SHA256 系统目录上下文，句柄立即交由 `CatAdminGuard` 管理。
            unsafe {
                CryptCATAdminAcquireContext2(
                    &mut h_admin,
                    Some(&DRIVER_ACTION_VERIFY),
                    w!("SHA256"),
                    None,
                    None,
                )
            }
            .is_ok()
        } else {
            // SAFETY: 回退 SHA1 系统目录上下文，句柄立即交由 `CatAdminGuard` 管理。
            unsafe { CryptCATAdminAcquireContext(&mut h_admin, Some(&DRIVER_ACTION_VERIFY), None) }
                .is_ok()
        };
        if !ok || h_admin == 0 {
            continue;
        }
        let admin_guard = CatAdminGuard(h_admin);

        let mut hash_len = 0u32;
        let query_ok = if use_sha256 {
            // SAFETY: 首次调用仅查询所需哈希缓冲区字节数。
            unsafe {
                CryptCATAdminCalcHashFromFileHandle2(
                    admin_guard.0,
                    h_file,
                    &mut hash_len,
                    None,
                    None,
                )
            }
            .is_ok()
        } else {
            // SAFETY: 首次调用仅查询所需哈希缓冲区字节数。
            unsafe { CryptCATAdminCalcHashFromFileHandle(h_file, &mut hash_len, None, None) }
                .as_bool()
        };
        if !query_ok && hash_len == 0 {
            continue;
        }
        if hash_len == 0 || hash_len > 256 {
            continue;
        }
        let mut hash = vec![0u8; hash_len as usize];
        let calc_ok = if use_sha256 {
            // SAFETY: `hash` 长度与 `hash_len` 匹配。
            unsafe {
                CryptCATAdminCalcHashFromFileHandle2(
                    admin_guard.0,
                    h_file,
                    &mut hash_len,
                    Some(hash.as_mut_ptr()),
                    None,
                )
            }
            .is_ok()
        } else {
            // SAFETY: `hash` 长度与 `hash_len` 匹配。
            unsafe {
                CryptCATAdminCalcHashFromFileHandle(
                    h_file,
                    &mut hash_len,
                    Some(hash.as_mut_ptr()),
                    None,
                )
            }
            .as_bool()
        };
        if !calc_ok {
            continue;
        }
        hash.truncate(hash_len as usize);

        // SAFETY: `admin_guard.0` 与 `hash` 均有效，返回的目录信息句柄立即交由 `CatInfoGuard` 管理。
        let h_info = unsafe { CryptCATAdminEnumCatalogFromHash(admin_guard.0, &hash, None, None) };
        if h_info == 0 {
            continue;
        }
        let info_guard = CatInfoGuard {
            admin: admin_guard.0,
            info: h_info,
        };

        let mut cat_info = CATALOG_INFO {
            cbStruct: size_of::<CATALOG_INFO>() as u32,
            ..Default::default()
        };
        // SAFETY: `info_guard.info` 有效且 `cat_info.cbStruct` 已正确初始化。
        if unsafe { CryptCATCatalogInfoFromContext(info_guard.info, &mut cat_info, 0) }.is_err() {
            continue;
        }

        let mut hex_tag = String::with_capacity(hash.len() * 2);
        for b in &hash {
            let _ = write!(&mut hex_tag, "{b:02X}");
        }
        let member_tag_wide: Vec<u16> = hex_tag.encode_utf16().chain(std::iter::once(0)).collect();

        let mut wt_cat = WINTRUST_CATALOG_INFO {
            cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
            dwCatalogVersion: 0,
            pcwszCatalogFilePath: PCWSTR(cat_info.wszCatalogFile.as_ptr()),
            pcwszMemberTag: PCWSTR(member_tag_wide.as_ptr()),
            pcwszMemberFilePath: PCWSTR(file_wide.as_ptr()),
            hMemberFile: h_file,
            pbCalculatedFileHash: hash.as_mut_ptr(),
            cbCalculatedFileHash: hash.len() as u32,
            pcCatalogContext: std::ptr::null_mut(),
            hCatAdmin: admin_guard.0,
        };

        let wt_data = WINTRUST_DATA {
            cbStruct: size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: WTD_CHOICE_CATALOG,
            Anonymous: WINTRUST_DATA_0 {
                pCatalog: &mut wt_cat,
            },
            dwStateAction: WTD_STATEACTION_VERIFY,
            dwProvFlags: WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL,
            dwUIContext: WTD_UICONTEXT_EXECUTE,
            ..Default::default()
        };

        let mut guard = WinTrustStateGuard::new(WINTRUST_ACTION_GENERIC_VERIFY_V2, wt_data);
        let code = guard.verify();
        if code == 0 {
            return Some(SignatureCheckResult {
                status: SignatureStatus::Valid,
                signer: guard.extract_signer_name(),
            });
        }
        return Some(SignatureCheckResult {
            status: SignatureStatus::Invalid,
            signer: None,
        });
    }

    None
}

/// 解析目标软件主程序并执行数字签名校验；找不到可校验可执行文件时返回 `Ok(None)`。
pub fn verify_app_signature(
    app: &InstalledApp,
) -> Result<Option<(PathBuf, SignatureCheckResult)>, EnrichError> {
    let Some(exe) = resolve_signature_target_exe(app) else {
        return Ok(None);
    };
    let res = verify_file_signature(&exe)?;
    Ok(Some((exe, res)))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;
    use crate::cache::{SignatureCache, signature_cache_key_for_file};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let unique = format!(
                "fu_p2_4_wintrust_{tag}_{}_{}_{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0),
                TEST_SEQ.fetch_add(1, Ordering::Relaxed)
            );
            let path = std::env::temp_dir().join(unique);
            fs::create_dir_all(&path).expect("创建 WinTrust 测试目录失败");
            Self { path }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn verify_system_signed_and_unsigned_dummy_files_with_cache() {
        // 1) 系统文件（目录签名 / 嵌入式签名）应识别为 Valid
        let cmd_exe = PathBuf::from(r"C:\Windows\System32\cmd.exe");
        let sys_res = verify_file_signature(&cmd_exe).unwrap();
        assert_eq!(sys_res.status, SignatureStatus::Valid);
        assert!(sys_res.signer.is_some());

        // 2) 复制当前无签名的 Rust 测试可执行文件到临时目录，验证识别为 Unsigned
        let dir = TempDirGuard::new("unsigned");
        let current_test_exe = std::env::current_exe().unwrap();
        let unsigned_exe = dir.path.join("unsigned_app.exe");
        fs::copy(&current_test_exe, &unsigned_exe).unwrap();

        let unsigned_res = verify_file_signature(&unsigned_exe).unwrap();
        assert_eq!(unsigned_res.status, SignatureStatus::Unsigned);
        assert_eq!(unsigned_res.signer, None);

        // 3) 非 PE 假文件或不存在的文件返回 Unknown，不误报 Unsigned / Invalid
        let non_pe = dir.path.join("not_a_pe.exe");
        fs::write(&non_pe, b"MZ-not-a-valid-pe").unwrap();
        assert_eq!(
            verify_file_signature(&non_pe).unwrap().status,
            SignatureStatus::Unknown
        );

        let missing = dir.path.join("missing.exe");
        let missing_res = verify_file_signature(&missing).unwrap();
        assert_eq!(missing_res.status, SignatureStatus::Unknown);

        // 4) 缓存落盘与命中测试
        let cache_path = dir.path.join("signatures.bin");
        let mut cache = SignatureCache::new();
        assert!(cache.insert_for_path(&cmd_exe, sys_res.status, sys_res.signer.clone()));
        assert!(cache.insert_for_path(&unsigned_exe, unsigned_res.status, None));
        assert!(cache.save_if_dirty(&cache_path).unwrap());

        let loaded = SignatureCache::try_load(&cache_path).unwrap();
        assert_eq!(loaded.len(), 2);
        let hit_cmd = loaded
            .get(signature_cache_key_for_file(&cmd_exe).unwrap())
            .unwrap();
        assert_eq!(hit_cmd.status, SignatureStatus::Valid);
        let hit_fake = loaded
            .get(signature_cache_key_for_file(&unsigned_exe).unwrap())
            .unwrap();
        assert_eq!(hit_fake.status, SignatureStatus::Unsigned);
    }
}
