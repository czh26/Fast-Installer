//! 系统还原点异步创建封装（`SRSetRestorePointW`）。
//!
//! 根据 PLAN.md 5.2：
//! - Windows 10/11 默认可能关闭系统保护，且 `SRSetRestorePointW` 内置 **24 小时（1440 分钟）冷却期**；
//! - 本模块提供异步不阻塞调用，且无论成功、处于冷却期、系统保护关闭还是权限不足，
//!   均只返回明确的状态枚举 [`RestorePointOutcome`]，绝不返回错误或阻断主清理流程。

use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_NOT_SUPPORTED, ERROR_PRIVILEGE_NOT_HELD,
    ERROR_SERVICE_DISABLED, ERROR_SUCCESS,
};
use windows::Win32::System::Restore::{
    APPLICATION_UNINSTALL, BEGIN_SYSTEM_CHANGE, END_SYSTEM_CHANGE, MAX_DESC_W, RESTOREPOINTINFOW,
    SRSetRestorePointW, STATEMGRSTATUS,
};

/// 调用 Windows `SRSetRestorePointW` 的执行结果状态。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RestorePointOutcome {
    /// 成功创建系统还原点。
    Created {
        /// 系统分配的还原点序列号。
        sequence_number: i64,
        /// 还原点描述文本。
        description: String,
    },
    /// 按预期跳过（如系统保护未开启、24 小时冷却期内或当前进程非管理员权限）。
    Skipped {
        /// 跳过的简体中文原因说明。
        reason: String,
    },
    /// 创建过程中收到其他系统状态码（已记录原因但不阻断主流程）。
    Failed {
        /// 失败的简体中文原因说明。
        reason: String,
    },
}

impl RestorePointOutcome {
    /// 返回便于日志或 UI 展示的一行状态摘要。
    pub fn summary(&self) -> String {
        match self {
            RestorePointOutcome::Created {
                sequence_number,
                description,
            } => format!("已创建系统还原点（#{sequence_number}：{description}）"),
            RestorePointOutcome::Skipped { reason } => format!("已跳过系统还原点：{reason}"),
            RestorePointOutcome::Failed { reason } => format!("创建系统还原点未完成：{reason}"),
        }
    }
}

/// 异步系统还原点创建句柄（构造即返回，不阻塞调用线程）。
pub struct RestorePointHandle {
    result: Arc<Mutex<Option<RestorePointOutcome>>>,
    thread: Option<JoinHandle<()>>,
}

impl RestorePointHandle {
    /// 非阻塞轮询结果；若后台线程仍在执行则立即返回 `None`。
    pub fn try_get(&self) -> Option<RestorePointOutcome> {
        self.result
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 在指定超时时间内等待结果（不保证超时前一定完成）；超时仍未完成时返回 `None`。
    pub fn wait_timeout(&self, timeout: Duration) -> Option<RestorePointOutcome> {
        let start = Instant::now();
        loop {
            if let Some(out) = self.try_get() {
                return Some(out);
            }
            if start.elapsed() >= timeout {
                return None;
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// 等待后台还原点线程彻底结束并取出最终结果。
    pub fn join(mut self) -> RestorePointOutcome {
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        self.try_get()
            .unwrap_or_else(|| RestorePointOutcome::Failed {
                reason: "后台还原点线程异常终止".to_owned(),
            })
    }
}

/// 在后台线程异步触发创建 Windows 系统还原点，调用方立即返回 [`RestorePointHandle`]（绝不阻塞）。
pub fn create_restore_point_async(description: impl Into<String>) -> RestorePointHandle {
    let desc = description.into();
    let result = Arc::new(Mutex::new(None));
    let shared = Arc::clone(&result);

    let spawn_res = thread::Builder::new()
        .name("fu-restore-point".to_owned())
        .spawn(move || {
            let outcome = create_restore_point_sync(&desc);
            let mut guard = shared.lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some(outcome);
        });

    match spawn_res {
        Ok(handle) => RestorePointHandle {
            result,
            thread: Some(handle),
        },
        Err(err) => {
            {
                let mut guard = result.lock().unwrap_or_else(|e| e.into_inner());
                *guard = Some(RestorePointOutcome::Failed {
                    reason: format!("启动后台还原点线程失败：{err}"),
                });
            }
            RestorePointHandle {
                result,
                thread: None,
            }
        }
    }
}

/// 同步尝试调用 `SRSetRestorePointW` 创建系统还原点。
///
/// 永远不会抛出 `Err`：遇到系统保护关闭、`1440` 分钟冷却期、权限不足或接口不可用时，
/// 统一返回 [`RestorePointOutcome::Skipped`] 或 [`RestorePointOutcome::Failed`]。
pub fn create_restore_point_sync(description: &str) -> RestorePointOutcome {
    let clean_desc = if description.trim().is_empty() {
        "Fast Uninstaller 清理前还原点".to_owned()
    } else {
        description.trim().to_owned()
    };

    let mut desc_buf = [0u16; 256];
    copy_description_utf16(&clean_desc, &mut desc_buf);

    let begin_info = RESTOREPOINTINFOW {
        dwEventType: BEGIN_SYSTEM_CHANGE,
        dwRestorePtType: APPLICATION_UNINSTALL,
        llSequenceNumber: 0,
        szDescription: desc_buf,
    };

    let mut status = STATEMGRSTATUS::default();
    // SAFETY: `begin_info` 与 `status` 均为栈上已完整初始化的 Win32 结构体。
    let begin_ok = unsafe { SRSetRestorePointW(&begin_info, &mut status) }.as_bool();
    let n_status = status.nStatus;
    let seq = status.llSequenceNumber;

    if !begin_ok {
        return classify_sr_failure(n_status);
    }

    // Windows 8+ 在 1440 分钟冷却期内经常返回 TRUE + ERROR_SUCCESS 但序列号为 0，表示已静默跳过创建。
    if n_status == ERROR_SUCCESS && seq == 0 {
        return RestorePointOutcome::Skipped {
            reason: "处于 Windows 系统还原点 24 小时（1440 分钟）冷却期内，已自动跳过".to_owned(),
        };
    }

    let end_info = RESTOREPOINTINFOW {
        dwEventType: END_SYSTEM_CHANGE,
        dwRestorePtType: APPLICATION_UNINSTALL,
        llSequenceNumber: seq,
        szDescription: [0u16; 256],
    };
    let mut end_status = STATEMGRSTATUS::default();
    // SAFETY: `end_info` 携带前面系统返回的序列号 `seq`，用于正常闭合还原点事务。
    let end_ok = unsafe { SRSetRestorePointW(&end_info, &mut end_status) }.as_bool();
    let end_code = end_status.nStatus;

    if !end_ok {
        return classify_sr_failure(end_code);
    }

    RestorePointOutcome::Created {
        sequence_number: seq,
        description: clean_desc,
    }
}

fn copy_description_utf16(src: &str, dst: &mut [u16; 256]) {
    let max_units = (MAX_DESC_W as usize).min(dst.len()).saturating_sub(1);
    for (idx, unit) in src.encode_utf16().take(max_units).enumerate() {
        dst[idx] = unit;
    }
    dst[max_units] = 0;
}

fn classify_sr_failure(status: windows::Win32::Foundation::WIN32_ERROR) -> RestorePointOutcome {
    let code = status.0;
    if status == ERROR_ACCESS_DENIED || status == ERROR_PRIVILEGE_NOT_HELD {
        return RestorePointOutcome::Skipped {
            reason: format!("当前进程权限不足（错误码 {code}），跳过创建系统还原点"),
        };
    }
    if status == ERROR_SERVICE_DISABLED || code == 1060 || code == 1062 {
        return RestorePointOutcome::Skipped {
            reason: format!("Windows 系统保护或卷影复制服务未启用（错误码 {code}），已跳过"),
        };
    }
    if status == ERROR_ALREADY_EXISTS {
        return RestorePointOutcome::Skipped {
            reason: "处于系统还原点创建冷却期内（1440 分钟），已跳过".to_owned(),
        };
    }
    if status == ERROR_NOT_SUPPORTED {
        return RestorePointOutcome::Skipped {
            reason: "当前系统环境不支持创建系统还原点，已跳过".to_owned(),
        };
    }
    let msg = windows::core::Error::from_hresult(status.to_hresult()).message();
    RestorePointOutcome::Failed {
        reason: format!("SRSetRestorePointW 返回错误码 {code}：{msg}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_point_async_never_panics_or_blocks_caller() {
        let handle = create_restore_point_async("Fast Uninstaller 单元测试还原点");
        let outcome = handle.join();
        assert!(!outcome.summary().is_empty());
        assert!(matches!(
            outcome,
            RestorePointOutcome::Created { .. }
                | RestorePointOutcome::Skipped { .. }
                | RestorePointOutcome::Failed { .. }
        ));
    }

    #[test]
    fn copy_description_truncates_safely_with_null_terminator() {
        let long_text = "A".repeat(400);
        let mut buf = [1u16; 256];
        copy_description_utf16(&long_text, &mut buf);
        assert_eq!(buf[255], 0);
        assert_eq!(buf[0], b'A' as u16);
    }
}
