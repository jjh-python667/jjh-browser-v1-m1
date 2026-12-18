use crate::supervisor::{LaunchConfig, ProcessSupervisor};
use jjh_domain::{DomainError, IpcRequest, IpcResponse};
use jjh_platform_win::{
    accept_named_pipe_client, create_owner_named_pipe, read_pipe_line, write_pipe_frame,
};
use jjh_storage::Storage;
use std::path::Path;

/// Runs single-profile Daemon supervisor test server on an owner-ACL Named Pipe.
/// Never leaks Job handles outside this process.
#[allow(clippy::too_many_arguments)]
pub fn run_test_daemon_on_pipe(
    pipe_name: &str,
    profile_id: &str,
    user_data_dir: &Path,
    db_path: &Path,
    allow_edge_compat: bool,
    stabilize_ms: u64,
    tree_timeout_ms: u64,
    launch_cfg: Option<&LaunchConfig>,
) -> Result<(), DomainError> {
    let storage = Storage::open(db_path)?;
    let pipe = create_owner_named_pipe(pipe_name)?;
    let eff_cfg = launch_cfg.cloned().unwrap_or_default();
    let launch_res = ProcessSupervisor::launch_with_config(
        profile_id,
        profile_id,
        user_data_dir,
        allow_edge_compat,
        stabilize_ms,
        tree_timeout_ms,
        Some(&storage),
        &eff_cfg,
    );
    let mut session = match launch_res {
        Ok(s) => Some(s),
        Err(err) => {
            if accept_named_pipe_client(&pipe).is_ok() {
                let err_json = serde_json::to_string(&IpcResponse::Error {
                    code: err.code,
                    message: err.message.clone(),
                    win32_error: err.win32_error,
                })
                .unwrap_or_default();
                let _ = write_pipe_frame(&pipe, &err_json);
            }
            return Err(err);
        }
    };

    accept_named_pipe_client(&pipe)?;
    let report = match ProcessSupervisor::build_tree_report(
        session
            .as_ref()
            .expect("session present immediately after launch"),
    ) {
        Ok(r) => r,
        Err(err) => {
            let err_json = serde_json::to_string(&IpcResponse::Error {
                code: err.code,
                message: err.message.clone(),
                win32_error: err.win32_error,
            })
            .unwrap_or_default();
            let _ = write_pipe_frame(&pipe, &err_json);
            return Err(err);
        }
    };
    let ready_json = serde_json::to_string(&IpcResponse::Ready {
        report: Box::new(report),
    })
    .map_err(|e| DomainError::new(jjh_domain::ErrorCode::IpcError, e.to_string()))?;
    write_pipe_frame(&pipe, &ready_json)?;

    loop {
        let line = match read_pipe_line(&pipe) {
            Ok(s) if !s.is_empty() => s,
            _ => break,
        };
        let req: IpcRequest = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                let err_json = serde_json::to_string(&IpcResponse::Error {
                    code: jjh_domain::ErrorCode::IpcError,
                    message: format!("invalid IPC request: {e}"),
                    win32_error: None,
                })
                .unwrap_or_default();
                let _ = write_pipe_frame(&pipe, &err_json);
                continue;
            }
        };

        match req {
            IpcRequest::Ping => {
                let msg = serde_json::to_string(&IpcResponse::Pong {
                    daemon_pid: std::process::id(),
                })
                .unwrap_or_default();
                write_pipe_frame(&pipe, &msg)?;
            }
            IpcRequest::Status => {
                if let Some(sess) = session.as_ref() {
                    let rep = ProcessSupervisor::build_tree_report(sess)?;
                    let msg = serde_json::to_string(&IpcResponse::Ready {
                        report: Box::new(rep),
                    })
                    .unwrap_or_default();
                    write_pipe_frame(&pipe, &msg)?;
                }
            }
            IpcRequest::NormalClose { timeout_ms } => {
                if let Some(sess) = session.take() {
                    match ProcessSupervisor::graceful_wm_close(sess, timeout_ms, Some(&storage)) {
                        Ok((sent, remaining, released)) => {
                            let msg = serde_json::to_string(&IpcResponse::Closed {
                                wm_close_sent_count: sent,
                                remaining_job_pids: remaining,
                                jjh_lock_released: released,
                            })
                            .unwrap_or_default();
                            let _ = write_pipe_frame(&pipe, &msg);
                        }
                        Err(e) => {
                            let msg = serde_json::to_string(&IpcResponse::Error {
                                code: e.code,
                                message: e.message,
                                win32_error: e.win32_error,
                            })
                            .unwrap_or_default();
                            let _ = write_pipe_frame(&pipe, &msg);
                        }
                    }
                }
                break;
            }
            IpcRequest::HoldForExternalKill => {
                // Acknowledge and remain holding Job Object + Exclusive Lock until killed via TerminateProcess.
                let msg = serde_json::to_string(&IpcResponse::Pong {
                    daemon_pid: std::process::id(),
                })
                .unwrap_or_default();
                write_pipe_frame(&pipe, &msg)?;
                loop {
                    std::thread::sleep(std::time::Duration::from_millis(500));
                }
            }
        }
    }
    Ok(())
}
