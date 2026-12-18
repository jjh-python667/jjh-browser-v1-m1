pub mod ipc;
pub mod supervisor;

pub use ipc::run_test_daemon_on_pipe;
pub use supervisor::{
    describe_browser_kind, epoch_ms_now, LaunchConfig, ManagedBrowserSession, ProcessSupervisor,
};

#[cfg(test)]
mod tests {
    use super::*;
    use jjh_domain::{BrowserKind, IpcRequest, IpcResponse};

    #[test]
    fn daemon_ipc_roundtrip_and_browser_labels() {
        let req = IpcRequest::NormalClose { timeout_ms: 12000 };
        let enc = serde_json::to_string(&req).expect("serialize request");
        let dec: IpcRequest = serde_json::from_str(&enc).expect("deserialize request");
        assert_eq!(req, dec);

        let resp = IpcResponse::Closed {
            wm_close_sent_count: 1,
            remaining_job_pids: 0,
            jjh_lock_released: true,
        };
        let renc = serde_json::to_string(&resp).expect("serialize response");
        let rdec: IpcResponse = serde_json::from_str(&renc).expect("deserialize response");
        assert_eq!(resp, rdec);

        assert_eq!(
            describe_browser_kind(BrowserKind::GoogleChrome),
            "GoogleChrome"
        );
        assert_eq!(
            describe_browser_kind(BrowserKind::MicrosoftEdge),
            "MicrosoftEdge (compat)"
        );
        assert!(epoch_ms_now() > 0);
    }
}
