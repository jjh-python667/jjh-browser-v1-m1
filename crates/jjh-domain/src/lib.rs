pub mod errors;
pub mod state;
pub mod types;

pub use errors::{DomainError, ErrorCode};
pub use state::{ProcessState, ProfileState};
pub use types::{
    BrowserKind, EvidenceClassification, IpcRequest, IpcResponse, KernelBinding, KernelChoice,
    ProcessIdentity, ProcessRole, ProfileLockStatus, ProfileRecord, SandboxTokenEvidence,
    TreeSnapshotReport, TrustMode,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_state_machine_enforces_valid_transitions() {
        let s = ProfileState::Created;
        let s = s.transition(ProfileState::Starting).expect("start allowed");
        let s = s.transition(ProfileState::Running).expect("run allowed");
        let s = s.transition(ProfileState::Stopping).expect("stop allowed");
        let s = s
            .transition(ProfileState::Stopped)
            .expect("stopped allowed");
        assert!(s.transition(ProfileState::Starting).is_ok());

        let bad = ProfileState::Created.transition(ProfileState::Running);
        assert!(bad.is_err());
        assert_eq!(bad.unwrap_err().code, ErrorCode::InvalidTransition);
    }

    #[test]
    fn browser_kind_never_conflates_edge_with_chrome() {
        assert!(BrowserKind::GoogleChrome.is_official_chrome_or_chromium());
        assert!(BrowserKind::UpstreamChromium.is_official_chrome_or_chromium());
        assert!(!BrowserKind::MicrosoftEdge.is_official_chrome_or_chromium());
        assert!(!BrowserKind::Camoufox.is_official_chrome_or_chromium());
        assert!(BrowserKind::Camoufox.is_gecko());
        assert!(!BrowserKind::ThirdPartyChromiumFork.is_official_chrome_or_chromium());
    }
}
