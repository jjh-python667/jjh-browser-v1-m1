use crate::state::{ProcessState, ProfileState};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BrowserKind {
    GoogleChrome,
    UpstreamChromium,
    MicrosoftEdge,
    Camoufox,
    ThirdPartyChromiumFork,
}

impl BrowserKind {
    pub fn is_official_chrome_or_chromium(self) -> bool {
        matches!(
            self,
            BrowserKind::GoogleChrome | BrowserKind::UpstreamChromium
        )
    }

    pub fn is_gecko(self) -> bool {
        matches!(self, BrowserKind::Camoufox)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KernelChoice {
    #[default]
    EdgeCompat,
    CamoufoxV2,
}

impl KernelChoice {
    pub fn as_str(self) -> &'static str {
        match self {
            KernelChoice::EdgeCompat => "edge-compat",
            KernelChoice::CamoufoxV2 => "camoufox-v2",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustMode {
    #[default]
    AuthenticCodeSignature,
    PinnedOpenSource,
    BlockedUntrusted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProcessRole {
    Browser,
    Gpu,
    Renderer,
    Utility,
    NetworkService,
    Crashpad,
    OtherChild,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelBinding {
    pub browser_kind: BrowserKind,
    pub binary_path: String,
    pub version: String,
    pub product_name: String,
    pub sha256: String,
    pub signature_valid: bool,
    pub signer_subject: Option<String>,
    #[serde(default)]
    pub trust_mode: TrustMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileRecord {
    pub profile_id: String,
    pub name: String,
    pub user_data_dir: String,
    pub state: ProfileState,
    pub process_state: ProcessState,
    pub browser_pid: Option<u32>,
    pub browser_creation_time_100ns: Option<u64>,
    pub kernel: Option<KernelBinding>,
    pub updated_at_epoch_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub creation_time_100ns: u64,
    pub role: ProcessRole,
    pub exe_name: String,
    pub in_job: bool,
    pub command_line_hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxTokenEvidence {
    pub pid: u32,
    pub role: ProcessRole,
    pub integrity_sid: String,
    pub integrity_rid: u32,
    pub integrity_label: String,
    pub is_app_container: bool,
    pub browser_version: String,
    pub collected_at_epoch_ms: u64,
    pub sandbox_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileLockStatus {
    pub jjh_lock_path: String,
    pub jjh_lock_held: bool,
    pub chromium_native_lock_files: Vec<String>,
    pub chromium_native_active_lock: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeSnapshotReport {
    pub daemon_pid: u32,
    pub daemon_creation_time_100ns: u64,
    pub browser_pid: u32,
    pub browser_creation_time_100ns: u64,
    pub browser_kind: BrowserKind,
    pub browser_version: String,
    pub user_data_dir: String,
    pub jjh_lock_path: String,
    pub outer_job_present: bool,
    pub inner_job_active: bool,
    pub job_expansion_events: Vec<usize>,
    pub proxy_local_port: Option<u16>,
    pub proxy_summary: Option<String>,
    pub processes: Vec<ProcessIdentity>,
    pub sandbox_evidences: Vec<SandboxTokenEvidence>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EvidenceClassification {
    #[serde(rename = "REAL")]
    Real,
    #[serde(rename = "PARTIAL")]
    Partial,
    #[serde(rename = "MOCK")]
    Mock,
    #[serde(rename = "DESIGN")]
    Design,
    #[serde(rename = "BLOCKED")]
    Blocked,
    #[serde(rename = "FAILED")]
    Failed,
    #[serde(rename = "UNKNOWN")]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    Status,
    NormalClose { timeout_ms: u32 },
    HoldForExternalKill,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IpcResponse {
    Pong {
        daemon_pid: u32,
    },
    Ready {
        report: Box<TreeSnapshotReport>,
    },
    Closed {
        wm_close_sent_count: usize,
        remaining_job_pids: usize,
        jjh_lock_released: bool,
    },
    Error {
        code: crate::errors::ErrorCode,
        message: String,
        win32_error: Option<u32>,
    },
}
