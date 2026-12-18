use serde::{Deserialize, Serialize};
use std::fmt;

/// Standardized M1 error codes aligned with safety and lifecycle invariants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorCode {
    InvalidTransition,
    BrowserNotInstalled,
    UnsafeLaunchArgument,
    JobCreationFailed,
    JobLimitConfigFailed,
    SuspendedSpawnFailed,
    JobAssignmentFailed,
    NotInJobAfterAssign,
    ResumeFailed,
    ProcessTreeTimeout,
    WindowCloseTimeout,
    ResidualProcessDetected,
    HandleInheritanceLeak,
    SandboxEvidenceMissing,
    ProfileLocked,
    ProfileLockNotReleased,
    StorageError,
    IpcError,
    ProxyPreflightFailed,
    ProxyBridgeError,
    FingerprintConsistencyError,
    CookieAppBoundUnsupported,
    BackupAuthFailed,
    GeoIpError,
    SyncError,
    KernelTrustFailed,
    Win32Error,
    Timeout,
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainError {
    pub code: ErrorCode,
    pub message: String,
    pub win32_error: Option<u32>,
}

impl DomainError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            win32_error: None,
        }
    }

    pub fn with_win32(code: ErrorCode, message: impl Into<String>, win32_error: u32) -> Self {
        Self {
            code,
            message: message.into(),
            win32_error: Some(win32_error),
        }
    }
}

impl fmt::Display for DomainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.win32_error {
            Some(err) => write!(f, "[{}] {} (win32={})", self.code, self.message, err),
            None => write!(f, "[{}] {}", self.code, self.message),
        }
    }
}

impl std::error::Error for DomainError {}
