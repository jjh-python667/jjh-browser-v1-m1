use jjh_domain::{DomainError, ErrorCode, KernelChoice, ProfileState};
use jjh_fingerprint::FingerprintProfile;
use jjh_proxy::{GeoLocationInfo, UpstreamProxyConfig};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub fn validate_profile_id(id: &str) -> Result<(), DomainError> {
    let valid = !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if !valid {
        return Err(DomainError::new(
            ErrorCode::InvalidTransition,
            format!("invalid profile_id `{id}`: only [A-Za-z0-9_-] up to 64 chars allowed"),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileEntry {
    pub profile_id: String,
    pub name: String,
    pub group_name: String,
    pub notes: String,
    pub archived: bool,
    pub startup_urls: Vec<String>,
    pub proxy: Option<UpstreamProxyConfig>,
    pub fingerprint: FingerprintProfile,
    pub user_data_dir: PathBuf,
    pub runtime_state: ProfileState,
    pub active_daemon_pid: Option<u32>,
    pub active_browser_pid: Option<u32>,
    pub active_proxy_port: Option<u16>,
    pub last_error: Option<String>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub last_opened_ms: Option<u64>,
    #[serde(default)]
    pub auto_geo_align: bool,
    #[serde(default)]
    pub last_geo: Option<GeoLocationInfo>,
    #[serde(default)]
    pub kernel_choice: KernelChoice,
    #[serde(default)]
    pub addon_ids: Vec<String>,
    #[serde(default)]
    pub workspace_path: Option<String>,
}

impl ProfileEntry {
    pub fn sanitized(&self) -> Self {
        let mut out = self.clone();
        if let Some(p) = &mut out.proxy {
            if p.password.is_some() {
                p.password = Some("***".to_string());
            }
        }
        out
    }

    pub fn proxy_summary(&self) -> String {
        self.proxy
            .as_ref()
            .map_or_else(|| "直连 Direct".to_string(), |p| p.sanitized_summary())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CreateProfileRequest {
    pub profile_id: Option<String>,
    pub name: String,
    pub group_name: Option<String>,
    pub notes: Option<String>,
    pub startup_urls: Option<Vec<String>>,
    pub proxy: Option<UpstreamProxyConfig>,
    pub fingerprint_seed: Option<u64>,
    pub fingerprint_preset_idx: Option<usize>,
    pub fingerprint: Option<FingerprintProfile>,
    #[serde(default)]
    pub auto_geo_align: bool,
    #[serde(default)]
    pub kernel_choice: KernelChoice,
    #[serde(default)]
    pub addon_ids: Vec<String>,
    #[serde(default)]
    pub workspace_path: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateProfileRequest {
    pub name: Option<String>,
    pub group_name: Option<String>,
    pub notes: Option<String>,
    pub startup_urls: Option<Vec<String>>,
    pub proxy: Option<Option<UpstreamProxyConfig>>,
    pub fingerprint: Option<FingerprintProfile>,
    pub archived: Option<bool>,
    #[serde(default)]
    pub auto_geo_align: Option<bool>,
    #[serde(default)]
    pub kernel_choice: Option<KernelChoice>,
    #[serde(default)]
    pub addon_ids: Option<Vec<String>>,
    #[serde(default)]
    pub workspace_path: Option<Option<String>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProfileFilter {
    pub group_name: Option<String>,
    pub query: Option<String>,
    pub include_archived: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryReport {
    pub scanned_profiles: usize,
    pub stale_running_cleared: Vec<String>,
    pub stale_locks_drained: Vec<String>,
}

pub fn user_data_dir_for(data_root: &Path, profile_id: &str) -> PathBuf {
    data_root
        .join("profiles")
        .join(profile_id)
        .join("user_data")
}

pub fn profile_vault_dir(data_root: &Path, profile_id: &str) -> PathBuf {
    data_root.join("profiles").join(profile_id)
}

pub fn companion_antigravity_root(data_root: &Path, profile_id: &str) -> PathBuf {
    profile_vault_dir(data_root, profile_id)
        .join("companions")
        .join("antigravity")
}
