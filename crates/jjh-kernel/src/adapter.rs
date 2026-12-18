use jjh_domain::{BrowserKind, DomainError, ErrorCode, KernelBinding};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};

pub(crate) fn sha256_file(path: &Path) -> Result<String, DomainError> {
    let mut f = std::fs::File::open(path).map_err(|e| {
        DomainError::new(
            ErrorCode::BrowserNotInstalled,
            format!("failed opening browser binary {}: {e}", path.display()),
        )
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf).map_err(|e| {
            DomainError::new(
                ErrorCode::Win32Error,
                format!("read error hashing {}: {e}", path.display()),
            )
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Ok(digest.iter().map(|b| format!("{b:02X}")).collect())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredBrowser {
    pub kind: BrowserKind,
    pub path: PathBuf,
    pub version: String,
    pub product_name: String,
    pub company_name: String,
    pub sha256: String,
    pub signature_valid: bool,
    pub signer_subject: Option<String>,
    pub trust_status: i32,
}

#[derive(Debug, Clone)]
pub struct LaunchSpec {
    pub user_data_dir: PathBuf,
    pub initial_url: String,
    pub extra_safe_args: Vec<String>,
}

pub trait KernelAdapter {
    fn discover_all(&self) -> Vec<DiscoveredBrowser>;
    fn select_target(&self, allow_edge_compat: bool) -> Result<KernelBinding, DomainError>;
    fn validate_and_build_args(&self, spec: &LaunchSpec) -> Result<Vec<String>, DomainError>;
}

pub fn check_forbidden_arg(arg: &str) -> Result<(), DomainError> {
    let trimmed = arg.trim();
    let lower = trimmed.to_ascii_lowercase();
    if let Some(proxy_val) = lower.strip_prefix("--proxy-server=") {
        // Strictly allow ONLY ephemeral local loopback bridge without embedded credentials
        let is_loopback = (proxy_val.starts_with("http://127.0.0.1:")
            || proxy_val.starts_with("127.0.0.1:"))
            && !proxy_val.contains('@');
        if is_loopback {
            return Ok(());
        }
        return Err(DomainError::new(
            ErrorCode::UnsafeLaunchArgument,
            format!("external or credential-bearing --proxy-server rejected: {arg}"),
        ));
    }
    if let Some(bypass) = lower.strip_prefix("--proxy-bypass-list=") {
        if bypass == "<-loopback>" {
            return Ok(());
        }
        return Err(DomainError::new(
            ErrorCode::UnsafeLaunchArgument,
            format!("arbitrary --proxy-bypass-list rejected (only <-loopback> permitted): {arg}"),
        ));
    }
    let forbidden_prefixes = [
        "--no-sandbox",
        "--remote-debugging-port",
        "--remote-debugging-pipe",
        "--disable-web-security",
        "--load-extension",
        "--proxy-server",
        "--cookie",
        "--password",
        "--token",
        "cookie=",
        "token=",
        "password=",
    ];
    for pref in forbidden_prefixes {
        if lower == pref || lower.starts_with(pref) {
            return Err(DomainError::new(
                ErrorCode::UnsafeLaunchArgument,
                format!("forbidden launch argument rejected: {arg}"),
            ));
        }
    }
    Ok(())
}

pub fn prepare_non_sensitive_prefs(user_data_dir: &Path) -> Result<PathBuf, DomainError> {
    prepare_profile_preferences(user_data_dir, true, None)
}

pub fn prepare_profile_preferences(
    user_data_dir: &Path,
    webrtc_leak_protection: bool,
    extra_patch: Option<&serde_json::Map<String, serde_json::Value>>,
) -> Result<PathBuf, DomainError> {
    std::fs::create_dir_all(user_data_dir).map_err(|e| {
        DomainError::new(
            ErrorCode::Win32Error,
            format!(
                "cannot create user-data-dir {}: {e}",
                user_data_dir.display()
            ),
        )
    })?;
    let default_dir = user_data_dir.join("Default");
    std::fs::create_dir_all(&default_dir).map_err(|e| {
        DomainError::new(
            ErrorCode::Win32Error,
            format!("cannot create Default profile dir: {e}"),
        )
    })?;
    let prefs_path = default_dir.join("Preferences");
    let mut root_obj: serde_json::Map<String, serde_json::Value> = if prefs_path.exists() {
        std::fs::read(&prefs_path)
            .ok()
            .and_then(|raw| serde_json::from_slice(&raw).ok())
            .unwrap_or_default()
    } else {
        serde_json::Map::new()
    };

    root_obj.insert(
        "profile".into(),
        serde_json::json!({
            "exit_type": "Normal",
            "exited_cleanly": true
        }),
    );
    root_obj.insert(
        "browser".into(),
        serde_json::json!({
            "has_seen_welcome_page": true
        }),
    );
    if webrtc_leak_protection {
        root_obj.insert(
            "webrtc".into(),
            serde_json::json!({
                "ip_handling_policy": "disable_non_proxied_udp",
                "multiple_routes_enabled": false,
                "nonproxied_udp_enabled": false
            }),
        );
    }
    if let Some(patch) = extra_patch {
        for (k, v) in patch {
            root_obj.insert(k.clone(), v.clone());
        }
    }

    let raw = serde_json::to_vec_pretty(&serde_json::Value::Object(root_obj)).map_err(|e| {
        DomainError::new(
            ErrorCode::StorageError,
            format!("serialize prefs failed: {e}"),
        )
    })?;
    std::fs::write(&prefs_path, raw).map_err(|e| {
        DomainError::new(ErrorCode::StorageError, format!("write prefs failed: {e}"))
    })?;
    Ok(prefs_path)
}
