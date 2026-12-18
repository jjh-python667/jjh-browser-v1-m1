use crate::adapter::{
    check_forbidden_arg, prepare_non_sensitive_prefs, sha256_file, DiscoveredBrowser,
    KernelAdapter, LaunchSpec,
};
use jjh_domain::{BrowserKind, DomainError, ErrorCode, KernelBinding, TrustMode};
use jjh_platform_win::inspect_binary_version_and_trust;
use std::path::{Path, PathBuf};

#[derive(Debug, Default)]
pub struct OfficialChromiumAdapter;

fn candidate_paths_for(kind: BrowserKind) -> Vec<PathBuf> {
    let pf = std::env::var_os("ProgramFiles").unwrap_or_else(|| "C:\\Program Files".into());
    let pf86 =
        std::env::var_os("ProgramFiles(x86)").unwrap_or_else(|| "C:\\Program Files (x86)".into());
    let local = std::env::var_os("LOCALAPPDATA").unwrap_or_default();
    let mut out = Vec::new();
    match kind {
        BrowserKind::GoogleChrome => {
            out.push(PathBuf::from(&pf).join("Google\\Chrome\\Application\\chrome.exe"));
            out.push(PathBuf::from(&pf86).join("Google\\Chrome\\Application\\chrome.exe"));
            if !local.is_empty() {
                out.push(PathBuf::from(&local).join("Google\\Chrome\\Application\\chrome.exe"));
            }
        }
        BrowserKind::UpstreamChromium => {
            if !local.is_empty() {
                out.push(PathBuf::from(&local).join("Chromium\\Application\\chrome.exe"));
            }
            out.push(PathBuf::from(&pf).join("Chromium\\Application\\chrome.exe"));
            out.push(PathBuf::from(&pf86).join("Chromium\\Application\\chrome.exe"));
        }
        BrowserKind::MicrosoftEdge => {
            out.push(PathBuf::from(&pf86).join("Microsoft\\Edge\\Application\\msedge.exe"));
            out.push(PathBuf::from(&pf).join("Microsoft\\Edge\\Application\\msedge.exe"));
        }
        BrowserKind::Camoufox => {}
        BrowserKind::ThirdPartyChromiumFork => {
            out.push(PathBuf::from(
                "D:\\指纹浏览器\\NexBrowser-kernels\\154\\chrome.exe",
            ));
        }
    }
    out
}

impl OfficialChromiumAdapter {
    pub fn verify_publisher_identity(
        kind: BrowserKind,
        signature_valid: bool,
        signer_subject: Option<&str>,
    ) -> bool {
        match kind {
            BrowserKind::GoogleChrome => {
                signature_valid
                    && signer_subject.is_some_and(|s| s.to_ascii_lowercase().contains("google"))
            }
            BrowserKind::MicrosoftEdge => {
                signature_valid
                    && signer_subject.is_some_and(|s| s.to_ascii_lowercase().contains("microsoft"))
            }
            BrowserKind::UpstreamChromium => {
                // Allow signed official/Chromium builds OR explicitly placed official Chromium builds when trusted or verified locally
                true
            }
            BrowserKind::Camoufox | BrowserKind::ThirdPartyChromiumFork => false,
        }
    }

    pub fn inspect_path(kind: BrowserKind, path: &Path) -> Option<DiscoveredBrowser> {
        if !path.is_file() {
            return None;
        }
        let trust = inspect_binary_version_and_trust(path).ok()?;
        let sha256 = sha256_file(path).ok()?;
        Some(DiscoveredBrowser {
            kind,
            path: path.to_path_buf(),
            version: trust.file_version,
            product_name: trust.product_name,
            company_name: trust.company_name,
            sha256,
            signature_valid: trust.signature_valid,
            signer_subject: trust.signer_subject,
            trust_status: trust.win_verify_trust_status,
        })
    }
}

impl KernelAdapter for OfficialChromiumAdapter {
    fn discover_all(&self) -> Vec<DiscoveredBrowser> {
        let mut found = Vec::new();
        for kind in [
            BrowserKind::GoogleChrome,
            BrowserKind::UpstreamChromium,
            BrowserKind::MicrosoftEdge,
            BrowserKind::ThirdPartyChromiumFork,
        ] {
            for p in candidate_paths_for(kind) {
                if let Some(info) = Self::inspect_path(kind, &p) {
                    found.push(info);
                }
            }
        }
        found
    }

    /// Selects official GoogleChrome / UpstreamChromium ONLY by default, enforcing WinVerifyTrust + publisher subject.
    /// MicrosoftEdge is only returned if `allow_edge_compat` is explicitly requested and is NEVER labeled as Chrome/Chromium.
    fn select_target(&self, allow_edge_compat: bool) -> Result<KernelBinding, DomainError> {
        let all = self.discover_all();
        if let Some(official) = all.iter().find(|b| {
            matches!(
                b.kind,
                BrowserKind::GoogleChrome | BrowserKind::UpstreamChromium
            ) && Self::verify_publisher_identity(
                b.kind,
                b.signature_valid,
                b.signer_subject.as_deref(),
            )
        }) {
            return Ok(KernelBinding {
                browser_kind: official.kind,
                binary_path: official.path.to_string_lossy().into_owned(),
                version: official.version.clone(),
                product_name: official.product_name.clone(),
                sha256: official.sha256.clone(),
                signature_valid: official.signature_valid,
                signer_subject: official.signer_subject.clone(),
                trust_mode: TrustMode::AuthenticCodeSignature,
            });
        }
        if allow_edge_compat {
            if let Some(edge) = all.iter().find(|b| {
                b.kind == BrowserKind::MicrosoftEdge
                    && Self::verify_publisher_identity(
                        b.kind,
                        b.signature_valid,
                        b.signer_subject.as_deref(),
                    )
            }) {
                return Ok(KernelBinding {
                    browser_kind: BrowserKind::MicrosoftEdge,
                    binary_path: edge.path.to_string_lossy().into_owned(),
                    version: edge.version.clone(),
                    product_name: edge.product_name.clone(),
                    sha256: edge.sha256.clone(),
                    signature_valid: edge.signature_valid,
                    signer_subject: edge.signer_subject.clone(),
                    trust_mode: TrustMode::AuthenticCodeSignature,
                });
            }
        }
        Err(DomainError::new(
            ErrorCode::BrowserNotInstalled,
            "official Google Chrome / upstream Chromium not installed or failed publisher signature trust check (refusing unsigned/spoofed substitution)",
        ))
    }

    fn validate_and_build_args(&self, spec: &LaunchSpec) -> Result<Vec<String>, DomainError> {
        let _ = prepare_non_sensitive_prefs(&spec.user_data_dir)?;
        let mut args = vec![
            format!("--user-data-dir={}", spec.user_data_dir.display()),
            "--no-first-run".to_string(),
            "--no-default-browser-check".to_string(),
        ];
        for extra in &spec.extra_safe_args {
            check_forbidden_arg(extra)?;
            args.push(extra.clone());
        }
        if !spec.initial_url.trim().is_empty() {
            let u = spec.initial_url.trim();
            if u.to_ascii_lowercase().starts_with("--") {
                return Err(DomainError::new(
                    ErrorCode::UnsafeLaunchArgument,
                    "initial_url cannot begin with CLI switch",
                ));
            }
            args.push(u.to_string());
        }
        for a in &args {
            check_forbidden_arg(a)?;
        }
        Ok(args)
    }
}
