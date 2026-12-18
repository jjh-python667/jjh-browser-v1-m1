use crate::adapter::{
    check_forbidden_arg, sha256_file, DiscoveredBrowser, KernelAdapter, LaunchSpec,
};
use jjh_domain::{BrowserKind, DomainError, ErrorCode, KernelBinding, TrustMode};
use jjh_platform_win::inspect_binary_version_and_trust;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const CAMOUFOX_UPSTREAM_URL: &str = "https://github.com/daijro/camoufox/releases";
pub const CAMOUFOX_OFFICIAL_FALLBACK_URL: &str = "https://github.com/coryking/camoufox/releases/download/v142.0.1-fork.26/camoufox-142.0.1-fork.26-win.x86_64.zip";
pub const CAMOUFOX_OFFICIAL_FALLBACK_SHA256: &str =
    "1b65a49e22fb9b87704f4de870eee36751a8771b7affb67585dccfe0279fb851";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelPinnedFile {
    pub relative_path: String,
    pub size_bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelTrustLock {
    pub schema_version: u32,
    pub kernel_id: String,
    pub version: String,
    pub trust_mode: String,
    pub source_repo: String,
    pub release_url: String,
    pub archive_sha256: String,
    pub entry_binary: String,
    pub files: Vec<KernelPinnedFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CamoufoxInstallStatus {
    pub installed: bool,
    pub trust_verified: bool,
    pub trust_mode: TrustMode,
    pub version: Option<String>,
    pub kernel_dir: String,
    pub binary_path: Option<String>,
    pub sha256: Option<String>,
    pub signature_valid: bool,
    pub signer_subject: Option<String>,
    pub pinned_file_count: usize,
    pub verified_file_count: usize,
    pub download_url_hint: String,
    pub fallback_download_url: String,
    pub fallback_archive_sha256: String,
    pub target_install_dir: String,
    pub detail: String,
}

#[derive(Debug, Clone, Default)]
pub struct CamoufoxUserJsOptions {
    pub locale: String,
    pub device_scale_factor: f64,
    pub proxy_local_port: Option<u16>,
    pub route_loopback_through_proxy: bool,
    pub webrtc_leak_protection: bool,
}

pub fn check_camoufox_forbidden_arg(arg: &str) -> Result<(), DomainError> {
    check_forbidden_arg(arg)?;
    let lower = arg.trim().to_ascii_lowercase();
    let forbidden = [
        "-no-deelevate",
        "--no-deelevate",
        "-jsdebugger",
        "--jsdebugger",
        "-start-debugger-server",
        "--start-debugger-server",
        "-marionette",
        "--marionette",
    ];
    for pat in forbidden {
        if lower == pat || lower.starts_with(&format!("{pat}=")) {
            return Err(DomainError::new(
                ErrorCode::UnsafeLaunchArgument,
                format!("forbidden Camoufox argument rejected: {arg}"),
            ));
        }
    }
    Ok(())
}

pub fn check_camoufox_forbidden_env(env: &[(String, String)]) -> Result<(), DomainError> {
    for (k, v) in env {
        let ku = k.trim().to_ascii_uppercase();
        if ku == "MOZ_DISABLE_CONTENT_SANDBOX"
            || ku == "MOZ_DISABLE_NPAPI_SANDBOX"
            || ku == "MOZ_DISABLE_RDD_SANDBOX"
            || ku == "MOZ_DISABLE_SOCKET_PROCESS_SANDBOX"
            || ku == "MOZ_DISABLE_GPU_SANDBOX"
            || ku == "MOZ_DISABLE_GMP_SANDBOX"
        {
            return Err(DomainError::new(
                ErrorCode::UnsafeLaunchArgument,
                format!(
                    "sandbox disable environment variable forbidden ({k}={v}); native Gecko sandbox must remain active"
                ),
            ));
        }
    }
    Ok(())
}

fn candidate_camoufox_dirs(data_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(d) = data_dir {
        dirs.push(d.join("kernels").join("camoufox"));
    }
    if let Ok(cwd) = std::env::current_dir() {
        let c = cwd.join("data").join("kernels").join("camoufox");
        if !dirs.contains(&c) {
            dirs.push(c);
        }
    }
    let workspace_fallback = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.join("data").join("kernels").join("camoufox"));
    if let Some(w) = workspace_fallback {
        if !dirs.contains(&w) {
            dirs.push(w);
        }
    }
    dirs
}

/// Validates `<kernel_dir>/kernel-trust.lock.json` against every pinned file on disk.
/// Never auto-generates or bypasses missing/mismatched lockfiles on launch.
pub fn verify_camoufox_trust_dir(kernel_dir: &Path) -> Result<CamoufoxInstallStatus, DomainError> {
    let target_hint = kernel_dir.to_string_lossy().into_owned();
    let exe_path = kernel_dir.join("camoufox.exe");
    if !exe_path.is_file() {
        return Err(DomainError::new(
            ErrorCode::BrowserNotInstalled,
            format!(
                "Camoufox kernel not found at {}; download release archive to <data-dir>\\kernels\\camoufox\\",
                exe_path.display()
            ),
        ));
    }

    let lock_path = kernel_dir.join("kernel-trust.lock.json");
    let lock_raw = std::fs::read(&lock_path).map_err(|e| {
        DomainError::new(
            ErrorCode::KernelTrustFailed,
            format!(
                "PinnedOpenSource trust lock missing at {} ({e}); refusing unpinned binary",
                lock_path.display()
            ),
        )
    })?;
    let lock: KernelTrustLock = serde_json::from_slice(&lock_raw).map_err(|e| {
        DomainError::new(
            ErrorCode::KernelTrustFailed,
            format!("invalid kernel-trust.lock.json: {e}"),
        )
    })?;

    if lock.trust_mode != "PinnedOpenSource"
        || lock.entry_binary != "camoufox.exe"
        || lock.files.is_empty()
    {
        return Err(DomainError::new(
            ErrorCode::KernelTrustFailed,
            "kernel-trust.lock.json malformed or wrong trust_mode",
        ));
    }

    let has_exe = lock.files.iter().any(|f| f.relative_path == "camoufox.exe");
    let has_xul = lock.files.iter().any(|f| f.relative_path == "xul.dll");
    if !has_exe || !has_xul {
        return Err(DomainError::new(
            ErrorCode::KernelTrustFailed,
            "kernel-trust.lock.json must pin both camoufox.exe and xul.dll",
        ));
    }

    let mut verified_count = 0usize;
    let mut exe_sha256 = String::new();
    for entry in &lock.files {
        if entry.relative_path.contains("..") || Path::new(&entry.relative_path).is_absolute() {
            return Err(DomainError::new(
                ErrorCode::KernelTrustFailed,
                format!(
                    "unsafe path in kernel-trust.lock.json: {}",
                    entry.relative_path
                ),
            ));
        }
        let target = kernel_dir.join(&entry.relative_path);
        if !target.is_file() {
            return Err(DomainError::new(
                ErrorCode::KernelTrustFailed,
                format!("pinned kernel file missing: {}", target.display()),
            ));
        }
        let actual_sha = sha256_file(&target)?;
        if !actual_sha.eq_ignore_ascii_case(&entry.sha256) {
            return Err(DomainError::new(
                ErrorCode::KernelTrustFailed,
                format!(
                    "SHA-256 mismatch for {}: expected {}, got {}",
                    entry.relative_path, entry.sha256, actual_sha
                ),
            ));
        }
        if entry.relative_path == "camoufox.exe" {
            exe_sha256 = actual_sha;
        }
        verified_count += 1;
    }

    let trust = inspect_binary_version_and_trust(&exe_path).ok();
    let sig_valid = trust.as_ref().is_some_and(|t| t.signature_valid);
    let signer_subject = trust.as_ref().and_then(|t| t.signer_subject.clone());

    Ok(CamoufoxInstallStatus {
        installed: true,
        trust_verified: true,
        trust_mode: TrustMode::PinnedOpenSource,
        version: Some(lock.version),
        kernel_dir: target_hint.clone(),
        binary_path: Some(exe_path.to_string_lossy().into_owned()),
        sha256: Some(exe_sha256),
        signature_valid: sig_valid,
        signer_subject,
        pinned_file_count: lock.files.len(),
        verified_file_count: verified_count,
        download_url_hint: CAMOUFOX_UPSTREAM_URL.to_string(),
        fallback_download_url: CAMOUFOX_OFFICIAL_FALLBACK_URL.to_string(),
        fallback_archive_sha256: CAMOUFOX_OFFICIAL_FALLBACK_SHA256.to_string(),
        target_install_dir: target_hint,
        detail: format!(
            "PinnedOpenSource SHA-256 全量校验通过 ({}/{} 文件完整一致{})",
            verified_count,
            lock.files.len(),
            if sig_valid {
                " · 含本地 WinVerifyTrust 签名"
            } else {
                ""
            }
        ),
    })
}

/// Generates or refreshes `kernel-trust.lock.json` ONLY during explicit trusted installation / signing setup.
pub fn generate_camoufox_trust_lock(
    kernel_dir: &Path,
    version: &str,
    source_repo: &str,
    release_url: &str,
    archive_sha256: &str,
) -> Result<KernelTrustLock, DomainError> {
    let mut files = Vec::new();
    let rd = std::fs::read_dir(kernel_dir).map_err(|e| {
        DomainError::new(
            ErrorCode::BrowserNotInstalled,
            format!("read camoufox dir {}: {e}", kernel_dir.display()),
        )
    })?;
    let mut rels: Vec<String> = Vec::new();
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if (name.ends_with(".exe") || name.ends_with(".dll")) && entry.path().is_file() {
            rels.push(name);
        }
    }
    for fixed in [
        "camoufox.cfg",
        "properties.json",
        "camoucfg.jvv",
        "omni.ja",
        "browser/omni.ja",
        "distribution/policies.json",
    ] {
        if kernel_dir.join(fixed).is_file() {
            rels.push(fixed.to_string());
        }
    }
    rels.sort();
    rels.dedup();

    for rel in rels {
        let p = kernel_dir.join(&rel);
        let size_bytes = p.metadata().map_or(0, |m| m.len());
        let sha256 = sha256_file(&p)?;
        files.push(KernelPinnedFile {
            relative_path: rel,
            size_bytes,
            sha256,
        });
    }
    if !files.iter().any(|f| f.relative_path == "camoufox.exe")
        || !files.iter().any(|f| f.relative_path == "xul.dll")
    {
        return Err(DomainError::new(
            ErrorCode::KernelTrustFailed,
            "cannot generate kernel-trust.lock.json without camoufox.exe and xul.dll",
        ));
    }

    let lock = KernelTrustLock {
        schema_version: 1,
        kernel_id: "camoufox-v2".to_string(),
        version: version.to_string(),
        trust_mode: "PinnedOpenSource".to_string(),
        source_repo: source_repo.to_string(),
        release_url: release_url.to_string(),
        archive_sha256: archive_sha256.to_string(),
        entry_binary: "camoufox.exe".to_string(),
        files,
    };
    let raw = serde_json::to_string_pretty(&lock).map_err(|e| {
        DomainError::new(ErrorCode::StorageError, format!("serialize lockfile: {e}"))
    })?;
    std::fs::write(kernel_dir.join("kernel-trust.lock.json"), raw + "\n")
        .map_err(|e| DomainError::new(ErrorCode::StorageError, format!("write lockfile: {e}")))?;
    Ok(lock)
}

#[derive(Debug, Clone, Default)]
pub struct CamoufoxAdapter {
    data_dir: Option<PathBuf>,
}

impl CamoufoxAdapter {
    pub fn new(data_dir: Option<&Path>) -> Self {
        Self {
            data_dir: data_dir.map(Path::to_path_buf),
        }
    }

    pub fn resolved_dir(&self) -> PathBuf {
        // Primary: if <data_dir>/kernels/camoufox exists cleanly (even if broken/tampered!), never bypass it!
        if let Some(d) = &self.data_dir {
            let primary = d.join("kernels").join("camoufox");
            if primary.exists() {
                return primary;
            }
        }
        for c in candidate_camoufox_dirs(self.data_dir.as_deref()) {
            if c.join("camoufox.exe").is_file() {
                return c;
            }
        }
        self.data_dir.as_ref().map_or_else(
            || PathBuf::from("data").join("kernels").join("camoufox"),
            |d| d.join("kernels").join("camoufox"),
        )
    }

    pub fn inspect_status(&self) -> CamoufoxInstallStatus {
        let dir = self.resolved_dir();
        let target_hint = self
            .data_dir
            .as_ref()
            .map_or_else(|| dir.clone(), |d| d.join("kernels").join("camoufox"))
            .to_string_lossy()
            .into_owned();
        match verify_camoufox_trust_dir(&dir) {
            Ok(mut st) => {
                st.target_install_dir = target_hint;
                st
            }
            Err(e) => {
                let exe = dir.join("camoufox.exe");
                let installed = exe.is_file();
                CamoufoxInstallStatus {
                    installed,
                    trust_verified: false,
                    trust_mode: if installed {
                        TrustMode::BlockedUntrusted
                    } else {
                        TrustMode::PinnedOpenSource
                    },
                    version: None,
                    kernel_dir: dir.to_string_lossy().into_owned(),
                    binary_path: installed.then(|| exe.to_string_lossy().into_owned()),
                    sha256: if installed {
                        sha256_file(&exe).ok()
                    } else {
                        None
                    },
                    signature_valid: false,
                    signer_subject: None,
                    pinned_file_count: 0,
                    verified_file_count: 0,
                    download_url_hint: CAMOUFOX_UPSTREAM_URL.to_string(),
                    fallback_download_url: CAMOUFOX_OFFICIAL_FALLBACK_URL.to_string(),
                    fallback_archive_sha256: CAMOUFOX_OFFICIAL_FALLBACK_SHA256.to_string(),
                    target_install_dir: target_hint,
                    detail: e.to_string(),
                }
            }
        }
    }
}

impl KernelAdapter for CamoufoxAdapter {
    fn discover_all(&self) -> Vec<DiscoveredBrowser> {
        let st = self.inspect_status();
        let Some(bin) = st.binary_path else {
            return Vec::new();
        };
        let path = PathBuf::from(&bin);
        let trust = inspect_binary_version_and_trust(&path).ok();
        vec![DiscoveredBrowser {
            kind: BrowserKind::Camoufox,
            path,
            version: st.version.unwrap_or_else(|| "camoufox-unknown".to_string()),
            product_name: trust
                .as_ref()
                .map_or_else(|| "Camoufox".to_string(), |t| t.product_name.clone()),
            company_name: "Camoufox Open Source".to_string(),
            sha256: st.sha256.unwrap_or_default(),
            signature_valid: st.signature_valid,
            signer_subject: st.signer_subject,
            trust_status: trust.map_or(-1, |t| t.win_verify_trust_status),
        }]
    }

    fn select_target(&self, _allow_compat: bool) -> Result<KernelBinding, DomainError> {
        let dir = self.resolved_dir();
        let st = verify_camoufox_trust_dir(&dir)?;
        Ok(KernelBinding {
            browser_kind: BrowserKind::Camoufox,
            binary_path: st.binary_path.unwrap_or_default(),
            version: st.version.unwrap_or_else(|| "142.0.1-fork.26".to_string()),
            product_name: "Camoufox Open Source Anti-Detect Kernel".to_string(),
            sha256: st.sha256.unwrap_or_default(),
            signature_valid: st.signature_valid,
            signer_subject: st.signer_subject,
            trust_mode: TrustMode::PinnedOpenSource,
        })
    }

    fn validate_and_build_args(&self, spec: &LaunchSpec) -> Result<Vec<String>, DomainError> {
        std::fs::create_dir_all(&spec.user_data_dir).map_err(|e| {
            DomainError::new(
                ErrorCode::Win32Error,
                format!(
                    "cannot create Camoufox profile dir {}: {e}",
                    spec.user_data_dir.display()
                ),
            )
        })?;
        let mut args = vec![
            "-wait-for-browser".to_string(),
            "-no-remote".to_string(),
            "-profile".to_string(),
            spec.user_data_dir.to_string_lossy().into_owned(),
        ];
        for extra in &spec.extra_safe_args {
            check_camoufox_forbidden_arg(extra)?;
            args.push(extra.clone());
        }
        if !spec.initial_url.trim().is_empty() {
            let u = spec.initial_url.trim();
            if u.starts_with('-') {
                return Err(DomainError::new(
                    ErrorCode::UnsafeLaunchArgument,
                    "initial_url cannot begin with CLI switch",
                ));
            }
            args.push(u.to_string());
        }
        Ok(args)
    }
}

/// Writes `<profile_dir>/user.js` for Camoufox without any credentials, locking proxy bridge & preserving sandbox.
pub fn prepare_camoufox_user_js(
    user_data_dir: &Path,
    opts: &CamoufoxUserJsOptions,
) -> Result<PathBuf, DomainError> {
    std::fs::create_dir_all(user_data_dir).map_err(|e| {
        DomainError::new(
            ErrorCode::Win32Error,
            format!(
                "cannot create Camoufox user dir {}: {e}",
                user_data_dir.display()
            ),
        )
    })?;

    let dpr = if opts.device_scale_factor.is_finite() && opts.device_scale_factor > 0.0 {
        format!("{:.2}", opts.device_scale_factor)
            .trim_end_matches('0')
            .trim_end_matches('.')
            .to_string()
    } else {
        "1".to_string()
    };
    let locale = if opts.locale.trim().is_empty() {
        "en-US"
    } else {
        opts.locale.trim()
    };

    let mut lines = vec![
        "// Managed by JJH Browser V2.0 — zero-credential user.js".to_string(),
        r#"user_pref("layers.gpu-process.enabled", false);"#.to_string(),
        r#"user_pref("gfx.webrender.software", true);"#.to_string(),
        r#"user_pref("webgl.force-enabled", true);"#.to_string(),
        r#"user_pref("webgl.enable-webgl2", true);"#.to_string(),
        r#"user_pref("webgl.forbid-software", false);"#.to_string(),
        format!(
            "user_pref(\"intl.locale.requested\", {});",
            serde_json::to_string(locale).unwrap_or_else(|_| "\"en-US\"".into())
        ),
        format!(
            "user_pref(\"layout.css.devPixelsPerPx\", {});",
            serde_json::to_string(&dpr).unwrap_or_else(|_| "\"1\"".into())
        ),
        r#"user_pref("privacy.resistFingerprinting", false);"#.to_string(),
        r#"user_pref("browser.shell.checkDefaultBrowser", false);"#.to_string(),
        r#"user_pref("browser.tabs.warnOnClose", false);"#.to_string(),
        r#"user_pref("browser.tabs.warnOnCloseOtherTabs", false);"#.to_string(),
        r#"user_pref("browser.tabs.closeWindowWithLastTab", true);"#.to_string(),
        r#"user_pref("browser.warnOnQuit", false);"#.to_string(),
        r#"user_pref("browser.warnOnQuitShortcut", false);"#.to_string(),
        r#"user_pref("browser.sessionstore.resume_from_crash", false);"#.to_string(),
        r#"user_pref("toolkit.shutdown.fastShutdownStage", 3);"#.to_string(),
        r#"user_pref("datareporting.policy.dataSubmissionEnabled", false);"#.to_string(),
        r#"user_pref("toolkit.telemetry.enabled", false);"#.to_string(),
        r#"user_pref("signon.rememberSignons", false);"#.to_string(),
        r#"user_pref("extensions.autoDisableScopes", 0);"#.to_string(),
        r#"user_pref("extensions.enabledScopes", 15);"#.to_string(),
        r#"user_pref("network.proxy.socks_remote_dns", true);"#.to_string(),
    ];

    if opts.webrtc_leak_protection {
        lines.push(
            r#"user_pref("media.peerconnection.ice.proxy_only_if_behind_proxy", true);"#.into(),
        );
        lines.push(r#"user_pref("media.peerconnection.ice.default_address_only", true);"#.into());
        lines.push(r#"user_pref("media.peerconnection.ice.no_host", true);"#.into());
    }

    if let Some(port) = opts.proxy_local_port {
        lines.push(r#"user_pref("network.proxy.type", 1);"#.into());
        lines.push(r#"user_pref("network.proxy.http", "127.0.0.1");"#.into());
        lines.push(format!("user_pref(\"network.proxy.http_port\", {port});"));
        lines.push(r#"user_pref("network.proxy.ssl", "127.0.0.1");"#.into());
        lines.push(format!("user_pref(\"network.proxy.ssl_port\", {port});"));
        if opts.route_loopback_through_proxy {
            lines.push(r#"user_pref("network.proxy.no_proxies_on", "");"#.into());
            lines.push(r#"user_pref("network.proxy.allow_hijacking_localhost", true);"#.into());
        } else {
            lines.push(
                r#"user_pref("network.proxy.no_proxies_on", "localhost, 127.0.0.1");"#.into(),
            );
            lines.push(r#"user_pref("network.proxy.allow_hijacking_localhost", false);"#.into());
        }
    } else {
        lines.push(r#"user_pref("network.proxy.type", 0);"#.into());
        lines.push(r#"user_pref("network.proxy.allow_hijacking_localhost", false);"#.into());
    }

    let user_js_path = user_data_dir.join("user.js");
    std::fs::write(&user_js_path, lines.join("\n") + "\n").map_err(|e| {
        DomainError::new(
            ErrorCode::StorageError,
            format!("write user.js failed: {e}"),
        )
    })?;
    Ok(user_js_path)
}
