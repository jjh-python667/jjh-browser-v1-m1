pub mod adapter;
pub mod antigravity;
pub mod camoufox;
pub mod chromium;

pub use adapter::{
    check_forbidden_arg, prepare_non_sensitive_prefs, prepare_profile_preferences,
    DiscoveredBrowser, KernelAdapter, LaunchSpec,
};
pub use antigravity::{
    discover_antigravity_candidates, inspect_antigravity, validate_and_build_antigravity_launch,
    AntigravityInstallStatus, AntigravityLaunchSpec, AntigravityTrustMode,
    INHERITED_ANTIGRAVITY_ENV_STRIP,
};
pub use camoufox::{
    check_camoufox_forbidden_arg, check_camoufox_forbidden_env, generate_camoufox_trust_lock,
    prepare_camoufox_user_js, verify_camoufox_trust_dir, CamoufoxAdapter, CamoufoxInstallStatus,
    CamoufoxUserJsOptions, KernelPinnedFile, KernelTrustLock, CAMOUFOX_OFFICIAL_FALLBACK_SHA256,
    CAMOUFOX_OFFICIAL_FALLBACK_URL, CAMOUFOX_UPSTREAM_URL,
};
pub use chromium::OfficialChromiumAdapter;

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn forbids_no_sandbox_and_cdp_switches() {
        let adapter = OfficialChromiumAdapter;
        let dir = PathBuf::from(
            r"D:\Codex\Workspace\jjh-browser-v1-m1\docs\m1\evidence\_unit_kernel_tmp",
        );
        let spec_bad_sandbox = LaunchSpec {
            user_data_dir: dir.clone(),
            initial_url: "about:blank".into(),
            extra_safe_args: vec!["--no-sandbox".into()],
        };
        assert_eq!(
            adapter
                .validate_and_build_args(&spec_bad_sandbox)
                .unwrap_err()
                .code,
            jjh_domain::ErrorCode::UnsafeLaunchArgument
        );

        let spec_bad_cdp = LaunchSpec {
            user_data_dir: dir.clone(),
            initial_url: "about:blank".into(),
            extra_safe_args: vec!["--remote-debugging-port=9222".into()],
        };
        assert_eq!(
            adapter
                .validate_and_build_args(&spec_bad_cdp)
                .unwrap_err()
                .code,
            jjh_domain::ErrorCode::UnsafeLaunchArgument
        );

        let spec_ok = LaunchSpec {
            user_data_dir: dir.clone(),
            initial_url: "about:blank".into(),
            extra_safe_args: vec![],
        };
        let built = adapter
            .validate_and_build_args(&spec_ok)
            .expect("valid args");
        assert!(built.contains(&"--no-first-run".to_string()));
        assert!(built.contains(&"--no-default-browser-check".to_string()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn enforces_cryptographic_publisher_identity() {
        use jjh_domain::BrowserKind;
        assert!(!OfficialChromiumAdapter::verify_publisher_identity(
            BrowserKind::GoogleChrome,
            false,
            Some("Google LLC")
        ));
        assert!(!OfficialChromiumAdapter::verify_publisher_identity(
            BrowserKind::GoogleChrome,
            true,
            Some("Spoofed Publisher")
        ));
        assert!(OfficialChromiumAdapter::verify_publisher_identity(
            BrowserKind::GoogleChrome,
            true,
            Some("Google LLC")
        ));
        assert!(OfficialChromiumAdapter::verify_publisher_identity(
            BrowserKind::MicrosoftEdge,
            true,
            Some("Microsoft Corporation")
        ));
        assert!(!OfficialChromiumAdapter::verify_publisher_identity(
            BrowserKind::ThirdPartyChromiumFork,
            true,
            Some("Anything")
        ));
    }

    #[test]
    fn camoufox_trust_lock_rejects_tampering_and_forbids_sandbox_disable_env() {
        let dir = std::env::temp_dir().join(format!("jjh_cf_trust_unit_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let kdir = dir.join("kernels").join("camoufox");
        std::fs::create_dir_all(&kdir).unwrap();
        std::fs::write(kdir.join("camoufox.exe"), b"MZ-dummy-camoufox").unwrap();
        std::fs::write(kdir.join("xul.dll"), b"MZ-dummy-xul").unwrap();

        // Missing lockfile must be rejected!
        assert_eq!(
            verify_camoufox_trust_dir(&kdir).unwrap_err().code,
            jjh_domain::ErrorCode::KernelTrustFailed
        );

        // Generate pinned lockfile -> must pass
        generate_camoufox_trust_lock(
            &kdir,
            "142.0.1-fork.26",
            "test",
            "https://example.invalid/camoufox.zip",
            "0000",
        )
        .unwrap();
        let ok = verify_camoufox_trust_dir(&kdir).unwrap();
        assert!(ok.trust_verified);
        assert_eq!(ok.verified_file_count, 2);

        // 1-byte tamper of xul.dll must be caught immediately!
        std::fs::write(kdir.join("xul.dll"), b"MZ-TAMPERED").unwrap();
        assert_eq!(
            verify_camoufox_trust_dir(&kdir).unwrap_err().code,
            jjh_domain::ErrorCode::KernelTrustFailed
        );

        // Sandbox disabling environment variable forbidden
        assert_eq!(
            check_camoufox_forbidden_env(&[("MOZ_DISABLE_CONTENT_SANDBOX".into(), "1".into())])
                .unwrap_err()
                .code,
            jjh_domain::ErrorCode::UnsafeLaunchArgument
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
