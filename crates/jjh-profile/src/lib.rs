pub mod addons;
pub mod companion;
pub mod cookies;
pub mod dpapi;
pub mod fleet;
pub mod manager;
pub mod model;

pub use addons::{
    addons_dir, delete_addon, install_addon_xpi_bytes, list_installed_addons,
    resolve_addon_paths_for_profile, AddonInfo,
};
pub use companion::{
    CompanionFleet, CompanionStatusReport, ProxyOwnerRole, SharedProxyCoordinator,
};
pub use cookies::{
    export_cookies_json, export_cookies_netscape, load_vault_cookies, parse_cookies_json,
    parse_cookies_netscape, probe_camoufox_cookie_store, probe_chromium_cookie_store,
    read_camoufox_cookies, read_chromium_cookies_v10, save_vault_cookies, write_camoufox_cookies,
    write_chromium_cookies_v10, CookieItem, CookieStoreProbe,
};
pub use dpapi::{
    dpapi_seal_bytes, dpapi_seal_secret, dpapi_unseal_bytes, dpapi_unseal_secret,
    generate_csprng_bytes,
};
pub use fleet::{
    discover_daemon_exe_next_to_self, ActiveDaemonHandle, ProfileFleet, WorkspaceStatusReport,
};
pub use manager::ProfileManager;
pub use model::{
    companion_antigravity_root, CreateProfileRequest, ProfileEntry, ProfileFilter, RecoveryReport,
    UpdateProfileRequest,
};

#[cfg(test)]
mod tests {
    use super::*;
    use jjh_domain::{ErrorCode, ProfileState};
    use jjh_platform_win::ExclusiveProfileLock;
    use jjh_proxy::{ProxyScheme, UpstreamProxyConfig};

    fn temp_root(tag: &str) -> std::path::PathBuf {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        std::env::temp_dir().join(format!("jjh_m4_{tag}_{}_{}", std::process::id(), ts))
    }

    #[test]
    fn dpapi_seals_proxy_password_and_crud_clone_safe_delete_work() {
        let root = temp_root("crud");
        let mgr = ProfileManager::open(&root).expect("open manager");

        let created = mgr
            .create_profile(CreateProfileRequest {
                profile_id: Some("p-alpha".into()),
                name: "Alpha Account".into(),
                group_name: Some("US-Ops".into()),
                notes: Some("primary".into()),
                startup_urls: Some(vec!["https://example.com".into()]),
                proxy: Some(UpstreamProxyConfig {
                    scheme: ProxyScheme::Http,
                    host: "127.0.0.1".into(),
                    port: 9999,
                    username: Some("u".into()),
                    password: Some("super_secret_pw".into()),
                    fail_closed: true,
                    remote_dns: true,
                    probe_url: None,
                }),
                fingerprint_seed: Some(100),
                fingerprint_preset_idx: Some(0),
                fingerprint: None,
                auto_geo_align: false,
                ..Default::default()
            })
            .expect("create alpha");

        // On-disk SQLite raw bytes & WAL must NEVER contain plaintext password
        for suffix in ["registry.sqlite3", "registry.sqlite3-wal"] {
            let raw = std::fs::read(root.join(suffix)).unwrap_or_default();
            assert!(
                !raw.windows(b"super_secret_pw".len())
                    .any(|w| w == b"super_secret_pw"),
                "plaintext password found in {suffix}"
            );
        }

        let loaded = mgr.get_profile("p-alpha").expect("reload");
        assert_eq!(
            loaded.proxy.as_ref().and_then(|p| p.password.as_deref()),
            Some("super_secret_pw")
        );
        assert_eq!(
            loaded.sanitized().proxy.unwrap().password.as_deref(),
            Some("***")
        );

        // Clone with new seed
        let cloned = mgr
            .clone_profile(
                "p-alpha",
                Some("p-beta".into()),
                "Beta Clone".into(),
                Some(200),
                true,
            )
            .expect("clone");
        assert_eq!(cloned.group_name, "US-Ops");
        assert_ne!(cloned.fingerprint.seed, created.fingerprint.seed);

        // Safe delete blocks while locked
        let lock = ExclusiveProfileLock::acquire(&cloned.user_data_dir).expect("acquire lock");
        let del_err = mgr.delete_profile("p-beta").unwrap_err();
        assert_eq!(del_err.code, ErrorCode::ProfileLocked);
        drop(lock);
        mgr.delete_profile("p-beta").expect("delete after unlock");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn startup_self_healing_recovers_stale_running_profiles() {
        let root = temp_root("heal");
        let mgr = ProfileManager::open(&root).expect("open");
        mgr.create_profile(CreateProfileRequest {
            profile_id: Some("p-crashed".into()),
            name: "Crashed Profile".into(),
            group_name: None,
            notes: None,
            startup_urls: None,
            proxy: None,
            fingerprint_seed: Some(5),
            fingerprint_preset_idx: Some(0),
            fingerprint: None,
            auto_geo_align: false,
            ..Default::default()
        })
        .expect("create");
        // Simulate Daemon crash leaving stale Running state with nonexistent PID
        mgr.set_runtime_state(
            "p-crashed",
            ProfileState::Running,
            Some(999_999),
            Some(999_998),
            Some(54321),
            None,
            true,
        )
        .expect("set stale");

        drop(mgr);
        let mgr2 = ProfileManager::open(&root).expect("reopen");
        let rep = mgr2.reconcile_startup_state().expect("reconcile");
        assert!(rep.stale_running_cleared.contains(&"p-crashed".to_string()));
        let rec = mgr2.get_profile("p-crashed").expect("read");
        assert_eq!(rec.runtime_state, ProfileState::Stopped);
        assert_eq!(rec.active_daemon_pid, None);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn cookie_json_and_netscape_roundtrip() {
        let root = temp_root("cookies");
        let mgr = ProfileManager::open(&root).expect("open");
        mgr.create_profile(CreateProfileRequest {
            profile_id: Some("p-ck".into()),
            name: "Cookie Env".into(),
            group_name: None,
            notes: None,
            startup_urls: None,
            proxy: None,
            fingerprint_seed: Some(7),
            fingerprint_preset_idx: Some(0),
            fingerprint: None,
            auto_geo_align: false,
            ..Default::default()
        })
        .expect("create");

        let netscape = ".jjh.test\tTRUE\t/\tFALSE\t1893456000\tsid\tval_abc_123\n";
        let (cnt, probe) = mgr
            .import_cookies_text("p-ck", "netscape", netscape)
            .expect("import netscape");
        assert_eq!(cnt, 1);
        assert!(probe.cookies_db_exists);
        assert!(probe.cipher_prefixes.contains(&"v10".to_string()));

        // Direct v10 decryption test from Default/Network/Cookies
        let loaded_dir = mgr.get_profile("p-ck").unwrap().user_data_dir;
        let decrypted = read_chromium_cookies_v10(&loaded_dir).expect("read v10");
        assert_eq!(decrypted.len(), 1);
        assert_eq!(decrypted[0].value, "val_abc_123");

        let (items, json_out, _) = mgr
            .export_cookies_text("p-ck", "json")
            .expect("export json");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].name, "sid");
        assert!(json_out.contains("val_abc_123"));

        let (_items2, ns_out, _) = mgr
            .export_cookies_text("p-ck", "netscape")
            .expect("export ns");
        assert!(ns_out.contains(".jjh.test\tTRUE\t/\tFALSE\t1893456000\tsid\tval_abc_123"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn v20_app_bound_encryption_returns_explicit_error() {
        let root = temp_root("v20");
        let mgr = ProfileManager::open(&root).expect("open");
        let p = mgr
            .create_profile(CreateProfileRequest {
                profile_id: Some("p-v20".into()),
                name: "V20 Profile".into(),
                group_name: None,
                notes: None,
                startup_urls: None,
                proxy: None,
                fingerprint_seed: Some(8),
                fingerprint_preset_idx: Some(0),
                fingerprint: None,
                auto_geo_align: false,
                ..Default::default()
            })
            .expect("create");

        // Simulate Chrome/Edge v20 App-Bound only profile
        std::fs::write(
            p.user_data_dir.join("Local State"),
            r#"{"os_crypt":{"app_bound_encrypted_key":"QVBQX0JPVU5EX1RFU1Q="}}"#,
        )
        .unwrap();
        let err = mgr
            .import_cookies_text(
                "p-v20",
                "json",
                r#"[{"domain":".jjh.test","path":"/","name":"s","value":"v"}]"#,
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::CookieAppBoundUnsupported);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn camoufox_cookies_sqlite_roundtrip_and_xpi_addon_validation() {
        let root = temp_root("camoufox_v2");
        let mgr = ProfileManager::open(&root).expect("open");
        mgr.create_profile(CreateProfileRequest {
            profile_id: Some("cf-1".into()),
            name: "Camoufox US".into(),
            kernel_choice: jjh_domain::KernelChoice::CamoufoxV2,
            addon_ids: vec!["jjh-test@local".into()],
            ..Default::default()
        })
        .expect("create camoufox profile");

        let netscape = ".camou.test\tTRUE\t/\tFALSE\t1893456000\tcf_sess\tcf_tok_55\n";
        let (written, probe) = mgr
            .import_cookies_text("cf-1", "netscape", netscape)
            .expect("import camoufox netscape");
        assert_eq!(written, 1);
        assert!(probe.cookies_db_exists);
        assert!(probe.cipher_prefixes.contains(&"firefox_sqlite".into()));

        let (exported, json_str, _) = mgr
            .export_cookies_text("cf-1", "json")
            .expect("export camoufox json");
        assert_eq!(exported.len(), 1);
        assert_eq!(exported[0].value, "cf_tok_55");
        assert!(json_str.contains("cf_tok_55"));

        // Invalid corrupted .xpi must fail cleanly
        assert!(install_addon_xpi_bytes(&root, "bad.xpi", b"not-a-zip", false).is_err());

        // Valid .xpi zip containing manifest.json
        let mut xpi_buf = Vec::new();
        {
            use std::io::Write;
            let mut zw = zip::ZipWriter::new(std::io::Cursor::new(&mut xpi_buf));
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("manifest.json", opts).unwrap();
            zw.write_all(
                br#"{"manifest_version":2,"name":"Test Addon","version":"1.0","browser_specific_settings":{"gecko":{"id":"jjh-test@local"}}}"#,
            )
            .unwrap();
            zw.finish().unwrap();
        }
        let info = install_addon_xpi_bytes(&root, "jjh-test.xpi", &xpi_buf, false).unwrap();
        assert_eq!(info.addon_id, "jjh-test@local");
        let resolved = resolve_addon_paths_for_profile(&root, &["jjh-test@local".into()]);
        assert_eq!(resolved.len(), 1);

        let _ = std::fs::remove_dir_all(&root);
    }
}
