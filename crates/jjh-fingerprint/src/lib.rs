pub mod applier;
pub mod camoufox;
pub mod model;
pub mod seed;
pub mod validator;

pub use applier::{AppliedFingerprintPlan, FingerprintApplier, LayeredFingerprintEngine};
pub use camoufox::{
    build_camoufox_fingerprint_payload, encode_camoufox_env_vars, CamoufoxLaunchPayload,
    CAMOUFOX_WINDOWS_DEFAULT_UA,
};
pub use model::{
    FingerprintProfile, GeoCoords, HardwareTemplate, KernelCapability, KernelCapabilityLevel,
    OsFamily, V2KernelFingerprintPatch,
};
pub use seed::hardware_templates;
pub use validator::validate_fingerprint;

#[cfg(test)]
mod tests {
    use super::*;
    use jjh_domain::{BrowserKind, ErrorCode};

    #[test]
    fn deterministic_seed_derivation_is_identical() {
        let a = FingerprintProfile::from_seed_and_preset(202611, Some(1));
        let b = FingerprintProfile::from_seed_and_preset(202611, Some(1));
        assert_eq!(a, b);
        assert_eq!(a.to_v2_kernel_patch(), b.to_v2_kernel_patch());

        let eng = LayeredFingerprintEngine;
        let p1 = eng.build_plan(&a, None).expect("plan 1");
        let p2 = eng.build_plan(&b, None).expect("plan 2");
        assert_eq!(p1.extra_args, p2.extra_args);
        assert_eq!(p1.header_rules, p2.header_rules);
        assert_eq!(p1.prefs_patch, p2.prefs_patch);
    }

    #[test]
    fn consistency_validator_rejects_cross_os_locale_and_mobile_mismatches() {
        let eng = LayeredFingerprintEngine;

        // Mismatched Accept-Language primary vs locale
        let mut bad_lang = FingerprintProfile::from_seed_and_preset(100, Some(1));
        bad_lang.locale = "ja-JP".into();
        bad_lang.accept_languages = "en-US,en;q=0.9".into();
        let err = eng.build_plan(&bad_lang, None).unwrap_err();
        assert_eq!(err.code, ErrorCode::FingerprintConsistencyError);

        // Windows OS paired with Mac UA / Apple Metal WebGL
        let mut bad_os = FingerprintProfile::from_seed_and_preset(100, Some(0));
        bad_os.user_agent =
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/155.0.0.0".into();
        let err = eng.build_plan(&bad_os, None).unwrap_err();
        assert_eq!(err.code, ErrorCode::FingerprintConsistencyError);

        // Mobile flag contradiction
        let mut bad_mob = FingerprintProfile::from_seed_and_preset(100, Some(0));
        bad_mob.sec_ch_ua_mobile = "?1".into();
        let err = eng.build_plan(&bad_mob, None).unwrap_err();
        assert_eq!(err.code, ErrorCode::FingerprintConsistencyError);

        // Header injection newline guard
        let mut bad_hdr = FingerprintProfile::from_seed_and_preset(100, Some(0));
        bad_hdr.user_agent.push_str("\r\nX-Injected: 1");
        let err = eng.build_plan(&bad_hdr, None).unwrap_err();
        assert_eq!(err.code, ErrorCode::FingerprintConsistencyError);

        // Apple WebGL on Windows host
        let mut bad_webgl = FingerprintProfile::from_seed_and_preset(100, Some(0));
        bad_webgl.webgl_renderer_hint = "Apple M2 Metal".into();
        let err = eng.build_plan(&bad_webgl, None).unwrap_err();
        assert_eq!(err.code, ErrorCode::FingerprintConsistencyError);
    }

    #[test]
    fn applier_emits_aligned_layers_and_capability_matrix() {
        let fp = FingerprintProfile::from_seed_and_preset(777, Some(0));
        let cap = KernelCapability::probe_for(BrowserKind::MicrosoftEdge, "157.0.4341.60");
        assert_eq!(
            cap.layer_a_user_agent_cli,
            KernelCapabilityLevel::SupportedReal
        );
        assert_eq!(
            cap.layer_d_unpacked_extension,
            KernelCapabilityLevel::BlockedOnSignedRetail
        );
        let eng = LayeredFingerprintEngine;
        let plan = eng.build_plan(&fp, None).expect("plan valid");
        assert!(!plan.extra_args.iter().any(|a| a.contains("--no-sandbox")));
        assert!(!plan
            .extra_args
            .iter()
            .any(|a| a.contains("--remote-debugging")));
        assert_eq!(
            plan.header_rules.user_agent.as_deref(),
            Some(fp.user_agent.as_str())
        );
    }

    #[test]
    fn hardware_template_library_has_50_plus_coherent_profiles_and_geo_aligns() {
        let count = FingerprintProfile::hardware_template_count();
        assert!(count >= 50, "expected >= 50 templates, got {count}");
        let eng = LayeredFingerprintEngine;
        for idx in 0..count {
            let fp = FingerprintProfile::from_hardware_template(9000 + idx as u64, Some(idx));
            assert!(!fp.fonts_hint.is_empty());
            eng.build_plan(&fp, None)
                .unwrap_or_else(|e| panic!("template {idx} failed consistency: {e}"));
        }

        let tmp = std::env::temp_dir().join("jjh_fp_geo_test");
        let geo = jjh_proxy::lookup_ip_geo(&tmp, "133.242.0.1").expect("lookup JP");
        let mut fp = FingerprintProfile::from_hardware_template(42, None);
        fp.apply_geo_alignment(&geo);
        assert_eq!(fp.locale, "ja-JP");
        assert_eq!(fp.timezone_id, "Asia/Tokyo");
        assert!(fp.geolocation.is_some());
        let plan = eng.build_plan(&fp, None).expect("aligned valid");
        assert_eq!(
            plan.header_rules.accept_language.as_deref(),
            Some("ja-JP,ja;q=0.9,en-US;q=0.8")
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn camoufox_payload_maps_distinct_us_and_jp_identities_and_chunks_2047() {
        let mut us = FingerprintProfile::from_hardware_template(20261, Some(0));
        us.locale = "en-US".into();
        us.accept_languages = "en-US,en;q=0.9".into();
        us.timezone_id = "America/New_York".into();
        us.geolocation = Some(GeoCoords {
            latitude: 40.7128,
            longitude: -74.0060,
        });

        let mut jp = FingerprintProfile::from_hardware_template(20262, Some(1));
        jp.locale = "ja-JP".into();
        jp.accept_languages = "ja-JP,ja;q=0.9,en-US;q=0.8".into();
        jp.timezone_id = "Asia/Tokyo".into();
        jp.geolocation = Some(GeoCoords {
            latitude: 35.694,
            longitude: 139.754,
        });

        let p_us = build_camoufox_fingerprint_payload(&us, &[], None).unwrap();
        let p_jp = build_camoufox_fingerprint_payload(&jp, &[], None).unwrap();
        assert_eq!(p_us.config["timezone"], "America/New_York");
        assert_eq!(p_jp.config["timezone"], "Asia/Tokyo");
        assert_ne!(p_us.canvas_aa_offset, p_jp.canvas_aa_offset);
        assert_ne!(p_us.config["webGl:renderer"], p_jp.config["webGl:renderer"]);
        assert!(p_us
            .env_vars
            .iter()
            .all(|(k, v)| k.starts_with("CAMOU_CONFIG_") && v.len() <= 2047));
        let reassembled: String = p_us.env_vars.iter().map(|(_, v)| v.as_str()).collect();
        let reparsed: serde_json::Value = serde_json::from_str(&reassembled).unwrap();
        assert_eq!(reparsed["timezone"], "America/New_York");
    }
}
