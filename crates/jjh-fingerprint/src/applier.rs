use crate::model::{FingerprintProfile, KernelCapability, V2KernelFingerprintPatch};
use crate::validator::validate_fingerprint;
use jjh_domain::{DomainError, KernelBinding};
use jjh_proxy::HeaderRewriteRules;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppliedFingerprintPlan {
    pub extra_args: Vec<String>,
    pub extra_env: Vec<(String, String)>,
    pub prefs_patch: serde_json::Map<String, serde_json::Value>,
    pub header_rules: HeaderRewriteRules,
    pub v2_kernel_patch: V2KernelFingerprintPatch,
    pub capability_report: Option<KernelCapability>,
    pub consistency_warnings: Vec<String>,
}

pub trait FingerprintApplier {
    fn build_plan(
        &self,
        fp: &FingerprintProfile,
        kernel: Option<&KernelBinding>,
    ) -> Result<AppliedFingerprintPlan, DomainError>;
}

pub struct LayeredFingerprintEngine;

impl FingerprintApplier for LayeredFingerprintEngine {
    fn build_plan(
        &self,
        fp: &FingerprintProfile,
        kernel: Option<&KernelBinding>,
    ) -> Result<AppliedFingerprintPlan, DomainError> {
        let consistency_warnings = validate_fingerprint(fp, kernel)?;

        // Layer A: Safe official Chromium CLI args & OS env
        let extra_args = vec![
            format!("--user-agent={}", fp.user_agent),
            format!("--lang={}", fp.locale),
            format!("--accept-lang={}", fp.accept_languages),
            format!("--force-device-scale-factor={}", fp.device_scale_factor),
            format!("--window-size={},{}", fp.window_width, fp.window_height),
        ];
        let extra_env = vec![("TZ".to_string(), fp.timezone_id.clone())];

        // Layer B: Profile Preferences patch
        let mut prefs_patch = serde_json::Map::new();
        prefs_patch.insert(
            "intl".to_string(),
            serde_json::json!({
                "accept_languages": fp.accept_languages,
            }),
        );

        // Layer C: Per-profile HTTP bridge header alignment rules
        let header_rules = HeaderRewriteRules {
            user_agent: Some(fp.user_agent.clone()),
            accept_language: Some(fp.accept_languages.clone()),
            sec_ch_ua: Some(fp.sec_ch_ua.clone()),
            sec_ch_ua_platform: Some(fp.sec_ch_ua_platform.clone()),
            sec_ch_ua_mobile: Some(fp.sec_ch_ua_mobile.clone()),
        };

        // Layer D / V2 custom kernel reserve structure
        let v2_kernel_patch = fp.to_v2_kernel_patch();
        let capability_report =
            kernel.map(|k| KernelCapability::probe_for(k.browser_kind, &k.version));

        Ok(AppliedFingerprintPlan {
            extra_args,
            extra_env,
            prefs_patch,
            header_rules,
            v2_kernel_patch,
            capability_report,
            consistency_warnings,
        })
    }
}
