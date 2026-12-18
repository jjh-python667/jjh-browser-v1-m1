use crate::model::{FingerprintProfile, OsFamily};
use jjh_domain::{DomainError, ErrorCode, KernelBinding};

fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn primary_lang(tag: &str) -> String {
    tag.split(',')
        .next()
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .split('-')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// Validates cross-field fingerprint consistency before allowing launch.
/// Returns non-fatal advisory notes (e.g., Layer A/D limits on Edge Retail), or `Err(FingerprintConsistencyError)` on contradiction.
pub fn validate_fingerprint(
    fp: &FingerprintProfile,
    _kernel: Option<&KernelBinding>,
) -> Result<Vec<String>, DomainError> {
    for (name, val) in [
        ("user_agent", fp.user_agent.as_str()),
        ("locale", fp.locale.as_str()),
        ("accept_languages", fp.accept_languages.as_str()),
        ("sec_ch_ua", fp.sec_ch_ua.as_str()),
        ("sec_ch_ua_platform", fp.sec_ch_ua_platform.as_str()),
        ("sec_ch_ua_mobile", fp.sec_ch_ua_mobile.as_str()),
    ] {
        if val.trim().is_empty() || has_control_chars(val) {
            return Err(DomainError::new(
                ErrorCode::FingerprintConsistencyError,
                format!("fingerprint field `{name}` cannot be empty or contain control chars"),
            ));
        }
    }

    let ua_lower = fp.user_agent.to_ascii_lowercase();
    let plat_lower = fp.sec_ch_ua_platform.to_ascii_lowercase();
    let webgl_lower = fp.webgl_renderer_hint.to_ascii_lowercase();

    match fp.os_family {
        OsFamily::Windows => {
            if !ua_lower.contains("windows") || !plat_lower.contains("windows") {
                return Err(DomainError::new(
                    ErrorCode::FingerprintConsistencyError,
                    "os_family=Windows contradicts user_agent or sec_ch_ua_platform",
                ));
            }
            if webgl_lower.contains("apple")
                || webgl_lower.contains("metal")
                || webgl_lower.contains("mesa")
            {
                return Err(DomainError::new(
                    ErrorCode::FingerprintConsistencyError,
                    "Windows profile cannot declare Apple Metal or Linux Mesa WebGL renderer",
                ));
            }
        }
        OsFamily::MacOs => {
            if !ua_lower.contains("macintosh") || !plat_lower.contains("mac") {
                return Err(DomainError::new(
                    ErrorCode::FingerprintConsistencyError,
                    "os_family=MacOs contradicts user_agent or sec_ch_ua_platform",
                ));
            }
            if webgl_lower.contains("direct3d") {
                return Err(DomainError::new(
                    ErrorCode::FingerprintConsistencyError,
                    "MacOs profile cannot declare Direct3D11 WebGL renderer",
                ));
            }
        }
        OsFamily::Linux => {
            if !ua_lower.contains("linux") || !plat_lower.contains("linux") {
                return Err(DomainError::new(
                    ErrorCode::FingerprintConsistencyError,
                    "os_family=Linux contradicts user_agent or sec_ch_ua_platform",
                ));
            }
            if webgl_lower.contains("direct3d") {
                return Err(DomainError::new(
                    ErrorCode::FingerprintConsistencyError,
                    "Linux profile cannot declare Direct3D11 WebGL renderer",
                ));
            }
        }
    }

    if fp.os_family != OsFamily::Windows && cfg!(windows) {
        return Err(DomainError::new(
            ErrorCode::FingerprintConsistencyError,
            "official signed desktop kernel on Windows 11 refuses non-Windows OS spoofing to avoid Win32/JS OS leakage",
        ));
    }

    let ua_is_mobile = ua_lower.contains("mobile") || ua_lower.contains("android");
    let ch_is_mobile = fp.sec_ch_ua_mobile.trim() == "?1";
    if ua_is_mobile != ch_is_mobile {
        return Err(DomainError::new(
            ErrorCode::FingerprintConsistencyError,
            format!(
                "User-Agent mobile flag ({ua_is_mobile}) contradicts Sec-CH-UA-Mobile ({})",
                fp.sec_ch_ua_mobile
            ),
        ));
    }

    let loc_prim = primary_lang(&fp.locale);
    let al_prim = primary_lang(&fp.accept_languages);
    if loc_prim.is_empty() || loc_prim != al_prim {
        return Err(DomainError::new(
            ErrorCode::FingerprintConsistencyError,
            format!(
                "locale `{}` contradicts primary Accept-Language `{}`",
                fp.locale, fp.accept_languages
            ),
        ));
    }

    if !fp.device_scale_factor.is_finite()
        || fp.device_scale_factor < 0.5
        || fp.device_scale_factor > 4.0
    {
        return Err(DomainError::new(
            ErrorCode::FingerprintConsistencyError,
            format!(
                "device_scale_factor `{}` out of safe bounds [0.5, 4.0]",
                fp.device_scale_factor
            ),
        ));
    }
    if fp.window_width < 640 || fp.window_height < 480 {
        return Err(DomainError::new(
            ErrorCode::FingerprintConsistencyError,
            format!(
                "window size {}x{} below minimum 640x480",
                fp.window_width, fp.window_height
            ),
        ));
    }

    let warnings = vec![
        "Layer A/D limitation on Windows retail Edge/Chrome: TZ env var does not override Windows ICU timezone and --load-extension is ignored on retail Edge (V2 custom kernel required for native TZ/Canvas/WebGL JS hooks)".to_string(),
    ];
    Ok(warnings)
}
