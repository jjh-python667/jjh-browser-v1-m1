use crate::model::{FingerprintProfile, OsFamily};
use crate::seed::hardware_templates;
use crate::validator::validate_fingerprint;
use jjh_domain::DomainError;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const CAMOUFOX_WINDOWS_DEFAULT_UA: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:142.0) Gecko/20100101 Firefox/142.0";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CamoufoxLaunchPayload {
    pub config: serde_json::Value,
    pub env_vars: Vec<(String, String)>,
    pub user_agent: String,
    pub canvas_aa_offset: i64,
    pub audio_sample_rate: u32,
    pub audio_max_channels: u32,
    pub audio_output_latency: f64,
    pub webrtc_ipv4: String,
    pub webrtc_local_ipv4: String,
}

fn split_locale_parts(locale: &str) -> (String, String) {
    let trimmed = locale.trim();
    if let Some((lang, rest)) = trimmed.split_once('-').or_else(|| trimmed.split_once('_')) {
        let region = rest
            .split(['-', '_'])
            .next_back()
            .unwrap_or("US")
            .to_ascii_uppercase();
        return (lang.to_ascii_lowercase(), region);
    }
    let lang = if trimmed.is_empty() {
        "en".to_string()
    } else {
        trimmed.to_ascii_lowercase()
    };
    let region = match lang.as_str() {
        "ja" => "JP",
        "zh" => "CN",
        "de" => "DE",
        "fr" => "FR",
        "ko" => "KR",
        "gb" | "uk" => "GB",
        _ => "US",
    };
    (lang, region.to_string())
}

fn build_languages_list(locale: &str, accept_languages: &str) -> Vec<String> {
    let mut out = Vec::new();
    let loc = locale.trim();
    if !loc.is_empty() {
        out.push(loc.to_string());
    }
    for part in accept_languages.split(',') {
        let code = part.split(';').next().unwrap_or("").trim();
        if !code.is_empty() && !out.iter().any(|x| x.eq_ignore_ascii_case(code)) {
            out.push(code.to_string());
        }
    }
    if out.is_empty() {
        out.push("en-US".to_string());
        out.push("en".to_string());
    }
    out
}

/// Maps internal V1.5 hardware/profile parameters into exact verified Camoufox 142 `properties.json` keys
/// and chunks the JSON payload into Windows 2047-byte `CAMOU_CONFIG_1..N` environment variables.
pub fn build_camoufox_fingerprint_payload(
    fp: &FingerprintProfile,
    addons: &[PathBuf],
    webrtc_public_ipv4_override: Option<&str>,
) -> Result<CamoufoxLaunchPayload, DomainError> {
    let _ = validate_fingerprint(fp, None)?;
    let v2 = fp.to_v2_kernel_patch();

    let (firefox_ua, app_ver, platform, oscpu) = match fp.os_family {
        OsFamily::Windows => (
            if fp.user_agent.contains("Firefox/") {
                fp.user_agent.clone()
            } else {
                CAMOUFOX_WINDOWS_DEFAULT_UA.to_string()
            },
            "5.0 (Windows)".to_string(),
            "Win32".to_string(),
            "Windows NT 10.0; Win64; x64".to_string(),
        ),
        OsFamily::MacOs => (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:142.0) Gecko/20100101 Firefox/142.0"
                .to_string(),
            "5.0 (Macintosh)".to_string(),
            "MacIntel".to_string(),
            "Intel Mac OS X 10.15".to_string(),
        ),
        OsFamily::Linux => (
            "Mozilla/5.0 (X11; Linux x86_64; rv:142.0) Gecko/20100101 Firefox/142.0".to_string(),
            "5.0 (X11)".to_string(),
            "Linux x86_64".to_string(),
            "Linux x86_64".to_string(),
        ),
    };

    let (loc_lang, loc_reg) = split_locale_parts(&fp.locale);
    let languages = build_languages_list(&fp.locale, &fp.accept_languages);

    // Deterministic non-zero anti-alias Canvas offset [-42..-3] or [3..42]
    let raw_mag = ((v2.canvas_noise_seed % 40) as i64) + 3;
    let canvas_aa_offset = if (v2.canvas_noise_seed >> 6) & 1 == 0 {
        raw_mag
    } else {
        -raw_mag
    };

    // Deterministic AudioContext surface
    let audio_sample_rate = if v2.audio_noise_seed & 1 == 0 {
        44100
    } else {
        48000
    };
    let audio_max_channels = if (v2.audio_noise_seed >> 2) & 1 == 0 {
        2
    } else {
        6
    };
    let audio_output_latency = ((15 + (v2.audio_noise_seed % 35)) as f64) * 0.001;

    // WebRTC spoofed documentation/CGNAT IPs (never real host LAN/WAN IP)
    let b2 = ((v2.seed % 240) + 10) as u8;
    let b3 = (((v2.seed >> 8) % 240) + 10) as u8;
    let b4 = (((v2.seed >> 16) % 200) + 20) as u8;
    let webrtc_ipv4 = webrtc_public_ipv4_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| format!("198.51.100.{b4}"), ToString::to_string);
    let webrtc_local_ipv4 = format!("10.{b2}.{b3}.{b4}");

    let fonts: Vec<String> = if v2.fonts.is_empty() {
        vec![
            "Segoe UI".into(),
            "Tahoma".into(),
            "Arial".into(),
            "Consolas".into(),
        ]
    } else {
        v2.fonts.clone()
    };

    let (screen_w, screen_h) = fp
        .hardware_template_id
        .as_deref()
        .and_then(|tid| hardware_templates().iter().find(|t| t.id == tid))
        .map_or_else(
            || (fp.window_width.max(1920), fp.window_height.max(1080)),
            |t| (t.screen_width, t.screen_height),
        );
    let avail_h = screen_h.saturating_sub(48).max(400);
    let mut map = serde_json::Map::new();
    map.insert("navigator.userAgent".into(), serde_json::json!(firefox_ua));
    map.insert("headers.User-Agent".into(), serde_json::json!(firefox_ua));
    map.insert(
        "headers.Accept-Language".into(),
        serde_json::json!(fp.accept_languages),
    );
    map.insert("navigator.appVersion".into(), serde_json::json!(app_ver));
    map.insert("navigator.platform".into(), serde_json::json!(platform));
    map.insert("navigator.oscpu".into(), serde_json::json!(oscpu));
    map.insert(
        "navigator.hardwareConcurrency".into(),
        serde_json::json!(v2.hardware_concurrency),
    );
    map.insert("navigator.language".into(), serde_json::json!(fp.locale));
    map.insert("navigator.languages".into(), serde_json::json!(languages));
    map.insert("locale:language".into(), serde_json::json!(loc_lang));
    map.insert("locale:region".into(), serde_json::json!(loc_reg));
    map.insert("timezone".into(), serde_json::json!(fp.timezone_id));
    if let Some(geo) = &v2.geolocation {
        map.insert(
            "geolocation:latitude".into(),
            serde_json::json!(geo.latitude),
        );
        map.insert(
            "geolocation:longitude".into(),
            serde_json::json!(geo.longitude),
        );
        map.insert(
            "geolocation:accuracy".into(),
            serde_json::json!(18.0 + ((v2.seed % 35) as f64)),
        );
    }
    map.insert("screen.width".into(), serde_json::json!(screen_w));
    map.insert("screen.height".into(), serde_json::json!(screen_h));
    map.insert("screen.availWidth".into(), serde_json::json!(screen_w));
    map.insert("screen.availHeight".into(), serde_json::json!(avail_h));
    map.insert("screen.availLeft".into(), serde_json::json!(0));
    map.insert("screen.availTop".into(), serde_json::json!(0));
    map.insert("screen.colorDepth".into(), serde_json::json!(24));
    map.insert("screen.pixelDepth".into(), serde_json::json!(24));
    map.insert(
        "window.outerWidth".into(),
        serde_json::json!(fp.window_width),
    );
    map.insert(
        "window.outerHeight".into(),
        serde_json::json!(fp.window_height),
    );
    map.insert(
        "window.devicePixelRatio".into(),
        serde_json::json!(fp.device_scale_factor),
    );
    map.insert(
        "canvas:aaOffset".into(),
        serde_json::json!(canvas_aa_offset),
    );
    map.insert("canvas:aaCapOffset".into(), serde_json::json!(true));
    map.insert(
        "AudioContext:sampleRate".into(),
        serde_json::json!(audio_sample_rate),
    );
    map.insert(
        "AudioContext:maxChannelCount".into(),
        serde_json::json!(audio_max_channels),
    );
    map.insert(
        "AudioContext:outputLatency".into(),
        serde_json::json!(audio_output_latency),
    );
    map.insert("webGl:vendor".into(), serde_json::json!(v2.webgl_vendor));
    map.insert(
        "webGl:renderer".into(),
        serde_json::json!(v2.webgl_renderer),
    );
    map.insert("fonts".into(), serde_json::json!(fonts));
    map.insert(
        "fonts:spacing_seed".into(),
        serde_json::json!((v2.seed & 0xFFFF_FFFF) as u32),
    );
    map.insert("webrtc:ipv4".into(), serde_json::json!(webrtc_ipv4));
    map.insert(
        "webrtc:localipv4".into(),
        serde_json::json!(webrtc_local_ipv4),
    );

    if !addons.is_empty() {
        let addon_strs: Vec<String> = addons
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        map.insert("addons".into(), serde_json::json!(addon_strs));
    }

    let config = serde_json::Value::Object(map);
    let env_vars = encode_camoufox_env_vars(&config)?;

    Ok(CamoufoxLaunchPayload {
        config,
        env_vars,
        user_agent: firefox_ua,
        canvas_aa_offset,
        audio_sample_rate,
        audio_max_channels,
        audio_output_latency,
        webrtc_ipv4,
        webrtc_local_ipv4,
    })
}

/// Escapes any non-ASCII rune safely and splits JSON into Windows-safe 2047-byte `CAMOU_CONFIG_1..N` chunks.
pub fn encode_camoufox_env_vars(
    config: &serde_json::Value,
) -> Result<Vec<(String, String)>, DomainError> {
    let raw = serde_json::to_string(config).map_err(|e| {
        DomainError::new(
            jjh_domain::ErrorCode::FingerprintConsistencyError,
            format!("serialize CAMOU_CONFIG failed: {e}"),
        )
    })?;
    let mut ascii_safe = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii() {
            ascii_safe.push(ch);
        } else {
            for u in ch.encode_utf16(&mut [0u16; 2]) {
                ascii_safe.push_str(&format!("\\u{u:04x}"));
            }
        }
    }
    let bytes = ascii_safe.as_bytes();
    let mut out = Vec::new();
    for (idx, chunk) in bytes.chunks(2047).enumerate() {
        let s = std::str::from_utf8(chunk).unwrap_or_default().to_string();
        out.push((format!("CAMOU_CONFIG_{}", idx + 1), s));
    }
    Ok(out)
}
