use crate::model::{FingerprintProfile, HardwareTemplate, OsFamily};
use std::sync::OnceLock;

static TEMPLATES_JSON: &str = include_str!("../assets/win_hardware_templates.json");
static PARSED_TEMPLATES: OnceLock<Vec<HardwareTemplate>> = OnceLock::new();

pub fn hardware_templates() -> &'static [HardwareTemplate] {
    PARSED_TEMPLATES
        .get_or_init(|| {
            serde_json::from_str::<Vec<HardwareTemplate>>(TEMPLATES_JSON)
                .expect("embedded win_hardware_templates.json must parse")
        })
        .as_slice()
}

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[derive(Clone, Copy)]
struct PresetSpec {
    id: &'static str,
    locale: &'static str,
    accept_languages: &'static str,
    timezone_id: &'static str,
    chrome_major: u16,
    scale_factor: f32,
    width: u32,
    height: u32,
    webgl_renderer: &'static str,
}

const PRESETS: [PresetSpec; 4] = [
    PresetSpec {
        id: "Win11-US-Standard",
        locale: "en-US",
        accept_languages: "en-US,en;q=0.9",
        timezone_id: "America/New_York",
        chrome_major: 155,
        scale_factor: 1.0,
        width: 1280,
        height: 800,
        webgl_renderer: "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics Direct3D11 vs_5_0 ps_5_0)",
    },
    PresetSpec {
        id: "Win11-JP-Retina",
        locale: "ja-JP",
        accept_languages: "ja-JP,ja;q=0.9,en-US;q=0.8",
        timezone_id: "Asia/Tokyo",
        chrome_major: 156,
        scale_factor: 1.5,
        width: 1366,
        height: 768,
        webgl_renderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0)",
    },
    PresetSpec {
        id: "Win11-DE-Compact",
        locale: "de-DE",
        accept_languages: "de-DE,de;q=0.9,en-US;q=0.8",
        timezone_id: "Europe/Berlin",
        chrome_major: 157,
        scale_factor: 1.25,
        width: 1200,
        height: 760,
        webgl_renderer: "ANGLE (AMD, AMD Radeon(TM) Graphics Direct3D11 vs_5_0 ps_5_0)",
    },
    PresetSpec {
        id: "Win11-GB-Workstation",
        locale: "en-GB",
        accept_languages: "en-GB,en;q=0.9",
        timezone_id: "Europe/London",
        chrome_major: 154,
        scale_factor: 1.0,
        width: 1440,
        height: 900,
        webgl_renderer: "ANGLE (Intel, Intel(R) UHD Graphics 770 Direct3D11 vs_5_0 ps_5_0)",
    },
];

impl FingerprintProfile {
    /// Selects a complete, coherent real-world Windows 10/11 hardware profile from the 54+ built-in template library
    /// and applies deterministic SplitMix64 minor-build & viewport micro-perturbation (zero cross-vendor frankenstein mismatches).
    pub fn from_hardware_template(seed: u64, template_idx: Option<usize>) -> Self {
        let catalog = hardware_templates();
        let mut s = seed ^ 0x5555_AAAA_1357_2468;
        let idx = template_idx
            .map(|i| i % catalog.len())
            .unwrap_or_else(|| (splitmix64(&mut s) as usize) % catalog.len());
        let tpl = &catalog[idx];
        let p_spec = PRESETS[(splitmix64(&mut s) as usize) % PRESETS.len()];
        let build_minor = 4150 + (splitmix64(&mut s) % 280) as u16;
        let build_patch = 12 + (splitmix64(&mut s) % 80) as u16;
        // Micro-perturb window width/height safely within +/- 16px keeping >= 640x480
        let dw = (splitmix64(&mut s) % 17) as i32 - 8;
        let dh = (splitmix64(&mut s) % 13) as i32 - 6;
        let width = (tpl.window_width as i32 + dw).max(640) as u32;
        let height = (tpl.window_height as i32 + dh).max(480) as u32;

        let user_agent = format!(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{}.0.{}.{} Safari/537.36 Edg/{}.0.{}.{}",
            tpl.chrome_major, build_minor, build_patch, tpl.chrome_major, build_minor, build_patch
        );
        let sec_ch_ua = format!(
            "\"Not/A)Brand\";v=\"8\", \"Chromium\";v=\"{}\", \"Microsoft Edge\";v=\"{}\"",
            tpl.chrome_major, tpl.chrome_major
        );

        Self {
            seed,
            preset_id: tpl.id.clone(),
            os_family: OsFamily::Windows,
            user_agent,
            locale: p_spec.locale.to_string(),
            accept_languages: p_spec.accept_languages.to_string(),
            sec_ch_ua,
            sec_ch_ua_platform: "\"Windows\"".to_string(),
            sec_ch_ua_mobile: "?0".to_string(),
            device_scale_factor: tpl.device_scale_factor,
            window_width: width,
            window_height: height,
            timezone_id: p_spec.timezone_id.to_string(),
            hardware_concurrency_hint: tpl.hardware_concurrency,
            device_memory_gb_hint: tpl.device_memory_gb,
            webgl_vendor_hint: tpl.webgl_vendor.clone(),
            webgl_renderer_hint: tpl.webgl_renderer.clone(),
            hardware_template_id: Some(tpl.id.clone()),
            fonts_hint: tpl.fonts.clone(),
            geolocation: None,
            auto_geo_align: false,
        }
    }

    /// Deterministically derives a consistent Windows fingerprint profile from `seed` and optional preset index.
    /// When `preset_idx` is explicit (V1.0 M3 presets), keeps exact deterministic locale/DPR/major binding while attaching coherent template fonts;
    /// when `preset_idx` is None, draws a whole coherent hardware template from the 54+ library via SplitMix64.
    pub fn from_seed_and_preset(seed: u64, preset_idx: Option<usize>) -> Self {
        let Some(pi) = preset_idx else {
            return Self::from_hardware_template(seed, None);
        };
        let mut s = seed ^ 0xA5A5_5A5A_1234_5678;
        let p = PRESETS[pi % PRESETS.len()];
        let catalog = hardware_templates();
        let tpl = &catalog[(splitmix64(&mut s) as usize) % catalog.len()];
        let build_minor = 4100 + (splitmix64(&mut s) % 350) as u16;
        let build_patch = 10 + (splitmix64(&mut s) % 85) as u16;

        let user_agent = format!(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{}.0.{}.{} Safari/537.36 Edg/{}.0.{}.{}",
            p.chrome_major, build_minor, build_patch, p.chrome_major, build_minor, build_patch
        );
        let sec_ch_ua = format!(
            "\"Not/A)Brand\";v=\"8\", \"Chromium\";v=\"{}\", \"Microsoft Edge\";v=\"{}\"",
            p.chrome_major, p.chrome_major
        );

        Self {
            seed,
            preset_id: p.id.to_string(),
            os_family: OsFamily::Windows,
            user_agent,
            locale: p.locale.to_string(),
            accept_languages: p.accept_languages.to_string(),
            sec_ch_ua,
            sec_ch_ua_platform: "\"Windows\"".to_string(),
            sec_ch_ua_mobile: "?0".to_string(),
            device_scale_factor: p.scale_factor,
            window_width: p.width,
            window_height: p.height,
            timezone_id: p.timezone_id.to_string(),
            hardware_concurrency_hint: tpl.hardware_concurrency,
            device_memory_gb_hint: tpl.device_memory_gb,
            webgl_vendor_hint: "Google Inc. (Microsoft/ANGLE)".to_string(),
            webgl_renderer_hint: p.webgl_renderer.to_string(),
            hardware_template_id: Some(tpl.id.clone()),
            fonts_hint: tpl.fonts.clone(),
            geolocation: None,
            auto_geo_align: false,
        }
    }

    pub fn from_seed(seed: u64) -> Self {
        Self::from_hardware_template(seed, None)
    }

    pub fn preset_catalog() -> Vec<(&'static str, &'static str, &'static str)> {
        PRESETS
            .iter()
            .map(|p| (p.id, p.locale, p.timezone_id))
            .collect()
    }

    pub fn hardware_template_count() -> usize {
        hardware_templates().len()
    }
}
