use jjh_domain::BrowserKind;
use jjh_proxy::GeoLocationInfo;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KernelCapabilityLevel {
    SupportedReal,
    PartialHttpOnly,
    BlockedOnSignedRetail,
    ReservedV2KernelHook,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelCapability {
    pub browser_kind: BrowserKind,
    pub version: String,
    pub layer_a_user_agent_cli: KernelCapabilityLevel,
    pub layer_a_lang_cli: KernelCapabilityLevel,
    pub layer_a_dpr_and_window_cli: KernelCapabilityLevel,
    pub layer_a_timezone_os_env: KernelCapabilityLevel,
    pub layer_b_prefs_intl: KernelCapabilityLevel,
    pub layer_c_http_header_rewrite: KernelCapabilityLevel,
    pub layer_d_unpacked_extension: KernelCapabilityLevel,
    pub layer_d_canvas_webgl_audio_hw: KernelCapabilityLevel,
}

impl KernelCapability {
    /// Empirically probed capability profile on Edge/Chrome vs open-source C++ Camoufox V2 kernel.
    pub fn probe_for(kind: BrowserKind, version: &str) -> Self {
        if kind.is_gecko() {
            return Self {
                browser_kind: kind,
                version: version.to_string(),
                layer_a_user_agent_cli: KernelCapabilityLevel::SupportedReal,
                layer_a_lang_cli: KernelCapabilityLevel::SupportedReal,
                layer_a_dpr_and_window_cli: KernelCapabilityLevel::SupportedReal,
                layer_a_timezone_os_env: KernelCapabilityLevel::SupportedReal,
                layer_b_prefs_intl: KernelCapabilityLevel::SupportedReal,
                layer_c_http_header_rewrite: KernelCapabilityLevel::SupportedReal,
                layer_d_unpacked_extension: KernelCapabilityLevel::SupportedReal,
                layer_d_canvas_webgl_audio_hw: KernelCapabilityLevel::SupportedReal,
            };
        }
        Self {
            browser_kind: kind,
            version: version.to_string(),
            layer_a_user_agent_cli: KernelCapabilityLevel::SupportedReal,
            layer_a_lang_cli: KernelCapabilityLevel::SupportedReal,
            layer_a_dpr_and_window_cli: KernelCapabilityLevel::SupportedReal,
            // Empirically probed on Edge 157 Windows 11 Home: Chromium ICU ignores TZ env var on Windows.
            layer_a_timezone_os_env: KernelCapabilityLevel::BlockedOnSignedRetail,
            layer_b_prefs_intl: KernelCapabilityLevel::SupportedReal,
            layer_c_http_header_rewrite: KernelCapabilityLevel::PartialHttpOnly,
            // Empirically probed on Edge 157 Windows 11 Home: --load-extension yielded ext_injected=false.
            layer_d_unpacked_extension: KernelCapabilityLevel::BlockedOnSignedRetail,
            layer_d_canvas_webgl_audio_hw: KernelCapabilityLevel::ReservedV2KernelHook,
        }
    }

    pub fn summary_badge(&self) -> String {
        if self.browser_kind.is_gecko() {
            return "Camoufox V2 C++(Canvas/WebGL/Audio/TZ/Geo/Fonts/WebRTC=REAL · XPI=REAL · NativeSandbox=ON)".to_string();
        }
        "LayerA(UA/Lang/DPR=REAL, TZ=BLOCKED) · LayerB(Prefs=REAL) · LayerC(HTTP=REAL/HTTPS=TLS-Pass) · LayerD(Ext=BLOCKED_RETAIL, Canvas/WebGL=V2_HOOK)".to_string()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsFamily {
    Windows,
    MacOs,
    Linux,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GeoCoords {
    pub latitude: f64,
    pub longitude: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HardwareTemplate {
    pub id: String,
    pub os_label: String,
    pub gpu_vendor_tag: String,
    pub webgl_vendor: String,
    pub webgl_renderer: String,
    pub hardware_concurrency: u8,
    pub device_memory_gb: u8,
    pub screen_width: u32,
    pub screen_height: u32,
    pub device_scale_factor: f32,
    pub window_width: u32,
    pub window_height: u32,
    pub chrome_major: u16,
    pub fonts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct V2KernelFingerprintPatch {
    pub schema_version: u32,
    pub seed: u64,
    pub hardware_concurrency: u8,
    pub device_memory_gb: u8,
    pub timezone_id: String,
    pub canvas_noise_seed: u64,
    pub audio_noise_seed: u64,
    pub webgl_vendor: String,
    pub webgl_renderer: String,
    #[serde(default)]
    pub fonts: Vec<String>,
    #[serde(default)]
    pub geolocation: Option<GeoCoords>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FingerprintProfile {
    pub seed: u64,
    pub preset_id: String,
    pub os_family: OsFamily,
    pub user_agent: String,
    pub locale: String,
    pub accept_languages: String,
    pub sec_ch_ua: String,
    pub sec_ch_ua_platform: String,
    pub sec_ch_ua_mobile: String,
    pub device_scale_factor: f32,
    pub window_width: u32,
    pub window_height: u32,
    pub timezone_id: String,
    pub hardware_concurrency_hint: u8,
    pub device_memory_gb_hint: u8,
    pub webgl_vendor_hint: String,
    pub webgl_renderer_hint: String,
    #[serde(default)]
    pub hardware_template_id: Option<String>,
    #[serde(default)]
    pub fonts_hint: Vec<String>,
    #[serde(default)]
    pub geolocation: Option<GeoCoords>,
    #[serde(default)]
    pub auto_geo_align: bool,
}

impl FingerprintProfile {
    pub fn apply_geo_alignment(&mut self, geo: &GeoLocationInfo) {
        self.locale = geo.locale.clone();
        self.accept_languages = geo.accept_languages.clone();
        self.timezone_id = geo.timezone_id.clone();
        if let (Some(lat), Some(lon)) = (geo.latitude, geo.longitude) {
            self.geolocation = Some(GeoCoords {
                latitude: lat,
                longitude: lon,
            });
        }
    }

    pub fn to_v2_kernel_patch(&self) -> V2KernelFingerprintPatch {
        let mut x = self.seed ^ 0x9E37_79B9_7F4A_7C15;
        x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        let canvas_noise_seed = x ^ (x >> 27);
        let audio_noise_seed =
            canvas_noise_seed.wrapping_mul(0x94D0_49BB_1331_11EB) ^ 0x517C_C1B7_2722_0A95;
        V2KernelFingerprintPatch {
            schema_version: 1,
            seed: self.seed,
            hardware_concurrency: self.hardware_concurrency_hint,
            device_memory_gb: self.device_memory_gb_hint,
            timezone_id: self.timezone_id.clone(),
            canvas_noise_seed,
            audio_noise_seed,
            webgl_vendor: self.webgl_vendor_hint.clone(),
            webgl_renderer: self.webgl_renderer_hint.clone(),
            fonts: self.fonts_hint.clone(),
            geolocation: self.geolocation.clone(),
        }
    }

    pub fn summary_text(&self) -> String {
        format!(
            "{} | {} | DPR={:.2} | {}x{} | seed={}",
            self.hardware_template_id
                .as_deref()
                .unwrap_or(&self.preset_id),
            self.locale,
            self.device_scale_factor,
            self.window_width,
            self.window_height,
            self.seed
        )
    }
}
