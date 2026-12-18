use crate::adapter::sha256_file;
use jjh_domain::{DomainError, ErrorCode};
use jjh_platform_win::inspect_binary_version_and_trust;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const INHERITED_ANTIGRAVITY_ENV_STRIP: &[&str] = &[
    "ANTIGRAVITY_AGENT",
    "ANTIGRAVITY_AGENTAPI_EXE",
    "ANTIGRAVITY_APP_DATA_DIR",
    "ANTIGRAVITY_CONVERSATION_ID",
    "ANTIGRAVITY_CSRF_TOKEN",
    "ANTIGRAVITY_LS_ADDRESS",
    "ANTIGRAVITY_LS_VERSION",
    "ANTIGRAVITY_PROJECT_ID",
    "ANTIGRAVITY_SOURCE_METADATA",
    "ANTIGRAVITY_TRAJECTORY_ID",
    "CHROME_DEVTOOLS_MCP_JS",
    "ELECTRON_RUN_AS_NODE",
    "VSCODE_IPC_HOOK_CLI",
    "VSCODE_PORTABLE",
    "VSCODE_CWD",
    "GEMINI_CLI_HOME",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AntigravityTrustMode {
    TrustedAuthenticode,
    LocalBinaryPinned,
    Untrusted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AntigravityInstallStatus {
    pub installed: bool,
    pub trust_verified: bool,
    pub trust_mode: AntigravityTrustMode,
    pub binary_path: Option<String>,
    pub sha256: Option<String>,
    pub product_name: Option<String>,
    pub company_name: Option<String>,
    pub version: Option<String>,
    pub signature_valid: bool,
    pub signer_subject: Option<String>,
    pub discovery_source: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct AntigravityLaunchSpec {
    pub user_data_dir: PathBuf,
    pub extensions_dir: PathBuf,
    pub gemini_data_dir: PathBuf,
    pub home_dir: PathBuf,
    pub workspace_path: Option<String>,
    pub proxy_local_port: Option<u16>,
}

fn resolve_lnk_target(lnk_path: &Path) -> Option<PathBuf> {
    if !lnk_path.exists() {
        return None;
    }
    let script = format!(
        "(New-Object -ComObject WScript.Shell).CreateShortcut('{}').TargetPath",
        lnk_path.to_string_lossy().replace('\'', "''")
    );
    let out = Command::new("powershell")
        .args(["-NoProfile", "-Command", &script])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!s.is_empty()).then(|| PathBuf::from(s))
}

pub fn discover_antigravity_candidates(custom_path: Option<&Path>) -> Vec<(PathBuf, String)> {
    let mut out = Vec::new();
    if let Some(p) = custom_path {
        if !p.as_os_str().is_empty() {
            out.push((p.to_path_buf(), "custom_config".to_string()));
        }
    }
    if let Ok(env_p) = std::env::var("ANTIGRAVITY_EXE") {
        let t = env_p.trim();
        if !t.is_empty() {
            out.push((PathBuf::from(t), "env:ANTIGRAVITY_EXE".to_string()));
        }
    }
    out.push((
        PathBuf::from(r"D:\devtools\Antigravity\Antigravity.exe"),
        "default_d_devtools".to_string(),
    ));
    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        out.push((
            PathBuf::from(local_app)
                .join("Programs")
                .join("Antigravity")
                .join("Antigravity.exe"),
            "localappdata_programs".to_string(),
        ));
    }
    if let Ok(pf) = std::env::var("ProgramFiles") {
        out.push((
            PathBuf::from(pf)
                .join("Antigravity")
                .join("Antigravity.exe"),
            "program_files".to_string(),
        ));
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        let lnk = PathBuf::from(appdata)
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Antigravity.lnk");
        if let Some(target) = resolve_lnk_target(&lnk) {
            out.push((target, "start_menu_shortcut".to_string()));
        }
    }
    out
}

pub fn inspect_antigravity(custom_path: Option<&Path>) -> AntigravityInstallStatus {
    let candidates = discover_antigravity_candidates(custom_path);
    for (path, source) in candidates {
        if !path.is_file() {
            continue;
        }
        let fname = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if fname != "antigravity.exe" {
            return AntigravityInstallStatus {
                installed: true,
                trust_verified: false,
                trust_mode: AntigravityTrustMode::Untrusted,
                binary_path: Some(path.to_string_lossy().into_owned()),
                sha256: sha256_file(&path).ok(),
                product_name: None,
                company_name: None,
                version: None,
                signature_valid: false,
                signer_subject: None,
                discovery_source: Some(source),
                detail: format!("文件名不是 Antigravity.exe，拒绝加载: {}", path.display()),
            };
        }

        let sha = sha256_file(&path).ok();
        let meta = inspect_binary_version_and_trust(&path).ok();
        let product = meta
            .as_ref()
            .map(|m| m.product_name.trim().to_string())
            .filter(|s| !s.is_empty());
        let company = meta
            .as_ref()
            .map(|m| m.company_name.trim().to_string())
            .filter(|s| !s.is_empty());
        let version = meta
            .as_ref()
            .map(|m| m.file_version.trim().to_string())
            .filter(|s| !s.is_empty());
        let sig_valid = meta.as_ref().is_some_and(|m| m.signature_valid);
        let signer = meta.as_ref().and_then(|m| m.signer_subject.clone());

        let pe_matches = product
            .as_deref()
            .is_some_and(|p| p.eq_ignore_ascii_case("Antigravity"))
            || company
                .as_deref()
                .is_some_and(|c| c.to_ascii_lowercase().contains("google"));

        if !pe_matches {
            return AntigravityInstallStatus {
                installed: true,
                trust_verified: false,
                trust_mode: AntigravityTrustMode::Untrusted,
                binary_path: Some(path.to_string_lossy().into_owned()),
                sha256: sha,
                product_name: product,
                company_name: company,
                version,
                signature_valid: sig_valid,
                signer_subject: signer,
                discovery_source: Some(source),
                detail: "PE 版本信息不匹配 Antigravity/Google，已拒绝启动".to_string(),
            };
        }

        let (trust_mode, detail) = if sig_valid {
            (
                AntigravityTrustMode::TrustedAuthenticode,
                format!(
                    "已通过 WinVerifyTrust 数字签名校验 (签名方: {})",
                    signer.as_deref().unwrap_or("Verified")
                ),
            )
        } else {
            (
                AntigravityTrustMode::LocalBinaryPinned,
                format!(
                    "本地未签名版本 (NotSigned)，已按 ProductName=Antigravity + SHA-256 锁定 ({})",
                    sha.as_deref().unwrap_or("unknown")
                ),
            )
        };

        return AntigravityInstallStatus {
            installed: true,
            trust_verified: true,
            trust_mode,
            binary_path: Some(path.to_string_lossy().into_owned()),
            sha256: sha,
            product_name: product,
            company_name: company,
            version,
            signature_valid: sig_valid,
            signer_subject: signer,
            discovery_source: Some(source),
            detail,
        };
    }

    AntigravityInstallStatus {
        installed: false,
        trust_verified: false,
        trust_mode: AntigravityTrustMode::Untrusted,
        binary_path: None,
        sha256: None,
        product_name: None,
        company_name: None,
        version: None,
        signature_valid: false,
        signer_subject: None,
        discovery_source: None,
        detail: "未在本机发现 Antigravity.exe，请在高级设置中手动指定路径".to_string(),
    }
}

pub type AntigravityLaunchPlan = (Vec<String>, Vec<(String, String)>);

fn resolve_preserved_rust_dir(
    env_key: &str,
    devtools_subdir: &str,
    host_dot_subdir: &str,
) -> Option<String> {
    if let Ok(val) = std::env::var(env_key) {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    let devtools_cand = PathBuf::from(r"D:\devtools\rust").join(devtools_subdir);
    if devtools_cand.exists() {
        return Some(devtools_cand.to_string_lossy().into_owned());
    }
    if let Ok(host_profile) = std::env::var("USERPROFILE") {
        let host_cand = PathBuf::from(host_profile).join(host_dot_subdir);
        if host_cand.exists() {
            return Some(host_cand.to_string_lossy().into_owned());
        }
    }
    None
}

fn build_preserved_path() -> Option<String> {
    let cur = std::env::var("PATH").unwrap_or_default();
    let mut additions: Vec<String> = Vec::new();
    for cand in [r"D:\devtools\rust\.cargo\bin", r"D:\devtools\rust\bin"] {
        let p = Path::new(cand);
        if p.is_dir()
            && !cur
                .to_ascii_lowercase()
                .contains(&cand.to_ascii_lowercase())
        {
            additions.push(cand.to_string());
        }
    }
    if additions.is_empty() {
        (!cur.is_empty()).then_some(cur)
    } else if cur.is_empty() {
        Some(additions.join(";"))
    } else {
        Some(format!("{};{cur}", additions.join(";")))
    }
}

pub fn validate_and_build_antigravity_launch(
    spec: &AntigravityLaunchSpec,
) -> Result<AntigravityLaunchPlan, DomainError> {
    let user_data_dir = std::path::absolute(&spec.user_data_dir).map_err(|e| {
        DomainError::new(
            ErrorCode::Win32Error,
            format!("无法解析 Antigravity user-data 目录 {}: {e}", spec.user_data_dir.display()),
        )
    })?;
    std::fs::create_dir_all(&user_data_dir).map_err(|e| {
        DomainError::new(
            ErrorCode::Win32Error,
            format!(
                "无法创建 Antigravity user-data 目录 {}: {e}",
                spec.user_data_dir.display()
            ),
        )
    })?;
    std::fs::create_dir_all(&spec.extensions_dir).map_err(|e| {
        DomainError::new(
            ErrorCode::Win32Error,
            format!(
                "无法创建 Antigravity extensions 目录 {}: {e}",
                spec.extensions_dir.display()
            ),
        )
    })?;
    std::fs::create_dir_all(&spec.home_dir).map_err(|e| {
        DomainError::new(
            ErrorCode::Win32Error,
            format!(
                "无法创建 Antigravity home 目录 {}: {e}",
                spec.home_dir.display()
            ),
        )
    })?;
    std::fs::create_dir_all(&spec.gemini_data_dir).map_err(|e| {
        DomainError::new(
            ErrorCode::Win32Error,
            format!(
                "无法创建 Antigravity gemini-data 目录 {}: {e}",
                spec.gemini_data_dir.display()
            ),
        )
    })?;

    let home_str = spec.home_dir.to_string_lossy().into_owned();
    let mut args = vec![
        format!("--user-data-dir={}", user_data_dir.display()),
        "--profile-directory=Default".to_string(),
        format!("--extensions-dir={}", spec.extensions_dir.display()),
        "--no-first-run".to_string(),
        "--new-window".to_string(),
    ];
    let mut env_overrides = vec![
        ("USERPROFILE".to_string(), home_str.clone()),
        ("HOME".to_string(), home_str.clone()),
        (
            "ANTIGRAVITY_APP_DATA_DIR".to_string(),
            spec.gemini_data_dir.to_string_lossy().replace('\\', "/"),
        ),
    ];

    for (key, subdir) in [("APPDATA", "Roaming"), ("LOCALAPPDATA", "Local")] {
        let dir = spec.home_dir.join("AppData").join(subdir);
        std::fs::create_dir_all(&dir).map_err(|e| {
            DomainError::new(
                ErrorCode::Win32Error,
                format!("Could not create isolated Antigravity directory {}: {e}", dir.display()),
            )
        })?;
        env_overrides.push((key.to_string(), dir.to_string_lossy().into_owned()));
    }

    // Keep HOMEDRIVE / HOMEPATH consistent with redirected USERPROFILE so Windows/Node fallbacks stay isolated.
    let bytes = home_str.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        env_overrides.push(("HOMEDRIVE".to_string(), home_str[..2].to_string()));
        env_overrides.push(("HOMEPATH".to_string(), home_str[2..].replace('/', "\\")));
    }

    // Explicitly preserve Rust toolchain & essential Windows system environment variables.
    if let Some(cargo_home) = resolve_preserved_rust_dir("CARGO_HOME", ".cargo", ".cargo") {
        env_overrides.push(("CARGO_HOME".to_string(), cargo_home));
    }
    if let Some(rustup_home) = resolve_preserved_rust_dir("RUSTUP_HOME", ".rustup", ".rustup") {
        env_overrides.push(("RUSTUP_HOME".to_string(), rustup_home));
    }
    if let Some(path_val) = build_preserved_path() {
        env_overrides.push(("PATH".to_string(), path_val));
    }
    for sys_key in ["SystemRoot", "TEMP", "TMP"] {
        if let Ok(val) = std::env::var(sys_key) {
            if !val.trim().is_empty() {
                env_overrides.push((sys_key.to_string(), val));
            }
        }
    }

    if let Some(port) = spec.proxy_local_port {
        let proxy_url = format!("http://127.0.0.1:{port}");
        args.push(format!("--proxy-server={proxy_url}"));
        args.push("--proxy-bypass-list=127.0.0.1;localhost".to_string());
        env_overrides.push(("HTTP_PROXY".to_string(), proxy_url.clone()));
        env_overrides.push(("HTTPS_PROXY".to_string(), proxy_url));
        env_overrides.push(("NO_PROXY".to_string(), "127.0.0.1,localhost".to_string()));
    }

    if let Some(ws) = spec
        .workspace_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if ws.starts_with('-') {
            return Err(DomainError::new(
                ErrorCode::UnsafeLaunchArgument,
                "工作目录路径不能以 '-' 开头",
            ));
        }
        args.push(ws.to_string());
    }

    Ok((args, env_overrides))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn antigravity_launch_redirects_home_and_preserves_toolchain() {
        let tmp = std::env::temp_dir().join(format!("jjh_ag_spec_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let home = tmp.join("home");
        let spec = AntigravityLaunchSpec {
            user_data_dir: tmp.join("user-data"),
            extensions_dir: tmp.join("extensions"),
            gemini_data_dir: home.join(".gemini").join("antigravity"),
            home_dir: home.clone(),
            workspace_path: None,
            proxy_local_port: Some(18080),
        };
        let (args, env) = validate_and_build_antigravity_launch(&spec).unwrap();
        assert!(args.contains(&format!("--user-data-dir={}", tmp.join("user-data").display())));
        assert!(args.iter().any(|a| a == "--profile-directory=Default"));
        assert!(args
            .iter()
            .any(|a| a == "--proxy-server=http://127.0.0.1:18080"));
        let env_map: std::collections::HashMap<String, String> = env.into_iter().collect();
        let expected_home = home.to_string_lossy().into_owned();
        assert_eq!(env_map.get("USERPROFILE"), Some(&expected_home));
        assert_eq!(env_map.get("HOME"), Some(&expected_home));
        for (key, subdir) in [("APPDATA", "Roaming"), ("LOCALAPPDATA", "Local")] {
            let expected = home.join("AppData").join(subdir);
            assert_eq!(env_map.get(key).map(Path::new), Some(expected.as_path()));
            assert!(expected.is_dir());
        }
        assert!(INHERITED_ANTIGRAVITY_ENV_STRIP.contains(&"VSCODE_IPC_HOOK_CLI"));
        assert!(env_map.contains_key("HOMEDRIVE"));
        assert!(env_map.contains_key("HOMEPATH"));
        assert!(env_map.contains_key("PATH"));
        assert!(env_map.contains_key("SystemRoot"));
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
