use jjh_domain::{DomainError, ErrorCode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};
use zip::ZipArchive;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddonInfo {
    pub addon_id: String,
    pub gecko_id: Option<String>,
    pub name: String,
    pub version: String,
    pub file_name: String,
    pub path: String,
    pub sha256: String,
    pub global_default: bool,
    pub is_xpi: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct AddonMetaSidecar {
    global_default: bool,
}

pub fn addons_dir(data_root: &Path) -> PathBuf {
    data_root.join("addons")
}

fn validate_safe_addon_filename(name: &str) -> Result<String, DomainError> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || !trimmed.to_ascii_lowercase().ends_with(".xpi")
    {
        return Err(DomainError::new(
            ErrorCode::StorageError,
            format!("invalid .xpi addon filename: `{name}`"),
        ));
    }
    let valid = trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@'));
    if !valid {
        return Err(DomainError::new(
            ErrorCode::StorageError,
            format!("addon filename contains disallowed characters: `{name}`"),
        ));
    }
    Ok(trimmed.to_string())
}

fn parse_manifest_json(raw: &[u8]) -> Result<(Option<String>, String, String), DomainError> {
    let v: serde_json::Value = serde_json::from_slice(raw).map_err(|e| {
        DomainError::new(
            ErrorCode::StorageError,
            format!("invalid manifest.json: {e}"),
        )
    })?;
    let name = v
        .get("name")
        .and_then(|x| x.as_str())
        .unwrap_or("Unnamed Addon")
        .to_string();
    let version = v
        .get("version")
        .and_then(|x| x.as_str())
        .unwrap_or("0.0.0")
        .to_string();
    let gecko_id = v
        .pointer("/browser_specific_settings/gecko/id")
        .or_else(|| v.pointer("/applications/gecko/id"))
        .and_then(|x| x.as_str())
        .map(ToString::to_string);
    Ok((gecko_id, name, version))
}

fn inspect_xpi_file(path: &Path) -> Result<AddonInfo, DomainError> {
    let raw = std::fs::read(path).map_err(|e| {
        DomainError::new(
            ErrorCode::StorageError,
            format!("read xpi {}: {e}", path.display()),
        )
    })?;
    let sha256 = format!("{:X}", Sha256::digest(&raw));
    let reader = std::io::Cursor::new(&raw);
    let mut archive = ZipArchive::new(reader).map_err(|e| {
        DomainError::new(
            ErrorCode::StorageError,
            format!("invalid .xpi zip archive {}: {e}", path.display()),
        )
    })?;
    let mut manifest_entry = archive.by_name("manifest.json").map_err(|e| {
        DomainError::new(
            ErrorCode::StorageError,
            format!("manifest.json missing in .xpi {}: {e}", path.display()),
        )
    })?;
    let mut mf_bytes = Vec::new();
    manifest_entry.read_to_end(&mut mf_bytes).map_err(|e| {
        DomainError::new(ErrorCode::StorageError, format!("read manifest.json: {e}"))
    })?;
    let (gecko_id, name, version) = parse_manifest_json(&mf_bytes)?;
    let file_name = path
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    let addon_id = gecko_id
        .clone()
        .unwrap_or_else(|| file_name.trim_end_matches(".xpi").to_string());
    let sidecar = path.with_extension("xpi.meta.json");
    let global_default = std::fs::read(&sidecar)
        .ok()
        .and_then(|b| serde_json::from_slice::<AddonMetaSidecar>(&b).ok())
        .is_some_and(|m| m.global_default);

    Ok(AddonInfo {
        addon_id,
        gecko_id,
        name,
        version,
        file_name,
        path: path.to_string_lossy().into_owned(),
        sha256,
        global_default,
        is_xpi: true,
    })
}

pub fn list_installed_addons(data_root: &Path) -> Vec<AddonInfo> {
    let dir = addons_dir(data_root);
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_file() && p.extension().is_some_and(|e| e.eq_ignore_ascii_case("xpi")) {
            if let Ok(info) = inspect_xpi_file(&p) {
                out.push(info);
            }
        } else if p.is_dir() && p.join("manifest.json").is_file() {
            if let Ok(mf) = std::fs::read(p.join("manifest.json")) {
                if let Ok((gecko_id, name, version)) = parse_manifest_json(&mf) {
                    let dir_name = p
                        .file_name()
                        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
                    let addon_id = gecko_id.clone().unwrap_or_else(|| dir_name.clone());
                    let global_default = p.join(".global").is_file();
                    out.push(AddonInfo {
                        addon_id,
                        gecko_id,
                        name,
                        version,
                        file_name: dir_name,
                        path: p.to_string_lossy().into_owned(),
                        sha256: format!("{:X}", Sha256::digest(&mf)),
                        global_default,
                        is_xpi: false,
                    });
                }
            }
        }
    }
    out.sort_by(|a, b| a.file_name.cmp(&b.file_name));
    out
}

pub fn install_addon_xpi_bytes(
    data_root: &Path,
    filename: &str,
    bytes: &[u8],
    global_default: bool,
) -> Result<AddonInfo, DomainError> {
    let safe_name = validate_safe_addon_filename(filename)?;
    // Validate zip + manifest BEFORE writing to addons directory
    let reader = std::io::Cursor::new(bytes);
    let mut archive = ZipArchive::new(reader).map_err(|e| {
        DomainError::new(
            ErrorCode::StorageError,
            format!("corrupted .xpi zip archive: {e}"),
        )
    })?;
    {
        let mut mf = archive.by_name("manifest.json").map_err(|e| {
            DomainError::new(
                ErrorCode::StorageError,
                format!("invalid WebExtension .xpi (missing manifest.json): {e}"),
            )
        })?;
        let mut buf = Vec::new();
        mf.read_to_end(&mut buf).map_err(|e| {
            DomainError::new(ErrorCode::StorageError, format!("read manifest: {e}"))
        })?;
        let _ = parse_manifest_json(&buf)?;
    }

    let dir = addons_dir(data_root);
    std::fs::create_dir_all(&dir).map_err(|e| {
        DomainError::new(ErrorCode::StorageError, format!("create addons dir: {e}"))
    })?;
    let dest = dir.join(&safe_name);
    std::fs::write(&dest, bytes).map_err(|e| {
        DomainError::new(
            ErrorCode::StorageError,
            format!("write .xpi {}: {e}", dest.display()),
        )
    })?;
    let sidecar = dest.with_extension("xpi.meta.json");
    let meta = serde_json::to_vec_pretty(&AddonMetaSidecar { global_default }).unwrap_or_default();
    let _ = std::fs::write(sidecar, meta);
    inspect_xpi_file(&dest)
}

pub fn delete_addon(data_root: &Path, id_or_file: &str) -> Result<(), DomainError> {
    let installed = list_installed_addons(data_root);
    let Some(target) = installed
        .into_iter()
        .find(|a| a.addon_id == id_or_file || a.file_name == id_or_file)
    else {
        return Err(DomainError::new(
            ErrorCode::StorageError,
            format!("addon `{id_or_file}` not found"),
        ));
    };
    let p = PathBuf::from(&target.path);
    if target.is_xpi {
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(p.with_extension("xpi.meta.json"));
    } else {
        let _ = std::fs::remove_dir_all(&p);
    }
    Ok(())
}

pub fn resolve_addon_paths_for_profile(data_root: &Path, addon_ids: &[String]) -> Vec<PathBuf> {
    let installed = list_installed_addons(data_root);
    let mut paths = Vec::new();
    for item in installed {
        if item.global_default
            || addon_ids
                .iter()
                .any(|id| id == &item.addon_id || id == &item.file_name)
        {
            let p = PathBuf::from(item.path);
            if !paths.contains(&p) {
                paths.push(p);
            }
        }
    }
    paths
}
