use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::Argon2;
use jjh_domain::{DomainError, ErrorCode, KernelChoice, ProfileState};

fn epoch_ms_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}
use jjh_fingerprint::FingerprintProfile;
use jjh_profile::{
    export_cookies_json, generate_csprng_bytes, load_vault_cookies, parse_cookies_json,
    read_camoufox_cookies, read_chromium_cookies_v10, save_vault_cookies, write_camoufox_cookies,
    write_chromium_cookies_v10, CookieItem, CreateProfileRequest, ProfileFilter, ProfileManager,
};
use jjh_proxy::{GeoLocationInfo, UpstreamProxyConfig};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

const BAK_MAGIC: &[u8; 8] = b"JJHBAK1\0";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotFileEntry {
    pub relative_path: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupProfileRecord {
    pub profile_id: String,
    pub name: String,
    pub group_name: String,
    pub notes: String,
    pub archived: bool,
    pub startup_urls: Vec<String>,
    pub auto_geo_align: bool,
    pub last_geo: Option<GeoLocationInfo>,
    #[serde(default)]
    pub kernel_choice: KernelChoice,
    #[serde(default)]
    pub addon_ids: Vec<String>,
    /// Stored in memory ONLY inside AES-256-GCM encrypted backup bundle; re-sealed via target machine DPAPI upon restore.
    pub proxy: Option<UpstreamProxyConfig>,
    pub fingerprint: FingerprintProfile,
    pub cookies: Vec<CookieItem>,
    pub snapshot_files: Vec<SnapshotFileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupBundle {
    pub schema_version: u32,
    pub created_at_ms: u64,
    pub profiles: Vec<BackupProfileRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupExportReport {
    pub output_path: String,
    pub exported_profiles: Vec<String>,
    pub file_bytes: usize,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupImportReport {
    pub imported_profiles: Vec<String>,
    pub skipped_profiles: Vec<String>,
    pub restored_cookies_total: usize,
}

fn derive_key(passphrase: &str, salt: &[u8]) -> Result<[u8; 32], DomainError> {
    if passphrase.len() < 4 {
        return Err(DomainError::new(
            ErrorCode::BackupAuthFailed,
            "backup passphrase must be at least 4 characters",
        ));
    }
    let mut key = [0u8; 32];
    Argon2::default()
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| {
            DomainError::new(
                ErrorCode::BackupAuthFailed,
                format!("Argon2id key derivation failed: {e}"),
            )
        })?;
    Ok(key)
}

fn collect_filtered_snapshot_files(
    user_data_dir: &Path,
) -> Result<Vec<SnapshotFileEntry>, DomainError> {
    let mut files = Vec::new();
    if !user_data_dir.is_dir() {
        return Ok(files);
    }
    fn walk(base: &Path, cur: &Path, out: &mut Vec<SnapshotFileEntry>, total_budget: &mut usize) {
        let Ok(rd) = std::fs::read_dir(cur) else {
            return;
        };
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            // Skip lock files, machine-bound Local State DPAPI key, caches, Crashpad, & Cookies (migrated cleanly via CookieItem array)
            if matches!(
                name.as_str(),
                "jjh.profile.lock"
                    | "Lock"
                    | "lockfile"
                    | "parent.lock"
                    | "SingletonLock"
                    | "SingletonCookie"
                    | "SingletonSocket"
                    | "Crashpad"
                    | "Cache"
                    | "Code Cache"
                    | "GPUCache"
                    | "ShaderCache"
                    | "GrShaderCache"
                    | "Local State"
                    | "Cookies"
                    | "Cookies-journal"
                    | "Cookies-wal"
                    | "cookies.sqlite"
                    | "cookies.sqlite-wal"
                    | "cookies.sqlite-shm"
                    | ".jjh-launch-cfg.json"
            ) {
                continue;
            }
            let p = entry.path();
            if p.is_dir() {
                walk(base, &p, out, total_budget);
            } else if p.is_file() {
                if let Ok(meta) = p.metadata() {
                    let sz = meta.len() as usize;
                    // Keep individual portable snapshot bounded safely (<= 8MB per file, <= 32MB total per profile)
                    if sz <= 8 * 1024 * 1024 && *total_budget + sz <= 32 * 1024 * 1024 {
                        if let Ok(bytes) = std::fs::read(&p) {
                            if let Ok(rel) = p.strip_prefix(base) {
                                *total_budget += bytes.len();
                                out.push(SnapshotFileEntry {
                                    relative_path: rel.to_string_lossy().replace('\\', "/"),
                                    bytes,
                                });
                            }
                        }
                    }
                }
            }
        }
    }
    let mut budget = 0usize;
    walk(user_data_dir, user_data_dir, &mut files, &mut budget);
    Ok(files)
}

/// Exports selected profiles (or all if empty) into a single AES-256-GCM + Argon2id encrypted `.jjhbak` file.
/// Re-encrypts DPAPI proxy passwords cleanly under user passphrase in memory without temporary plaintext files.
pub fn export_encrypted_backup(
    mgr: &ProfileManager,
    profile_ids: &[String],
    passphrase: &str,
    include_user_data_snapshot: bool,
    output_path: &Path,
) -> Result<BackupExportReport, DomainError> {
    let entries = if profile_ids.is_empty() {
        mgr.list_profiles(&ProfileFilter {
            include_archived: true,
            ..ProfileFilter::default()
        })?
    } else {
        let mut v = Vec::with_capacity(profile_ids.len());
        for id in profile_ids {
            v.push(mgr.get_profile(id)?);
        }
        v
    };

    let mut records = Vec::with_capacity(entries.len());
    let mut exported_profiles = Vec::with_capacity(entries.len());

    for entry in entries {
        if include_user_data_snapshot && entry.runtime_state != ProfileState::Stopped {
            return Err(DomainError::new(
                ErrorCode::ProfileLocked,
                format!(
                    "cannot snapshot user_data of running profile `{}`; stop it first or uncheck user_data snapshot",
                    entry.profile_id
                ),
            ));
        }
        let vault_dir = mgr.data_root().join("profiles").join(&entry.profile_id);
        let cookies = if entry.runtime_state == ProfileState::Stopped {
            match entry.kernel_choice {
                KernelChoice::CamoufoxV2 => {
                    if entry.user_data_dir.join("cookies.sqlite").is_file() {
                        read_camoufox_cookies(&entry.user_data_dir)
                            .ok()
                            .filter(|c| !c.is_empty())
                            .unwrap_or_else(|| load_vault_cookies(&vault_dir).unwrap_or_default())
                    } else {
                        load_vault_cookies(&vault_dir).unwrap_or_default()
                    }
                }
                KernelChoice::EdgeCompat => {
                    if entry
                        .user_data_dir
                        .join("Default")
                        .join("Network")
                        .join("Cookies")
                        .is_file()
                    {
                        read_chromium_cookies_v10(&entry.user_data_dir)
                            .ok()
                            .filter(|c| !c.is_empty())
                            .unwrap_or_else(|| load_vault_cookies(&vault_dir).unwrap_or_default())
                    } else {
                        load_vault_cookies(&vault_dir).unwrap_or_default()
                    }
                }
            }
        } else {
            load_vault_cookies(&vault_dir).unwrap_or_default()
        };

        let snapshot_files = if include_user_data_snapshot {
            collect_filtered_snapshot_files(&entry.user_data_dir)?
        } else {
            Vec::new()
        };

        exported_profiles.push(entry.profile_id.clone());
        records.push(BackupProfileRecord {
            profile_id: entry.profile_id,
            name: entry.name,
            group_name: entry.group_name,
            notes: entry.notes,
            archived: entry.archived,
            startup_urls: entry.startup_urls,
            auto_geo_align: entry.auto_geo_align,
            last_geo: entry.last_geo,
            kernel_choice: entry.kernel_choice,
            addon_ids: entry.addon_ids,
            proxy: entry.proxy,
            fingerprint: entry.fingerprint,
            cookies,
            snapshot_files,
        });
    }

    let bundle = BackupBundle {
        schema_version: 1,
        created_at_ms: epoch_ms_now(),
        profiles: records,
    };
    let payload_json = serde_json::to_vec(&bundle).map_err(|e| {
        DomainError::new(
            ErrorCode::StorageError,
            format!("serialize backup bundle: {e}"),
        )
    })?;

    let salt = generate_csprng_bytes(SALT_LEN)?;
    let nonce_bytes = generate_csprng_bytes(NONCE_LEN)?;
    let key = derive_key(passphrase, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|_| DomainError::new(ErrorCode::BackupAuthFailed, "AES key length error"))?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), payload_json.as_slice())
        .map_err(|e| {
            DomainError::new(
                ErrorCode::StorageError,
                format!("AES-256-GCM encrypt backup failed: {e}"),
            )
        })?;

    let mut out_bytes = Vec::with_capacity(8 + SALT_LEN + NONCE_LEN + ciphertext.len());
    out_bytes.extend_from_slice(BAK_MAGIC);
    out_bytes.extend_from_slice(&salt);
    out_bytes.extend_from_slice(&nonce_bytes);
    out_bytes.extend_from_slice(&ciphertext);

    if let Some(p) = output_path.parent() {
        let _ = std::fs::create_dir_all(p);
    }
    std::fs::write(output_path, &out_bytes).map_err(|e| {
        DomainError::new(
            ErrorCode::StorageError,
            format!("write backup file {}: {e}", output_path.display()),
        )
    })?;

    let sha256 = format!("{:x}", Sha256::digest(&out_bytes));
    Ok(BackupExportReport {
        output_path: output_path.to_string_lossy().into_owned(),
        exported_profiles,
        file_bytes: out_bytes.len(),
        sha256,
    })
}

/// Decrypts `.jjhbak` bytes in memory using Argon2id + AES-256-GCM without touching disk plaintext.
pub fn decrypt_backup_bytes(raw: &[u8], passphrase: &str) -> Result<BackupBundle, DomainError> {
    if raw.len() < 8 + SALT_LEN + NONCE_LEN + 16 || &raw[..8] != BAK_MAGIC {
        return Err(DomainError::new(
            ErrorCode::BackupAuthFailed,
            "invalid or corrupted .jjhbak archive header",
        ));
    }
    let salt = &raw[8..8 + SALT_LEN];
    let nonce = &raw[8 + SALT_LEN..8 + SALT_LEN + NONCE_LEN];
    let ciphertext = &raw[8 + SALT_LEN + NONCE_LEN..];

    let key = derive_key(passphrase, salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|_| DomainError::new(ErrorCode::BackupAuthFailed, "AES key init failed"))?;
    let plaintext = cipher
        .decrypt(Nonce::from_slice(nonce), ciphertext)
        .map_err(|_| {
            DomainError::new(
                ErrorCode::BackupAuthFailed,
                "备份解密失败：口令错误或文件已损坏（GCM 认证标签校验不通过）",
            )
        })?;

    serde_json::from_slice(&plaintext).map_err(|e| {
        DomainError::new(
            ErrorCode::StorageError,
            format!("decode decrypted backup JSON: {e}"),
        )
    })
}

/// Restores encrypted `.jjhbak` into `mgr`, automatically re-sealing proxy passwords & v10 Cookies under the target Windows DPAPI key!
pub fn import_encrypted_backup(
    mgr: &ProfileManager,
    backup_path: &Path,
    passphrase: &str,
    overwrite_existing: bool,
) -> Result<BackupImportReport, DomainError> {
    let raw = std::fs::read(backup_path).map_err(|e| {
        DomainError::new(
            ErrorCode::StorageError,
            format!("read backup file {}: {e}", backup_path.display()),
        )
    })?;
    let bundle = decrypt_backup_bytes(&raw, passphrase)?;

    let mut imported_profiles = Vec::new();
    let mut skipped_profiles = Vec::new();
    let mut restored_cookies_total = 0usize;

    for rec in bundle.profiles {
        let existing = mgr.get_profile(&rec.profile_id).ok();
        if let Some(ex) = existing {
            if !overwrite_existing {
                skipped_profiles.push(rec.profile_id);
                continue;
            }
            if ex.runtime_state != ProfileState::Stopped {
                return Err(DomainError::new(
                    ErrorCode::ProfileLocked,
                    format!(
                        "cannot overwrite active profile `{}`; stop it before restoring",
                        rec.profile_id
                    ),
                ));
            }
            mgr.delete_profile(&rec.profile_id)?;
        }

        // create_profile re-seals proxy.password cleanly with THIS target PC/user's Win32 DPAPI key
        let created = mgr.create_profile(CreateProfileRequest {
            profile_id: Some(rec.profile_id.clone()),
            name: rec.name.clone(),
            group_name: Some(rec.group_name.clone()),
            notes: Some(rec.notes.clone()),
            startup_urls: Some(rec.startup_urls.clone()),
            proxy: rec.proxy.clone(),
            fingerprint_seed: None,
            fingerprint_preset_idx: None,
            fingerprint: Some(rec.fingerprint.clone()),
            auto_geo_align: rec.auto_geo_align,
            kernel_choice: rec.kernel_choice,
            addon_ids: rec.addon_ids.clone(),
            ..Default::default()
        })?;
        if rec.archived {
            let _ = mgr.update_profile(
                &created.profile_id,
                jjh_profile::UpdateProfileRequest {
                    archived: Some(true),
                    ..Default::default()
                },
            );
        }
        if let Some(geo) = &rec.last_geo {
            let _ = mgr.set_last_geo(&created.profile_id, geo, None);
        }

        // Restore filtered snapshot files cleanly preventing path traversal
        for sf in &rec.snapshot_files {
            if sf.relative_path.contains("..") || Path::new(&sf.relative_path).is_absolute() {
                continue;
            }
            let target = created.user_data_dir.join(&sf.relative_path);
            if let Some(parent) = target.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::write(&target, &sf.bytes);
        }

        // Restore Cookie Vault + target profile store (Camoufox cookies.sqlite OR Chromium v10 DPAPI)
        if !rec.cookies.is_empty() {
            let vault_dir = mgr.data_root().join("profiles").join(&created.profile_id);
            save_vault_cookies(&vault_dir, &rec.cookies)?;
            let json_text = export_cookies_json(&rec.cookies)?;
            let parsed = parse_cookies_json(&json_text)?;
            let written = match rec.kernel_choice {
                KernelChoice::CamoufoxV2 => {
                    write_camoufox_cookies(&created.user_data_dir, &parsed)?
                }
                KernelChoice::EdgeCompat => {
                    write_chromium_cookies_v10(&created.user_data_dir, &parsed)?
                }
            };
            restored_cookies_total += written;
        }
        imported_profiles.push(created.profile_id);
    }

    Ok(BackupImportReport {
        imported_profiles,
        skipped_profiles,
        restored_cookies_total,
    })
}

/// Convenience helper for raw backup upload bytes (e.g. Web UI restore upload) -> validates and restores cleanly.
pub fn import_encrypted_backup_bytes(
    mgr: &ProfileManager,
    raw: &[u8],
    passphrase: &str,
    overwrite_existing: bool,
) -> Result<BackupImportReport, DomainError> {
    let tmp_dir = std::env::temp_dir().join(format!(
        "jjh_bak_import_{}_{}.jjhbak",
        std::process::id(),
        epoch_ms_now()
    ));
    let bak_path: PathBuf = tmp_dir;
    std::fs::write(&bak_path, raw)
        .map_err(|e| DomainError::new(ErrorCode::StorageError, format!("stage bak bytes: {e}")))?;
    let res = import_encrypted_backup(mgr, &bak_path, passphrase, overwrite_existing);
    let _ = std::fs::remove_file(&bak_path);
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use jjh_profile::read_chromium_cookies_v10;
    use jjh_proxy::{ProxyScheme, UpstreamProxyConfig};
    use std::time::UNIX_EPOCH;

    fn tmp_dir(tag: &str) -> PathBuf {
        let ns = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        std::env::temp_dir().join(format!("jjh_v15_bak_{tag}_{}_{}", std::process::id(), ns))
    }

    #[test]
    fn encrypted_backup_rejects_wrong_password_and_restores_cross_root() {
        let src_root = tmp_dir("src");
        let dst_root = tmp_dir("dst");
        let bak_file = src_root.join("portable_vault.jjhbak");

        let mgr1 = ProfileManager::open(&src_root).expect("src mgr");
        mgr1.create_profile(CreateProfileRequest {
            profile_id: Some("bak-p1".into()),
            name: "Cross-Machine Env".into(),
            group_name: Some("BackupGroup".into()),
            notes: Some("VIP".into()),
            startup_urls: Some(vec!["https://example.org".into()]),
            proxy: Some(UpstreamProxyConfig {
                scheme: ProxyScheme::Socks5,
                host: "198.51.100.10".into(),
                port: 1080,
                username: Some("proxy_user".into()),
                password: Some("ultra_secret_proxy_pw".into()),
                fail_closed: true,
                remote_dns: true,
                probe_url: None,
            }),
            fingerprint_seed: Some(7788),
            fingerprint_preset_idx: None,
            fingerprint: None,
            auto_geo_align: true,
            ..Default::default()
        })
        .expect("create");
        mgr1.import_cookies_text(
            "bak-p1",
            "netscape",
            ".example.org\tTRUE\t/\tFALSE\t1893456000\tsess\tauth_token_bak_999\n",
        )
        .expect("import cookies");

        let rep = export_encrypted_backup(&mgr1, &[], "StrongPass#2026", true, &bak_file)
            .expect("export bak");
        assert_eq!(rep.exported_profiles, vec!["bak-p1".to_string()]);

        // Raw encrypted .jjhbak file on disk must NEVER leak plaintext secret or cookie
        let raw_bak = std::fs::read(&bak_file).expect("read bak");
        assert!(!raw_bak
            .windows(b"ultra_secret_proxy_pw".len())
            .any(|w| w == b"ultra_secret_proxy_pw"));
        assert!(!raw_bak
            .windows(b"auth_token_bak_999".len())
            .any(|w| w == b"auth_token_bak_999"));

        let mgr2 = ProfileManager::open(&dst_root).expect("dst mgr");
        // Wrong passphrase must fail with BackupAuthFailed
        let wrong_err =
            import_encrypted_backup(&mgr2, &bak_file, "WrongPass#1234", true).unwrap_err();
        assert_eq!(wrong_err.code, ErrorCode::BackupAuthFailed);

        // Right passphrase restores proxy, password, fingerprint, and v10 DPAPI cookies cleanly into brand new root
        let imp =
            import_encrypted_backup(&mgr2, &bak_file, "StrongPass#2026", true).expect("restore");
        assert_eq!(imp.imported_profiles, vec!["bak-p1".to_string()]);
        assert_eq!(imp.restored_cookies_total, 1);

        let restored = mgr2.get_profile("bak-p1").expect("load restored");
        assert_eq!(
            restored.proxy.as_ref().and_then(|p| p.password.as_deref()),
            Some("ultra_secret_proxy_pw")
        );
        assert_eq!(restored.fingerprint.seed, 7788);
        assert!(restored.auto_geo_align);

        let restored_cookies =
            read_chromium_cookies_v10(&restored.user_data_dir).expect("read restored v10 cookies");
        assert_eq!(restored_cookies.len(), 1);
        assert_eq!(restored_cookies[0].value, "auth_token_bak_999");

        let _ = std::fs::remove_dir_all(&src_root);
        let _ = std::fs::remove_dir_all(&dst_root);
    }
}
