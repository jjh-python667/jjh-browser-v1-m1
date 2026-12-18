use crate::dpapi::{dpapi_seal_bytes, dpapi_unseal_bytes, generate_csprng_bytes};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use jjh_domain::{DomainError, ErrorCode, EvidenceClassification};
use rusqlite::{params, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const WINDOWS_TO_UNIX_EPOCH_SECS: u64 = 11_644_473_600;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CookieItem {
    pub domain: String,
    #[serde(default = "default_true")]
    pub include_subdomains: bool,
    pub path: String,
    #[serde(default)]
    pub secure: bool,
    #[serde(default)]
    pub expires_unix: u64,
    pub name: String,
    pub value: String,
    #[serde(default)]
    pub http_only: bool,
    #[serde(default)]
    pub same_site: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CookieStoreProbe {
    pub classification: EvidenceClassification,
    pub local_state_exists: bool,
    pub has_dpapi_encrypted_key: bool,
    pub has_app_bound_key: bool,
    pub dpapi_key_unprotect_ok: bool,
    pub cookies_db_exists: bool,
    pub sqlite_row_count: usize,
    pub meta_version: i64,
    pub cipher_prefixes: Vec<String>,
    pub detail: String,
}

fn base64_encode(input: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TBL[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TBL[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TBL[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TBL[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn base64_decode(input: &str) -> Result<Vec<u8>, DomainError> {
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(4) {
        return Err(DomainError::new(
            ErrorCode::StorageError,
            "invalid base64 length",
        ));
    }
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    for chunk in clean.as_chunks::<4>().0 {
        let a = val(chunk[0]).ok_or_else(|| DomainError::new(ErrorCode::StorageError, "b64"))?;
        let b = val(chunk[1]).ok_or_else(|| DomainError::new(ErrorCode::StorageError, "b64"))?;
        let c_pad = chunk[2] == b'=';
        let d_pad = chunk[3] == b'=';
        let c = if c_pad {
            0
        } else {
            val(chunk[2]).ok_or_else(|| DomainError::new(ErrorCode::StorageError, "b64"))?
        };
        let d = if d_pad {
            0
        } else {
            val(chunk[3]).ok_or_else(|| DomainError::new(ErrorCode::StorageError, "b64"))?
        };
        let triple = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((triple >> 16) & 0xff) as u8);
        if !c_pad {
            out.push(((triple >> 8) & 0xff) as u8);
        }
        if !d_pad {
            out.push((triple & 0xff) as u8);
        }
    }
    Ok(out)
}

pub fn parse_cookies_json(raw: &str) -> Result<Vec<CookieItem>, DomainError> {
    serde_json::from_str(raw).map_err(|e| {
        DomainError::new(
            ErrorCode::StorageError,
            format!("invalid Cookie JSON array: {e}"),
        )
    })
}

pub fn export_cookies_json(items: &[CookieItem]) -> Result<String, DomainError> {
    serde_json::to_string_pretty(items).map_err(|e| {
        DomainError::new(
            ErrorCode::StorageError,
            format!("serialize Cookie JSON failed: {e}"),
        )
    })
}

pub fn parse_cookies_netscape(raw: &str) -> Result<Vec<CookieItem>, DomainError> {
    let mut items = Vec::new();
    for (lineno, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 7 {
            return Err(DomainError::new(
                ErrorCode::StorageError,
                format!(
                    "invalid Netscape cookie line {}: expected 7 tab-separated columns, got {}",
                    lineno + 1,
                    cols.len()
                ),
            ));
        }
        items.push(CookieItem {
            domain: cols[0].trim().to_string(),
            include_subdomains: cols[1].trim().eq_ignore_ascii_case("TRUE"),
            path: cols[2].trim().to_string(),
            secure: cols[3].trim().eq_ignore_ascii_case("TRUE"),
            expires_unix: cols[4].trim().parse::<u64>().unwrap_or(0),
            name: cols[5].to_string(),
            value: cols[6].to_string(),
            http_only: cols[0].trim().starts_with("#HttpOnly_"),
            same_site: None,
        });
    }
    Ok(items)
}

pub fn export_cookies_netscape(items: &[CookieItem]) -> String {
    let mut out = String::from("# Netscape HTTP Cookie File\n# Generated by JJH Browser V1.5\n");
    for c in items {
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            c.domain,
            if c.include_subdomains {
                "TRUE"
            } else {
                "FALSE"
            },
            if c.path.is_empty() { "/" } else { &c.path },
            if c.secure { "TRUE" } else { "FALSE" },
            c.expires_unix,
            c.name,
            c.value,
        ));
    }
    out
}

pub fn load_vault_cookies(vault_dir: &Path) -> Result<Vec<CookieItem>, DomainError> {
    let p = vault_dir.join("cookies.json");
    if !p.is_file() {
        return Ok(Vec::new());
    }
    let raw = std::fs::read_to_string(&p).map_err(|e| {
        DomainError::new(ErrorCode::StorageError, format!("read cookies vault: {e}"))
    })?;
    parse_cookies_json(&raw)
}

pub fn save_vault_cookies(vault_dir: &Path, items: &[CookieItem]) -> Result<(), DomainError> {
    std::fs::create_dir_all(vault_dir)
        .map_err(|e| DomainError::new(ErrorCode::StorageError, format!("create vault dir: {e}")))?;
    let json = export_cookies_json(items)?;
    let p = vault_dir.join("cookies.json");
    std::fs::write(&p, json).map_err(|e| {
        DomainError::new(ErrorCode::StorageError, format!("write cookies vault: {e}"))
    })?;
    Ok(())
}

fn unix_secs_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn unix_to_chromium_micros(unix_secs: u64) -> i64 {
    if unix_secs == 0 {
        return 0;
    }
    ((unix_secs + WINDOWS_TO_UNIX_EPOCH_SECS) * 1_000_000) as i64
}

fn chromium_micros_to_unix(micros: i64) -> u64 {
    if micros <= 0 {
        return 0;
    }
    let secs = (micros as u64) / 1_000_000;
    secs.saturating_sub(WINDOWS_TO_UNIX_EPOCH_SECS)
}

fn load_or_init_dpapi_master_key(
    user_data_dir: &Path,
    create_if_missing: bool,
) -> Result<[u8; 32], DomainError> {
    let local_state_path = user_data_dir.join("Local State");
    if local_state_path.is_file() {
        let raw = std::fs::read_to_string(&local_state_path).map_err(|e| {
            DomainError::new(ErrorCode::StorageError, format!("read Local State: {e}"))
        })?;
        let mut json: serde_json::Value = serde_json::from_str(&raw).map_err(|e| {
            DomainError::new(ErrorCode::StorageError, format!("parse Local State: {e}"))
        })?;
        if let Some(osc) = json.get("os_crypt") {
            if osc.get("app_bound_encrypted_key").is_some() && osc.get("encrypted_key").is_none() {
                return Err(DomainError::new(
                    ErrorCode::CookieAppBoundUnsupported,
                    "Chromium v20 App-Bound Encryption active without DPAPI fallback key; offline cookie decryption unsupported",
                ));
            }
            if let Some(b64) = osc.get("encrypted_key").and_then(|v| v.as_str()) {
                let decoded = base64_decode(b64)?;
                let blob = decoded.strip_prefix(b"DPAPI").ok_or_else(|| {
                    DomainError::new(
                        ErrorCode::StorageError,
                        "Local State os_crypt.encrypted_key missing DPAPI prefix",
                    )
                })?;
                let plain = dpapi_unseal_bytes(blob)?;
                let key: [u8; 32] = plain.try_into().map_err(|_| {
                    DomainError::new(
                        ErrorCode::StorageError,
                        "DPAPI unprotected master key is not 32 bytes",
                    )
                })?;
                return Ok(key);
            }
        }
        if !create_if_missing {
            return Err(DomainError::new(
                ErrorCode::StorageError,
                "Local State missing os_crypt.encrypted_key",
            ));
        }
        // Local State exists without os_crypt yet; attach freshly sealed DPAPI master key
        let raw_key = generate_csprng_bytes(32)?;
        let key: [u8; 32] = raw_key
            .clone()
            .try_into()
            .expect("generate_csprng_bytes returned exact 32 bytes");
        let sealed = dpapi_seal_bytes(&raw_key)?;
        let mut dpapi_prefixed = Vec::with_capacity(5 + sealed.len());
        dpapi_prefixed.extend_from_slice(b"DPAPI");
        dpapi_prefixed.extend_from_slice(&sealed);
        let b64 = base64_encode(&dpapi_prefixed);
        if let Some(obj) = json.as_object_mut() {
            obj.insert(
                "os_crypt".into(),
                serde_json::json!({
                    "audit_enabled": true,
                    "encrypted_key": b64,
                }),
            );
        }
        std::fs::write(
            &local_state_path,
            serde_json::to_vec(&json).unwrap_or_default(),
        )
        .map_err(|e| {
            DomainError::new(ErrorCode::StorageError, format!("write Local State: {e}"))
        })?;
        return Ok(key);
    }

    if !create_if_missing {
        return Err(DomainError::new(
            ErrorCode::StorageError,
            format!(
                "Local State not initialized at {}",
                local_state_path.display()
            ),
        ));
    }

    std::fs::create_dir_all(user_data_dir).map_err(|e| {
        DomainError::new(
            ErrorCode::StorageError,
            format!("create user_data_dir for Local State: {e}"),
        )
    })?;
    let raw_key = generate_csprng_bytes(32)?;
    let key: [u8; 32] = raw_key
        .clone()
        .try_into()
        .expect("generate_csprng_bytes returned exact 32 bytes");
    let sealed = dpapi_seal_bytes(&raw_key)?;
    let mut dpapi_prefixed = Vec::with_capacity(5 + sealed.len());
    dpapi_prefixed.extend_from_slice(b"DPAPI");
    dpapi_prefixed.extend_from_slice(&sealed);
    let b64 = base64_encode(&dpapi_prefixed);
    let local_state = serde_json::json!({
        "os_crypt": {
            "audit_enabled": true,
            "encrypted_key": b64
        }
    });
    std::fs::write(
        &local_state_path,
        serde_json::to_vec(&local_state).unwrap_or_default(),
    )
    .map_err(|e| DomainError::new(ErrorCode::StorageError, format!("write Local State: {e}")))?;
    Ok(key)
}

fn decrypt_cookie_value(
    cipher: &Aes256Gcm,
    host_key: &str,
    enc: &[u8],
    plain_fallback: &str,
    meta_version: i64,
) -> Result<String, DomainError> {
    if enc.is_empty() {
        return Ok(plain_fallback.to_string());
    }
    if enc.starts_with(b"v20") {
        return Err(DomainError::new(
            ErrorCode::CookieAppBoundUnsupported,
            "Cookie row encrypted with Chromium v20 App-Bound Encryption; offline decryption unsupported without SYSTEM Elevation Service",
        ));
    }
    let rest = enc.strip_prefix(b"v10").ok_or_else(|| {
        DomainError::new(
            ErrorCode::StorageError,
            format!(
                "unsupported Cookie ciphertext prefix: {:?}",
                &enc[..enc.len().min(3)]
            ),
        )
    })?;
    if rest.len() < 12 + 16 {
        return Err(DomainError::new(
            ErrorCode::StorageError,
            "truncated v10 AES-256-GCM ciphertext",
        ));
    }
    let (nonce_bytes, ct) = rest.split_at(12);
    let nonce = Nonce::from_slice(nonce_bytes);
    let plain = cipher.decrypt(nonce, ct).map_err(|_| {
        DomainError::new(
            ErrorCode::StorageError,
            "v10 AES-256-GCM cookie decryption failed (key mismatch or corrupted tag)",
        )
    })?;

    let host_hash = Sha256::digest(host_key.as_bytes());
    let payload = if plain.len() >= 32 && (plain[..32] == host_hash[..] || meta_version >= 24) {
        &plain[32..]
    } else {
        &plain[..]
    };
    Ok(String::from_utf8_lossy(payload).into_owned())
}

fn encrypt_cookie_value(
    cipher: &Aes256Gcm,
    host_key: &str,
    value: &str,
    meta_version: i64,
) -> Result<Vec<u8>, DomainError> {
    let nonce_raw = generate_csprng_bytes(12)?;
    let nonce = Nonce::from_slice(&nonce_raw);
    let mut plaintext = Vec::with_capacity(32 + value.len());
    if meta_version >= 24 {
        let host_hash = Sha256::digest(host_key.as_bytes());
        plaintext.extend_from_slice(&host_hash);
    }
    plaintext.extend_from_slice(value.as_bytes());
    let ct = cipher.encrypt(nonce, plaintext.as_slice()).map_err(|e| {
        DomainError::new(
            ErrorCode::StorageError,
            format!("v10 AES-256-GCM encryption failed: {e}"),
        )
    })?;
    let mut out = Vec::with_capacity(3 + 12 + ct.len());
    out.extend_from_slice(b"v10");
    out.extend_from_slice(&nonce_raw);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn ensure_cookies_schema(conn: &Connection) -> Result<i64, DomainError> {
    let existing_table: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='cookies'",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);
    if existing_table == 0 {
        conn.execute_batch(
            "CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
             INSERT INTO meta VALUES('mmap_status', '-1');
             INSERT INTO meta VALUES('version', '24');
             INSERT INTO meta VALUES('last_compatible_version', '24');
             INSERT INTO meta VALUES('edge_version_number', '3');
             INSERT INTO meta VALUES('compatible_edge_version_number', '3');
             CREATE TABLE cookies(
                creation_utc INTEGER NOT NULL,
                host_key TEXT NOT NULL,
                top_frame_site_key TEXT NOT NULL,
                name TEXT NOT NULL,
                value TEXT NOT NULL,
                encrypted_value BLOB NOT NULL,
                path TEXT NOT NULL,
                expires_utc INTEGER NOT NULL,
                is_secure INTEGER NOT NULL,
                is_httponly INTEGER NOT NULL,
                last_access_utc INTEGER NOT NULL,
                has_expires INTEGER NOT NULL,
                is_persistent INTEGER NOT NULL,
                priority INTEGER NOT NULL,
                samesite INTEGER NOT NULL,
                source_scheme INTEGER NOT NULL,
                source_port INTEGER NOT NULL,
                last_update_utc INTEGER NOT NULL,
                source_type INTEGER NOT NULL,
                has_cross_site_ancestor INTEGER NOT NULL,
                is_edgelegacycookie INTEGER DEFAULT 0,
                browser_provenance INTEGER DEFAULT 0
             );
             CREATE UNIQUE INDEX cookies_unique_index ON cookies(host_key, top_frame_site_key, has_cross_site_ancestor, name, path, source_scheme, source_port);",
        )
        .map_err(|e| {
            DomainError::new(
                ErrorCode::StorageError,
                format!("init Chromium Cookies schema: {e}"),
            )
        })?;
    }
    let meta_ver: i64 = conn
        .query_row("SELECT value FROM meta WHERE key='version'", [], |r| {
            let s: String = r.get(0)?;
            Ok(s.parse::<i64>().unwrap_or(24))
        })
        .unwrap_or(24);
    Ok(meta_ver)
}

/// Reads and decrypts all real `v10` DPAPI AES-256-GCM cookies directly from stopped profile's `Default/Network/Cookies`.
pub fn read_chromium_cookies_v10(user_data_dir: &Path) -> Result<Vec<CookieItem>, DomainError> {
    let cookies_db = user_data_dir
        .join("Default")
        .join("Network")
        .join("Cookies");
    if !cookies_db.is_file() {
        return Ok(Vec::new());
    }
    let master_key = load_or_init_dpapi_master_key(user_data_dir, false)?;
    let cipher = Aes256Gcm::new_from_slice(&master_key)
        .map_err(|_| DomainError::new(ErrorCode::StorageError, "invalid AES-256 key length"))?;

    let conn = Connection::open_with_flags(
        &cookies_db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| {
        DomainError::new(
            ErrorCode::StorageError,
            format!("open Cookies sqlite for read failed: {e}"),
        )
    })?;
    let meta_ver: i64 = conn
        .query_row("SELECT value FROM meta WHERE key='version'", [], |r| {
            let s: String = r.get(0)?;
            Ok(s.parse::<i64>().unwrap_or(24))
        })
        .unwrap_or(21);

    let mut stmt = conn
        .prepare("SELECT host_key, name, value, encrypted_value, path, expires_utc, is_secure, is_httponly, samesite FROM cookies")
        .map_err(|e| DomainError::new(ErrorCode::StorageError, format!("prepare cookie read: {e}")))?;
    let rows = stmt
        .query_map([], |r| {
            let host_key: String = r.get(0)?;
            let name: String = r.get(1)?;
            let plain: String = r.get(2)?;
            let enc: Vec<u8> = r.get(3)?;
            let path: String = r.get(4)?;
            let expires_utc: i64 = r.get(5)?;
            let is_secure: i64 = r.get(6)?;
            let is_httponly: i64 = r.get(7)?;
            let samesite: i64 = r.get(8)?;
            Ok((
                host_key,
                name,
                plain,
                enc,
                path,
                expires_utc,
                is_secure,
                is_httponly,
                samesite,
            ))
        })
        .map_err(|e| DomainError::new(ErrorCode::StorageError, format!("query cookies: {e}")))?;

    let mut items = Vec::new();
    for row_res in rows {
        let (host_key, name, plain, enc, path, expires_utc, is_secure, is_httponly, samesite) =
            row_res.map_err(|e| {
                DomainError::new(ErrorCode::StorageError, format!("read cookie row: {e}"))
            })?;
        let val = decrypt_cookie_value(&cipher, &host_key, &enc, &plain, meta_ver)?;
        items.push(CookieItem {
            include_subdomains: host_key.starts_with('.'),
            domain: host_key,
            path,
            secure: is_secure != 0,
            expires_unix: chromium_micros_to_unix(expires_utc),
            name,
            value: val,
            http_only: is_httponly != 0,
            same_site: match samesite {
                0 => Some("no_restriction".into()),
                1 => Some("lax".into()),
                2 => Some("strict".into()),
                _ => None,
            },
        });
    }
    Ok(items)
}

/// Encrypts and writes cookies directly into a stopped profile's `Default/Network/Cookies` SQLite using `v10 DPAPI AES-256-GCM`.
pub fn write_chromium_cookies_v10(
    user_data_dir: &Path,
    items: &[CookieItem],
) -> Result<usize, DomainError> {
    let cookies_dir = user_data_dir.join("Default").join("Network");
    std::fs::create_dir_all(&cookies_dir).map_err(|e| {
        DomainError::new(ErrorCode::StorageError, format!("create Network dir: {e}"))
    })?;

    // Check if existing DB already has v20 rows before mutating anything!
    let cookies_db = cookies_dir.join("Cookies");
    if cookies_db.is_file() {
        let probe = probe_chromium_cookie_store(user_data_dir);
        if probe.has_app_bound_key || probe.cipher_prefixes.iter().any(|p| p == "v20") {
            return Err(DomainError::new(
                ErrorCode::CookieAppBoundUnsupported,
                "Target profile uses Chromium v20 App-Bound Encryption; refusing to corrupt store with v10 fallback",
            ));
        }
    }

    let master_key = load_or_init_dpapi_master_key(user_data_dir, true)?;
    let cipher = Aes256Gcm::new_from_slice(&master_key)
        .map_err(|_| DomainError::new(ErrorCode::StorageError, "invalid AES-256 key length"))?;

    let mut conn = Connection::open(&cookies_db).map_err(|e| {
        DomainError::new(
            ErrorCode::StorageError,
            format!("open Cookies sqlite for write failed: {e}"),
        )
    })?;
    let meta_ver = ensure_cookies_schema(&conn)?;

    let now_secs = unix_secs_now();
    let now_micros = unix_to_chromium_micros(now_secs);
    let default_exp_secs = now_secs + 30 * 86400;

    let tx = conn
        .transaction()
        .map_err(|e| DomainError::new(ErrorCode::StorageError, format!("begin cookie tx: {e}")))?;

    let mut inserted = 0usize;
    for (idx, c) in items.iter().enumerate() {
        let host = c.domain.trim();
        if host.is_empty() || c.name.trim().is_empty() {
            continue;
        }
        let path = if c.path.is_empty() {
            "/"
        } else {
            c.path.as_str()
        };
        let exp_secs = if c.expires_unix > 0 {
            c.expires_unix
        } else {
            default_exp_secs
        };
        let exp_micros = unix_to_chromium_micros(exp_secs);
        let enc_blob = encrypt_cookie_value(&cipher, host, &c.value, meta_ver)?;
        let samesite = match c.same_site.as_deref() {
            Some("no_restriction") | Some("None") => 0i64,
            Some("lax") | Some("Lax") => 1i64,
            Some("strict") | Some("Strict") => 2i64,
            _ => 1i64, // Standard Lax default for modern Chromium HTTP cookies
        };
        let source_scheme: i64 = if c.secure { 2 } else { 1 };
        let source_port: i64 = -1; // Chromium 120+ uses -1 (unspecified) for port-independent host cookies or exact port if parsed; -1 matches any port cleanly on HTTP localhost/standard ports!
        let creation = now_micros + (idx as i64);

        // Delete colliding row on same (host_key, name, path) before inserting cleanly
        let _ = tx.execute(
            "DELETE FROM cookies WHERE host_key=?1 AND name=?2 AND path=?3",
            params![host, c.name, path],
        );
        tx.execute(
            "INSERT INTO cookies (
                creation_utc, host_key, top_frame_site_key, name, value, encrypted_value,
                path, expires_utc, is_secure, is_httponly, last_access_utc, has_expires,
                is_persistent, priority, samesite, source_scheme, source_port, last_update_utc,
                source_type, has_cross_site_ancestor, is_edgelegacycookie, browser_provenance
            ) VALUES (?1,?2,'',?3,'',?4,?5,?6,?7,?8,?9,1,1,1,?10,?11,?12,?13,0,0,0,0)",
            params![
                creation,
                host,
                c.name,
                enc_blob,
                path,
                exp_micros,
                if c.secure { 1 } else { 0 },
                if c.http_only { 1 } else { 0 },
                now_micros,
                samesite,
                source_scheme,
                source_port,
                now_micros,
            ],
        )
        .map_err(|e| {
            DomainError::new(ErrorCode::StorageError, format!("insert cookie row: {e}"))
        })?;
        inserted += 1;
    }

    tx.commit()
        .map_err(|e| DomainError::new(ErrorCode::StorageError, format!("commit cookie tx: {e}")))?;
    Ok(inserted)
}

/// Probes Chromium `Local State` + `Default/Network/Cookies` SQLite on real profiles
/// to report exact encryption capabilities (DPAPI `v10` vs App-Bound `v20`) honestly.
pub fn probe_chromium_cookie_store(user_data_dir: &Path) -> CookieStoreProbe {
    let local_state_path = user_data_dir.join("Local State");
    let local_state_exists = local_state_path.is_file();
    let mut has_dpapi_encrypted_key = false;
    let mut has_app_bound_key = false;
    let mut dpapi_key_unprotect_ok = false;

    if local_state_exists {
        if let Ok(raw) = std::fs::read_to_string(&local_state_path) {
            if let Ok(json) = serde_json::from_str::<serde_json::Value>(&raw) {
                if let Some(osc) = json.get("os_crypt") {
                    has_app_bound_key = osc.get("app_bound_encrypted_key").is_some();
                    if let Some(b64) = osc.get("encrypted_key").and_then(|v| v.as_str()) {
                        has_dpapi_encrypted_key = true;
                        if let Ok(decoded) = base64_decode(b64) {
                            if let Some(dpapi_blob) = decoded.strip_prefix(b"DPAPI") {
                                dpapi_key_unprotect_ok = dpapi_unseal_bytes(dpapi_blob).is_ok();
                            }
                        }
                    }
                }
            }
        }
    }

    let cookies_db = user_data_dir
        .join("Default")
        .join("Network")
        .join("Cookies");
    let cookies_db_exists = cookies_db.is_file();
    let mut sqlite_row_count = 0usize;
    let mut cipher_prefixes: Vec<String> = Vec::new();
    let mut meta_version = 0i64;

    if cookies_db_exists {
        if let Ok(conn) = Connection::open_with_flags(
            &cookies_db,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        ) {
            meta_version = conn
                .query_row("SELECT value FROM meta WHERE key='version'", [], |r| {
                    let s: String = r.get(0)?;
                    Ok(s.parse::<i64>().unwrap_or(0))
                })
                .unwrap_or(0);
            if let Ok(mut stmt) = conn.prepare("SELECT encrypted_value, value FROM cookies") {
                if let Ok(rows) = stmt.query_map([], |r| {
                    let enc: Vec<u8> = r.get(0)?;
                    let val: String = r.get(1)?;
                    Ok((enc, val))
                }) {
                    for item in rows.flatten() {
                        sqlite_row_count += 1;
                        let tag = if item.0.len() >= 3 {
                            String::from_utf8_lossy(&item.0[..3]).into_owned()
                        } else if !item.1.is_empty() {
                            "plaintext".to_string()
                        } else {
                            "empty".to_string()
                        };
                        if !cipher_prefixes.contains(&tag) {
                            cipher_prefixes.push(tag);
                        }
                    }
                }
            }
        }
    }

    let has_v20_row = cipher_prefixes.iter().any(|p| p == "v20");
    let (classification, detail) = if has_v20_row || (has_app_bound_key && !has_dpapi_encrypted_key)
    {
        (
            EvidenceClassification::Partial,
            "Chromium App-Bound Encryption (v20) active: offline SQLite decryption/injection blocked by OS Elevation Service".to_string(),
        )
    } else if has_dpapi_encrypted_key && dpapi_key_unprotect_ok {
        (
            EvidenceClassification::Real,
            format!("Chromium v10 DPAPI AES-256-GCM 双向免登加解密就绪 (meta.version={meta_version}, rows={sqlite_row_count})"),
        )
    } else {
        (
            EvidenceClassification::Real,
            "Cookie 存储待首次初始化；导入 JSON/Netscape 时可自动初始化 v10 DPAPI 密钥与 Chromium SQLite 表结构".to_string(),
        )
    };

    CookieStoreProbe {
        classification,
        local_state_exists,
        has_dpapi_encrypted_key,
        has_app_bound_key,
        dpapi_key_unprotect_ok,
        cookies_db_exists,
        sqlite_row_count,
        meta_version,
        cipher_prefixes,
        detail,
    }
}

/// Probes Firefox/Camoufox native plaintext `cookies.sqlite` (`moz_cookies`).
pub fn probe_camoufox_cookie_store(profile_dir: &Path) -> CookieStoreProbe {
    let cookies_db = profile_dir.join("cookies.sqlite");
    let exists = cookies_db.is_file();
    let mut rows = 0usize;
    if exists {
        if let Ok(conn) = Connection::open_with_flags(
            &cookies_db,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        ) {
            rows = conn
                .query_row("SELECT COUNT(*) FROM moz_cookies", [], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap_or(0)
                .max(0) as usize;
        }
    }
    CookieStoreProbe {
        classification: EvidenceClassification::Real,
        local_state_exists: false,
        has_dpapi_encrypted_key: false,
        has_app_bound_key: false,
        dpapi_key_unprotect_ok: true,
        cookies_db_exists: exists,
        sqlite_row_count: rows,
        meta_version: 14,
        cipher_prefixes: if rows > 0 {
            vec!["firefox_sqlite".to_string()]
        } else {
            Vec::new()
        },
        detail: if exists {
            format!("Camoufox/Firefox 原生 cookies.sqlite 明文免密直通就绪 (rows={rows})")
        } else {
            "Camoufox cookies.sqlite 待首次初始化；导入 JSON/Netscape 时可自动建表写入".to_string()
        },
    }
}

/// Reads all cookies directly from a stopped Camoufox/Firefox profile's `cookies.sqlite`.
pub fn read_camoufox_cookies(profile_dir: &Path) -> Result<Vec<CookieItem>, DomainError> {
    let cookies_db = profile_dir.join("cookies.sqlite");
    if !cookies_db.is_file() {
        return Ok(Vec::new());
    }
    let conn = Connection::open_with_flags(
        &cookies_db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| DomainError::new(ErrorCode::StorageError, format!("open cookies.sqlite: {e}")))?;

    let mut stmt = conn
        .prepare("SELECT host, name, value, path, expiry, isSecure, isHttpOnly, sameSite FROM moz_cookies")
        .map_err(|e| DomainError::new(ErrorCode::StorageError, format!("prepare moz_cookies: {e}")))?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, i64>(7)?,
            ))
        })
        .map_err(|e| {
            DomainError::new(ErrorCode::StorageError, format!("query moz_cookies: {e}"))
        })?;

    let mut out = Vec::new();
    for res in rows {
        let (host, name, value, path, expiry, is_secure, is_httponly, same_site) =
            res.map_err(|e| {
                DomainError::new(
                    ErrorCode::StorageError,
                    format!("read moz_cookies row: {e}"),
                )
            })?;
        out.push(CookieItem {
            include_subdomains: host.starts_with('.'),
            domain: host,
            path,
            secure: is_secure != 0,
            expires_unix: expiry.max(0) as u64,
            name,
            value,
            http_only: is_httponly != 0,
            same_site: match same_site {
                0 => Some("no_restriction".into()),
                1 => Some("lax".into()),
                2 => Some("strict".into()),
                _ => None,
            },
        });
    }
    Ok(out)
}

/// Writes cookies directly into a stopped Camoufox/Firefox profile's `cookies.sqlite` (`moz_cookies`).
pub fn write_camoufox_cookies(
    profile_dir: &Path,
    items: &[CookieItem],
) -> Result<usize, DomainError> {
    std::fs::create_dir_all(profile_dir).map_err(|e| {
        DomainError::new(
            ErrorCode::StorageError,
            format!("create profile dir for cookies.sqlite: {e}"),
        )
    })?;
    let cookies_db = profile_dir.join("cookies.sqlite");
    let mut conn = Connection::open(&cookies_db).map_err(|e| {
        DomainError::new(ErrorCode::StorageError, format!("open cookies.sqlite: {e}"))
    })?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS moz_cookies (
            id INTEGER PRIMARY KEY,
            originAttributes TEXT NOT NULL DEFAULT '',
            name TEXT,
            value TEXT,
            host TEXT,
            path TEXT,
            expiry INTEGER,
            lastAccessed INTEGER,
            creationTime INTEGER,
            isSecure INTEGER,
            isHttpOnly INTEGER,
            inBrowserElement INTEGER DEFAULT 0,
            sameSite INTEGER DEFAULT 0,
            schemeMap INTEGER DEFAULT 0,
            isPartitionedAttributeSet INTEGER DEFAULT 0,
            CONSTRAINT moz_uniqueid UNIQUE (name, host, path, originAttributes)
        );",
    )
    .map_err(|e| DomainError::new(ErrorCode::StorageError, format!("init moz_cookies: {e}")))?;

    let now_secs = unix_secs_now();
    let now_micros = (now_secs * 1_000_000) as i64;
    let default_exp = (now_secs + 30 * 86400) as i64;
    let tx = conn.transaction().map_err(|e| {
        DomainError::new(
            ErrorCode::StorageError,
            format!("begin moz_cookies tx: {e}"),
        )
    })?;
    let mut count = 0usize;
    for (idx, c) in items.iter().enumerate() {
        let host = c.domain.trim();
        if host.is_empty() || c.name.trim().is_empty() {
            continue;
        }
        let path = if c.path.is_empty() {
            "/"
        } else {
            c.path.as_str()
        };
        let exp = if c.expires_unix > 0 {
            c.expires_unix as i64
        } else {
            default_exp
        };
        let ss = match c
            .same_site
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str()
        {
            "no_restriction" | "none" => 0,
            "lax" => 1,
            "strict" => 2,
            _ => 256,
        };
        let scheme_map = if c.secure { 2 } else { 1 };
        let ctime = now_micros + idx as i64;
        tx.execute(
            "INSERT OR REPLACE INTO moz_cookies
             (originAttributes, name, value, host, path, expiry, lastAccessed, creationTime, isSecure, isHttpOnly, inBrowserElement, sameSite, schemeMap, isPartitionedAttributeSet)
             VALUES ('', ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0, ?10, ?11, 0)",
            params![
                c.name,
                c.value,
                host,
                path,
                exp,
                ctime,
                ctime,
                i64::from(c.secure),
                i64::from(c.http_only),
                ss,
                scheme_map,
            ],
        )
        .map_err(|e| DomainError::new(ErrorCode::StorageError, format!("insert moz_cookie: {e}")))?;
        count += 1;
    }
    tx.commit().map_err(|e| {
        DomainError::new(
            ErrorCode::StorageError,
            format!("commit moz_cookies tx: {e}"),
        )
    })?;
    Ok(count)
}
