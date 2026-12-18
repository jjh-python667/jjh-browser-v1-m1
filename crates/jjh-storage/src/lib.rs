use jjh_domain::{DomainError, ErrorCode, ProfileRecord};
use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub struct Storage {
    conn: Connection,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

impl Storage {
    pub fn open(db_path: &Path) -> Result<Self, DomainError> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                DomainError::new(
                    ErrorCode::StorageError,
                    format!("create db dir failed {}: {e}", parent.display()),
                )
            })?;
        }
        let conn = Connection::open(db_path).map_err(|e| {
            DomainError::new(
                ErrorCode::StorageError,
                format!("sqlite open failed {}: {e}", db_path.display()),
            )
        })?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             PRAGMA busy_timeout=5000;
             CREATE TABLE IF NOT EXISTS profiles (
                 profile_id TEXT PRIMARY KEY,
                 name TEXT NOT NULL,
                 user_data_dir TEXT NOT NULL,
                 state TEXT NOT NULL,
                 process_state TEXT NOT NULL,
                 browser_kind TEXT,
                 binary_path TEXT,
                 binary_sha256 TEXT,
                 browser_pid INTEGER,
                 browser_creation_time_100ns INTEGER,
                 updated_at_ms INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS profile_audit (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 profile_id TEXT NOT NULL,
                 event_type TEXT NOT NULL,
                 detail_json TEXT NOT NULL,
                 record_sha256 TEXT NOT NULL,
                 created_at_ms INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS config_integrity (
                 config_key TEXT PRIMARY KEY,
                 sha256 TEXT NOT NULL,
                 updated_at_ms INTEGER NOT NULL
             );",
        )
        .map_err(|e| {
            DomainError::new(ErrorCode::StorageError, format!("schema init failed: {e}"))
        })?;

        Ok(Self { conn })
    }

    pub fn open_in_memory() -> Result<Self, DomainError> {
        Self::open(Path::new(":memory:"))
    }

    pub fn upsert_profile(&self, rec: &ProfileRecord) -> Result<(), DomainError> {
        let state_s = serde_json::to_string(&rec.state)
            .map_err(|e| DomainError::new(ErrorCode::StorageError, e.to_string()))?;
        let proc_s = serde_json::to_string(&rec.process_state)
            .map_err(|e| DomainError::new(ErrorCode::StorageError, e.to_string()))?;
        let (bkind, bpath, bsha) = match &rec.kernel {
            Some(k) => (
                Some(format!("{:?}", k.browser_kind)),
                Some(k.binary_path.clone()),
                Some(k.sha256.clone()),
            ),
            None => (None, None, None),
        };
        let ctime_i64 = rec.browser_creation_time_100ns.map(|v| v as i64);
        self.conn
            .execute(
                "INSERT INTO profiles (
                    profile_id, name, user_data_dir, state, process_state,
                    browser_kind, binary_path, binary_sha256,
                    browser_pid, browser_creation_time_100ns, updated_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                 ON CONFLICT(profile_id) DO UPDATE SET
                    name=excluded.name,
                    user_data_dir=excluded.user_data_dir,
                    state=excluded.state,
                    process_state=excluded.process_state,
                    browser_kind=excluded.browser_kind,
                    binary_path=excluded.binary_path,
                    binary_sha256=excluded.binary_sha256,
                    browser_pid=excluded.browser_pid,
                    browser_creation_time_100ns=excluded.browser_creation_time_100ns,
                    updated_at_ms=excluded.updated_at_ms",
                params![
                    rec.profile_id,
                    rec.name,
                    rec.user_data_dir,
                    state_s,
                    proc_s,
                    bkind,
                    bpath,
                    bsha,
                    rec.browser_pid.map(|p| p as i64),
                    ctime_i64,
                    rec.updated_at_epoch_ms as i64,
                ],
            )
            .map_err(|e| {
                DomainError::new(
                    ErrorCode::StorageError,
                    format!("upsert profile failed: {e}"),
                )
            })?;
        Ok(())
    }

    pub fn record_audit(
        &self,
        profile_id: &str,
        event_type: &str,
        detail: &serde_json::Value,
    ) -> Result<(), DomainError> {
        let json = serde_json::to_string(detail)
            .map_err(|e| DomainError::new(ErrorCode::StorageError, e.to_string()))?;
        let digest = sha256_hex(format!("{profile_id}|{event_type}|{json}").as_bytes());
        self.conn
            .execute(
                "INSERT INTO profile_audit (profile_id, event_type, detail_json, record_sha256, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![profile_id, event_type, json, digest, now_ms() as i64],
            )
            .map_err(|e| DomainError::new(ErrorCode::StorageError, format!("insert audit failed: {e}")))?;
        Ok(())
    }

    pub fn record_config_integrity(
        &self,
        config_key: &str,
        raw_bytes: &[u8],
    ) -> Result<String, DomainError> {
        let digest = sha256_hex(raw_bytes);
        self.conn
            .execute(
                "INSERT INTO config_integrity (config_key, sha256, updated_at_ms)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(config_key) DO UPDATE SET sha256=excluded.sha256, updated_at_ms=excluded.updated_at_ms",
                params![config_key, digest, now_ms() as i64],
            )
            .map_err(|e| DomainError::new(ErrorCode::StorageError, format!("config integrity failed: {e}")))?;
        Ok(digest)
    }

    pub fn count_audit_events(&self, profile_id: &str) -> Result<usize, DomainError> {
        let count: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM profile_audit WHERE profile_id=?1",
                params![profile_id],
                |r| r.get(0),
            )
            .map_err(|e| DomainError::new(ErrorCode::StorageError, e.to_string()))?;
        Ok(count as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jjh_domain::{ProcessState, ProfileState};

    #[test]
    fn sqlite_persists_profile_audit_and_config_sha() {
        let store = Storage::open_in_memory().expect("in-memory db");
        let rec = ProfileRecord {
            profile_id: "prof-test-1".into(),
            name: "M1 Test".into(),
            user_data_dir: r"D:\temp\p1".into(),
            state: ProfileState::Created,
            process_state: ProcessState::Unknown,
            browser_pid: None,
            browser_creation_time_100ns: None,
            kernel: None,
            updated_at_epoch_ms: 1000,
        };
        store.upsert_profile(&rec).expect("upsert");
        store
            .record_audit("prof-test-1", "created", &serde_json::json!({"ok": true}))
            .expect("audit");
        let digest = store
            .record_config_integrity("prefs", b"{\"ok\":true}")
            .expect("integrity");
        assert_eq!(digest.len(), 64);
        assert_eq!(store.count_audit_events("prof-test-1").expect("count"), 1);
    }
}
