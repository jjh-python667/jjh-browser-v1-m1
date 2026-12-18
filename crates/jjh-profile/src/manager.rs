use crate::cookies::{
    export_cookies_json, export_cookies_netscape, load_vault_cookies, parse_cookies_json,
    parse_cookies_netscape, probe_camoufox_cookie_store, probe_chromium_cookie_store,
    read_camoufox_cookies, read_chromium_cookies_v10, save_vault_cookies, write_camoufox_cookies,
    write_chromium_cookies_v10, CookieItem, CookieStoreProbe,
};
use crate::dpapi::{dpapi_seal_secret, dpapi_unseal_secret};
use crate::model::{
    companion_antigravity_root, profile_vault_dir, user_data_dir_for, validate_profile_id,
    CreateProfileRequest, ProfileEntry, ProfileFilter, RecoveryReport, UpdateProfileRequest,
};
use jjh_daemon::epoch_ms_now;
use jjh_domain::{DomainError, ErrorCode, KernelChoice, ProfileState};
use jjh_fingerprint::FingerprintProfile;
use jjh_platform_win::{
    inspect_profile_locks, open_process_limited, wait_for_process_exit,
    wait_native_profile_locks_released, ExclusiveProfileLock,
};
use jjh_proxy::{GeoLocationInfo, UpstreamProxyConfig};
use rusqlite::{params, Connection};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub struct ProfileManager {
    data_root: PathBuf,
    conn: Arc<Mutex<Connection>>,
}

impl ProfileManager {
    pub fn open(data_root: &Path) -> Result<Self, DomainError> {
        let abs_root = std::path::absolute(data_root).unwrap_or_else(|_| data_root.to_path_buf());
        std::fs::create_dir_all(abs_root.join("profiles")).map_err(|e| {
            DomainError::new(
                ErrorCode::StorageError,
                format!("create profiles root failed: {e}"),
            )
        })?;
        let db_path = abs_root.join("registry.sqlite3");
        let conn = Connection::open(&db_path).map_err(|e| {
            DomainError::new(
                ErrorCode::StorageError,
                format!("open registry sqlite failed: {e}"),
            )
        })?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             CREATE TABLE IF NOT EXISTS profiles (
                profile_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                group_name TEXT NOT NULL,
                notes TEXT NOT NULL,
                archived INTEGER NOT NULL DEFAULT 0,
                startup_urls_json TEXT NOT NULL,
                proxy_json TEXT,
                fingerprint_json TEXT NOT NULL,
                user_data_dir TEXT NOT NULL,
                runtime_state TEXT NOT NULL,
                active_daemon_pid INTEGER,
                active_browser_pid INTEGER,
                active_proxy_port INTEGER,
                last_error TEXT,
                created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL,
                last_opened_ms INTEGER,
                auto_geo_align INTEGER NOT NULL DEFAULT 0,
                last_geo_json TEXT,
                kernel_choice TEXT NOT NULL DEFAULT 'edge-compat',
                addon_ids_json TEXT NOT NULL DEFAULT '[]',
                workspace_path TEXT
             );
             CREATE TABLE IF NOT EXISTS profile_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                profile_id TEXT NOT NULL,
                event TEXT NOT NULL,
                detail_json TEXT NOT NULL,
                ts_ms INTEGER NOT NULL
             );",
        )
        .map_err(|e| {
            DomainError::new(
                ErrorCode::StorageError,
                format!("init profile schema failed: {e}"),
            )
        })?;
        // Idempotent migration for existing V1.0/V1.5 registry.sqlite3 files
        let _ = conn.execute(
            "ALTER TABLE profiles ADD COLUMN auto_geo_align INTEGER NOT NULL DEFAULT 0",
            [],
        );
        let _ = conn.execute("ALTER TABLE profiles ADD COLUMN last_geo_json TEXT", []);
        let _ = conn.execute(
            "ALTER TABLE profiles ADD COLUMN kernel_choice TEXT NOT NULL DEFAULT 'edge-compat'",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE profiles ADD COLUMN addon_ids_json TEXT NOT NULL DEFAULT '[]'",
            [],
        );
        let _ = conn.execute("ALTER TABLE profiles ADD COLUMN workspace_path TEXT", []);
        Ok(Self {
            data_root: abs_root,
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn data_root(&self) -> &Path {
        &self.data_root
    }

    fn seal_proxy(proxy: Option<&UpstreamProxyConfig>) -> Result<Option<String>, DomainError> {
        let Some(p) = proxy else { return Ok(None) };
        let mut cloned = p.clone();
        if let Some(pw) = &cloned.password {
            cloned.password = Some(dpapi_seal_secret(pw)?);
        }
        serde_json::to_string(&cloned)
            .map(Some)
            .map_err(|e| DomainError::new(ErrorCode::StorageError, format!("encode proxy: {e}")))
    }

    fn unseal_proxy(raw: Option<&str>) -> Result<Option<UpstreamProxyConfig>, DomainError> {
        let Some(s) = raw else { return Ok(None) };
        if s.trim().is_empty() {
            return Ok(None);
        }
        let mut cfg: UpstreamProxyConfig = serde_json::from_str(s)
            .map_err(|e| DomainError::new(ErrorCode::StorageError, format!("decode proxy: {e}")))?;
        if let Some(pw) = &cfg.password {
            cfg.password = Some(dpapi_unseal_secret(pw)?);
        }
        Ok(Some(cfg))
    }

    fn parse_state(s: &str) -> ProfileState {
        match s {
            "Starting" => ProfileState::Starting,
            "Running" => ProfileState::Running,
            "Stopping" => ProfileState::Stopping,
            "Crashed" => ProfileState::Crashed,
            "Blocked" => ProfileState::Blocked,
            _ => ProfileState::Stopped,
        }
    }

    fn state_str(s: ProfileState) -> &'static str {
        match s {
            ProfileState::Stopped | ProfileState::Created => "Stopped",
            ProfileState::Starting => "Starting",
            ProfileState::Running => "Running",
            ProfileState::Stopping => "Stopping",
            ProfileState::Crashed => "Crashed",
            ProfileState::Blocked => "Blocked",
        }
    }

    fn row_to_entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<ProfileEntry> {
        let profile_id: String = row.get(0)?;
        let name: String = row.get(1)?;
        let group_name: String = row.get(2)?;
        let notes: String = row.get(3)?;
        let archived: i64 = row.get(4)?;
        let startup_urls_raw: String = row.get(5)?;
        let proxy_raw: Option<String> = row.get(6)?;
        let fp_raw: String = row.get(7)?;
        let udir: String = row.get(8)?;
        let st: String = row.get(9)?;
        let daemon_pid: Option<u32> = row.get::<_, Option<i64>>(10)?.map(|v| v as u32);
        let browser_pid: Option<u32> = row.get::<_, Option<i64>>(11)?.map(|v| v as u32);
        let proxy_port: Option<u16> = row.get::<_, Option<i64>>(12)?.map(|v| v as u16);
        let last_error: Option<String> = row.get(13)?;
        let created_at_ms: i64 = row.get(14)?;
        let updated_at_ms: i64 = row.get(15)?;
        let last_opened_ms: Option<i64> = row.get(16)?;
        let auto_geo_align: i64 = row.get(17)?;
        let last_geo_raw: Option<String> = row.get(18)?;
        let kernel_choice_raw: Option<String> = row.get(19).ok();
        let addon_ids_raw: Option<String> = row.get(20).ok();
        let workspace_path: Option<String> = row.get(21).ok().flatten();

        let startup_urls: Vec<String> = serde_json::from_str(&startup_urls_raw).unwrap_or_default();
        let proxy = Self::unseal_proxy(proxy_raw.as_deref()).unwrap_or(None);
        let mut fingerprint: FingerprintProfile =
            serde_json::from_str(&fp_raw).unwrap_or_else(|_| FingerprintProfile::from_seed(1));
        fingerprint.auto_geo_align = auto_geo_align != 0 || fingerprint.auto_geo_align;
        let last_geo: Option<GeoLocationInfo> = last_geo_raw
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok());
        let kernel_choice = match kernel_choice_raw.as_deref() {
            Some("camoufox-v2") => KernelChoice::CamoufoxV2,
            _ => KernelChoice::EdgeCompat,
        };
        let addon_ids: Vec<String> = addon_ids_raw
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_default();

        Ok(ProfileEntry {
            profile_id,
            name,
            group_name,
            notes,
            archived: archived != 0,
            startup_urls,
            proxy,
            fingerprint,
            user_data_dir: PathBuf::from(udir),
            runtime_state: Self::parse_state(&st),
            active_daemon_pid: daemon_pid,
            active_browser_pid: browser_pid,
            active_proxy_port: proxy_port,
            last_error,
            created_at_ms: created_at_ms as u64,
            updated_at_ms: updated_at_ms as u64,
            last_opened_ms: last_opened_ms.map(|v| v as u64),
            auto_geo_align: auto_geo_align != 0,
            last_geo,
            kernel_choice,
            addon_ids,
            workspace_path,
        })
    }

    pub fn record_event(
        &self,
        profile_id: &str,
        event: &str,
        detail: &serde_json::Value,
    ) -> Result<(), DomainError> {
        let conn = self.conn.lock().expect("profile db lock");
        conn.execute(
            "INSERT INTO profile_events (profile_id, event, detail_json, ts_ms) VALUES (?1, ?2, ?3, ?4)",
            params![profile_id, event, detail.to_string(), epoch_ms_now() as i64],
        )
        .map_err(|e| DomainError::new(ErrorCode::StorageError, format!("insert event: {e}")))?;
        Ok(())
    }

    /// Startup self-healing: reconciles any stale Starting/Running/Stopping records against actual OS PIDs & exclusive locks.
    pub fn reconcile_startup_state(&self) -> Result<RecoveryReport, DomainError> {
        let all = self.list_profiles(&ProfileFilter {
            include_archived: true,
            ..ProfileFilter::default()
        })?;
        let mut stale_running_cleared = Vec::new();
        let mut stale_locks_drained = Vec::new();
        let now = epoch_ms_now() as i64;

        for p in &all {
            let needs_check = matches!(
                p.runtime_state,
                ProfileState::Running | ProfileState::Starting | ProfileState::Stopping
            ) || p.active_daemon_pid.is_some();
            if !needs_check {
                continue;
            }

            let pid_alive = p.active_daemon_pid.is_some_and(|pid| {
                open_process_limited(pid, true)
                    .ok()
                    .is_some_and(|h| !wait_for_process_exit(&h, 0).unwrap_or(true))
            });
            let locks = inspect_profile_locks(&p.user_data_dir);
            if !pid_alive && !locks.jjh_lock_held {
                let _ = wait_native_profile_locks_released(&p.user_data_dir, 1000);
                let locks_after = inspect_profile_locks(&p.user_data_dir);
                if locks_after.chromium_native_lock_files.is_empty() {
                    stale_locks_drained.push(p.profile_id.clone());
                }
                {
                    let conn = self.conn.lock().expect("profile db lock");
                    let _ = conn.execute(
                        "UPDATE profiles SET runtime_state='Stopped', active_daemon_pid=NULL, active_browser_pid=NULL, active_proxy_port=NULL, last_error='recovered_after_unexpected_exit', updated_at_ms=?1 WHERE profile_id=?2",
                        params![now, p.profile_id],
                    );
                }
                let _ = self.record_event(
                    &p.profile_id,
                    "startup_self_healing_recovered",
                    &serde_json::json!({
                        "previous_state": Self::state_str(p.runtime_state),
                        "stale_daemon_pid": p.active_daemon_pid,
                    }),
                );
                stale_running_cleared.push(p.profile_id.clone());
            }
        }

        Ok(RecoveryReport {
            scanned_profiles: all.len(),
            stale_running_cleared,
            stale_locks_drained,
        })
    }

    pub fn create_profile(&self, req: CreateProfileRequest) -> Result<ProfileEntry, DomainError> {
        let now = epoch_ms_now();
        let id = req.profile_id.unwrap_or_else(|| format!("prof-{now}"));
        validate_profile_id(&id)?;
        if req.name.trim().is_empty() {
            return Err(DomainError::new(
                ErrorCode::InvalidTransition,
                "profile name cannot be empty",
            ));
        }

        let mut fp = req.fingerprint.unwrap_or_else(|| {
            let seed = req.fingerprint_seed.unwrap_or(now);
            FingerprintProfile::from_seed_and_preset(seed, req.fingerprint_preset_idx)
        });
        let auto_geo = req.auto_geo_align || fp.auto_geo_align;
        fp.auto_geo_align = auto_geo;
        let udir = user_data_dir_for(&self.data_root, &id);
        std::fs::create_dir_all(&udir).map_err(|e| {
            DomainError::new(
                ErrorCode::StorageError,
                format!("create user_data_dir: {e}"),
            )
        })?;

        let entry = ProfileEntry {
            profile_id: id.clone(),
            name: req.name.trim().to_string(),
            group_name: req
                .group_name
                .unwrap_or_else(|| "默认分组".to_string())
                .trim()
                .to_string(),
            notes: req.notes.unwrap_or_default(),
            archived: false,
            startup_urls: req
                .startup_urls
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| vec!["about:blank".to_string()]),
            proxy: req.proxy,
            fingerprint: fp,
            user_data_dir: udir,
            runtime_state: ProfileState::Stopped,
            active_daemon_pid: None,
            active_browser_pid: None,
            active_proxy_port: None,
            last_error: None,
            created_at_ms: now,
            updated_at_ms: now,
            last_opened_ms: None,
            auto_geo_align: auto_geo,
            last_geo: None,
            kernel_choice: req.kernel_choice,
            addon_ids: req.addon_ids,
            workspace_path: req
                .workspace_path
                .map(|w| w.trim().to_string())
                .filter(|w| !w.is_empty()),
        };

        let proxy_json = Self::seal_proxy(entry.proxy.as_ref())?;
        let urls_json = serde_json::to_string(&entry.startup_urls).unwrap_or_default();
        let fp_json = serde_json::to_string(&entry.fingerprint).unwrap_or_default();
        let addons_json = serde_json::to_string(&entry.addon_ids).unwrap_or_else(|_| "[]".into());
        let conn = self.conn.lock().expect("profile db lock");
        conn.execute(
            "INSERT INTO profiles (profile_id, name, group_name, notes, archived, startup_urls_json, proxy_json, fingerprint_json, user_data_dir, runtime_state, active_daemon_pid, active_browser_pid, active_proxy_port, last_error, created_at_ms, updated_at_ms, last_opened_ms, auto_geo_align, last_geo_json, kernel_choice, addon_ids_json, workspace_path)
             VALUES (?1,?2,?3,?4,0,?5,?6,?7,?8,'Stopped',NULL,NULL,NULL,NULL,?9,?10,NULL,?11,NULL,?12,?13,?14)",
            params![
                entry.profile_id,
                entry.name,
                entry.group_name,
                entry.notes,
                urls_json,
                proxy_json,
                fp_json,
                entry.user_data_dir.to_string_lossy().into_owned(),
                entry.created_at_ms as i64,
                entry.updated_at_ms as i64,
                if entry.auto_geo_align { 1 } else { 0 },
                entry.kernel_choice.as_str(),
                addons_json,
                entry.workspace_path,
            ],
        )
        .map_err(|e| DomainError::new(ErrorCode::StorageError, format!("insert profile: {e}")))?;
        drop(conn);
        let _ = self.record_event(
            &id,
            "profile_created",
            &serde_json::json!({"name": entry.name, "kernel_choice": entry.kernel_choice}),
        );
        Ok(entry)
    }

    pub fn get_profile(&self, profile_id: &str) -> Result<ProfileEntry, DomainError> {
        let conn = self.conn.lock().expect("profile db lock");
        conn.query_row(
            "SELECT profile_id, name, group_name, notes, archived, startup_urls_json, proxy_json, fingerprint_json, user_data_dir, runtime_state, active_daemon_pid, active_browser_pid, active_proxy_port, last_error, created_at_ms, updated_at_ms, last_opened_ms, auto_geo_align, last_geo_json, kernel_choice, addon_ids_json, workspace_path FROM profiles WHERE profile_id=?1",
            params![profile_id],
            Self::row_to_entry,
        )
        .map_err(|e| {
            DomainError::new(
                ErrorCode::StorageError,
                format!("profile `{profile_id}` not found: {e}"),
            )
        })
    }

    pub fn list_profiles(&self, filter: &ProfileFilter) -> Result<Vec<ProfileEntry>, DomainError> {
        let conn = self.conn.lock().expect("profile db lock");
        let mut stmt = conn
            .prepare(
                "SELECT profile_id, name, group_name, notes, archived, startup_urls_json, proxy_json, fingerprint_json, user_data_dir, runtime_state, active_daemon_pid, active_browser_pid, active_proxy_port, last_error, created_at_ms, updated_at_ms, last_opened_ms, auto_geo_align, last_geo_json, kernel_choice, addon_ids_json, workspace_path FROM profiles ORDER BY created_at_ms DESC, profile_id ASC",
            )
            .map_err(|e| DomainError::new(ErrorCode::StorageError, format!("prepare list: {e}")))?;
        let rows = stmt
            .query_map([], Self::row_to_entry)
            .map_err(|e| DomainError::new(ErrorCode::StorageError, format!("query list: {e}")))?;

        let q = filter
            .query
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let grp = filter
            .group_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "全部");

        let mut out = Vec::new();
        for item in rows {
            let p = item.map_err(|e| {
                DomainError::new(ErrorCode::StorageError, format!("read profile row: {e}"))
            })?;
            if !filter.include_archived && p.archived {
                continue;
            }
            if let Some(g) = grp {
                if p.group_name != g {
                    continue;
                }
            }
            if let Some(ref query) = q {
                let matches = p.name.to_ascii_lowercase().contains(query)
                    || p.profile_id.to_ascii_lowercase().contains(query)
                    || p.group_name.to_ascii_lowercase().contains(query)
                    || p.notes.to_ascii_lowercase().contains(query);
                if !matches {
                    continue;
                }
            }
            out.push(p);
        }
        Ok(out)
    }

    pub fn update_profile(
        &self,
        profile_id: &str,
        req: UpdateProfileRequest,
    ) -> Result<ProfileEntry, DomainError> {
        let mut cur = self.get_profile(profile_id)?;
        let is_active = cur.runtime_state != ProfileState::Stopped;
        if is_active && req.archived == Some(true) {
            return Err(DomainError::new(
                ErrorCode::ProfileLocked,
                "cannot archive an active/running profile",
            ));
        }
        if let Some(n) = req.name {
            if n.trim().is_empty() {
                return Err(DomainError::new(
                    ErrorCode::InvalidTransition,
                    "name cannot be empty",
                ));
            }
            cur.name = n.trim().to_string();
        }
        if let Some(g) = req.group_name {
            cur.group_name = g.trim().to_string();
        }
        if let Some(notes) = req.notes {
            cur.notes = notes;
        }
        if let Some(urls) = req.startup_urls {
            cur.startup_urls = urls;
        }
        if let Some(p) = req.proxy {
            cur.proxy = p;
        }
        if let Some(fp) = req.fingerprint {
            cur.fingerprint = fp;
        }
        if let Some(arch) = req.archived {
            cur.archived = arch;
        }
        if let Some(ag) = req.auto_geo_align {
            cur.auto_geo_align = ag;
            cur.fingerprint.auto_geo_align = ag;
        }
        if let Some(kc) = req.kernel_choice {
            cur.kernel_choice = kc;
        }
        if let Some(addons) = req.addon_ids {
            cur.addon_ids = addons;
        }
        if let Some(ws) = req.workspace_path {
            cur.workspace_path = ws.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        }
        cur.updated_at_ms = epoch_ms_now();

        let proxy_json = Self::seal_proxy(cur.proxy.as_ref())?;
        let urls_json = serde_json::to_string(&cur.startup_urls).unwrap_or_default();
        let fp_json = serde_json::to_string(&cur.fingerprint).unwrap_or_default();
        let addons_json = serde_json::to_string(&cur.addon_ids).unwrap_or_else(|_| "[]".into());
        let conn = self.conn.lock().expect("profile db lock");
        conn.execute(
            "UPDATE profiles SET name=?1, group_name=?2, notes=?3, archived=?4, startup_urls_json=?5, proxy_json=?6, fingerprint_json=?7, updated_at_ms=?8, auto_geo_align=?9, kernel_choice=?10, addon_ids_json=?11, workspace_path=?12 WHERE profile_id=?13",
            params![
                cur.name,
                cur.group_name,
                cur.notes,
                if cur.archived { 1 } else { 0 },
                urls_json,
                proxy_json,
                fp_json,
                cur.updated_at_ms as i64,
                if cur.auto_geo_align { 1 } else { 0 },
                cur.kernel_choice.as_str(),
                addons_json,
                cur.workspace_path,
                profile_id,
            ],
        )
        .map_err(|e| DomainError::new(ErrorCode::StorageError, format!("update profile: {e}")))?;
        Ok(cur)
    }

    pub fn set_last_geo(
        &self,
        profile_id: &str,
        geo: &GeoLocationInfo,
        aligned_fp: Option<&FingerprintProfile>,
    ) -> Result<(), DomainError> {
        let geo_json = serde_json::to_string(geo).unwrap_or_default();
        let fp_json = aligned_fp.map(|fp| serde_json::to_string(fp).unwrap_or_default());
        let now = epoch_ms_now() as i64;
        let conn = self.conn.lock().expect("profile db lock");
        conn.execute(
            "UPDATE profiles SET last_geo_json=?1, fingerprint_json=COALESCE(?2, fingerprint_json), updated_at_ms=?3 WHERE profile_id=?4",
            params![geo_json, fp_json, now, profile_id],
        )
        .map_err(|e| DomainError::new(ErrorCode::StorageError, format!("set last_geo: {e}")))?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn set_runtime_state(
        &self,
        profile_id: &str,
        state: ProfileState,
        daemon_pid: Option<u32>,
        browser_pid: Option<u32>,
        proxy_port: Option<u16>,
        last_error: Option<String>,
        touch_opened: bool,
    ) -> Result<(), DomainError> {
        let now = epoch_ms_now() as i64;
        let conn = self.conn.lock().expect("profile db lock");
        conn.execute(
            "UPDATE profiles SET runtime_state=?1, active_daemon_pid=?2, active_browser_pid=?3, active_proxy_port=?4, last_error=?5, updated_at_ms=?6, last_opened_ms=COALESCE(?7, last_opened_ms) WHERE profile_id=?8",
            params![
                Self::state_str(state),
                daemon_pid.map(|v| v as i64),
                browser_pid.map(|v| v as i64),
                proxy_port.map(|v| v as i64),
                last_error,
                now,
                touch_opened.then_some(now),
                profile_id,
            ],
        )
        .map_err(|e| DomainError::new(ErrorCode::StorageError, format!("set runtime state: {e}")))?;
        Ok(())
    }

    /// Clones a stopped profile to a brand new isolated directory, optionally resetting its deterministic fingerprint Seed.
    pub fn clone_profile(
        &self,
        source_id: &str,
        new_id: Option<String>,
        new_name: String,
        reset_seed: Option<u64>,
        copy_user_data: bool,
    ) -> Result<ProfileEntry, DomainError> {
        let src = self.get_profile(source_id)?;
        let locks = inspect_profile_locks(&src.user_data_dir);
        if src.runtime_state != ProfileState::Stopped || locks.jjh_lock_held {
            return Err(DomainError::new(
                ErrorCode::ProfileLocked,
                "cannot clone a running or locked profile",
            ));
        }

        let fp = match reset_seed {
            Some(seed) => FingerprintProfile::from_seed(seed),
            None => src.fingerprint.clone(),
        };
        let created = self.create_profile(CreateProfileRequest {
            profile_id: new_id,
            name: new_name,
            group_name: Some(src.group_name.clone()),
            notes: Some(src.notes.clone()),
            startup_urls: Some(src.startup_urls.clone()),
            proxy: src.proxy.clone(),
            fingerprint_seed: None,
            fingerprint_preset_idx: None,
            fingerprint: Some(fp),
            auto_geo_align: src.auto_geo_align,
            kernel_choice: src.kernel_choice,
            addon_ids: src.addon_ids.clone(),
            workspace_path: src.workspace_path.clone(),
        })?;

        if copy_user_data && src.user_data_dir.is_dir() {
            copy_dir_excluding_locks(&src.user_data_dir, &created.user_data_dir)?;
        }
        let src_vault = profile_vault_dir(&self.data_root, source_id);
        let dst_vault = profile_vault_dir(&self.data_root, &created.profile_id);
        if let Ok(cookies) = load_vault_cookies(&src_vault) {
            if !cookies.is_empty() {
                let _ = save_vault_cookies(&dst_vault, &cookies);
            }
        }
        let _ = self.record_event(
            &created.profile_id,
            "profile_cloned",
            &serde_json::json!({"source_id": source_id, "reset_seed": reset_seed}),
        );
        Ok(created)
    }

    /// Safe-delete guard: strictly refuses deleting any profile currently running or holding filesystem locks.
    pub fn delete_profile(&self, profile_id: &str) -> Result<(), DomainError> {
        let cur = self.get_profile(profile_id)?;
        if cur.runtime_state != ProfileState::Stopped {
            return Err(DomainError::new(
                ErrorCode::ProfileLocked,
                format!(
                    "refusing to delete active profile `{profile_id}` (state={:?})",
                    cur.runtime_state
                ),
            ));
        }
        if cur.user_data_dir.exists() {
            let _ = wait_native_profile_locks_released(&cur.user_data_dir, 2500);
        }
        let locks = inspect_profile_locks(&cur.user_data_dir);
        if locks.jjh_lock_held || locks.chromium_native_active_lock {
            return Err(DomainError::new(
                ErrorCode::ProfileLocked,
                format!("profile `{profile_id}` holds active lock(s) on disk"),
            ));
        }
        if cur.user_data_dir.exists() {
            // Confirm exclusive lock can be acquired cleanly right before removing
            let lock = ExclusiveProfileLock::acquire(&cur.user_data_dir)?;
            drop(lock);
        }
        let comp_dir = companion_antigravity_root(&self.data_root, profile_id);
        if comp_dir.exists() {
            let lock = ExclusiveProfileLock::acquire_named(&comp_dir, "jjh.antigravity.lock")?;
            drop(lock);
        }

        let vault = profile_vault_dir(&self.data_root, profile_id);
        if vault.exists() {
            std::fs::remove_dir_all(&vault).map_err(|e| {
                DomainError::new(
                    ErrorCode::ProfileLockNotReleased,
                    format!("cannot remove profile directory cleanly: {e}"),
                )
            })?;
        }
        let conn = self.conn.lock().expect("profile db lock");
        conn.execute(
            "DELETE FROM profiles WHERE profile_id=?1",
            params![profile_id],
        )
        .map_err(|e| DomainError::new(ErrorCode::StorageError, format!("delete profile: {e}")))?;
        Ok(())
    }

    fn probe_entry_cookies(entry: &ProfileEntry) -> CookieStoreProbe {
        match entry.kernel_choice {
            KernelChoice::CamoufoxV2 => probe_camoufox_cookie_store(&entry.user_data_dir),
            KernelChoice::EdgeCompat => probe_chromium_cookie_store(&entry.user_data_dir),
        }
    }

    pub fn import_cookies_text(
        &self,
        profile_id: &str,
        format: &str,
        payload: &str,
    ) -> Result<(usize, CookieStoreProbe), DomainError> {
        let entry = self.get_profile(profile_id)?;
        if entry.runtime_state != ProfileState::Stopped {
            return Err(DomainError::new(
                ErrorCode::ProfileLocked,
                format!("profile `{profile_id}` must be stopped before importing Cookies directly into store"),
            ));
        }
        let items = match format.to_ascii_lowercase().as_str() {
            "netscape" | "txt" => parse_cookies_netscape(payload)?,
            _ => parse_cookies_json(payload)?,
        };
        let lock = ExclusiveProfileLock::acquire(&entry.user_data_dir)?;
        let written_sqlite = match entry.kernel_choice {
            KernelChoice::CamoufoxV2 => write_camoufox_cookies(&entry.user_data_dir, &items)?,
            KernelChoice::EdgeCompat => write_chromium_cookies_v10(&entry.user_data_dir, &items)?,
        };
        let vault = profile_vault_dir(&self.data_root, profile_id);
        save_vault_cookies(&vault, &items)?;
        drop(lock);
        let probe = Self::probe_entry_cookies(&entry);
        let _ = self.record_event(
            profile_id,
            "cookies_imported",
            &serde_json::json!({
                "kernel_choice": entry.kernel_choice,
                "format": format,
                "count": items.len(),
                "sqlite_written": written_sqlite,
                "store_probe": probe.detail,
            }),
        );
        Ok((written_sqlite, probe))
    }

    pub fn export_cookies_text(
        &self,
        profile_id: &str,
        format: &str,
    ) -> Result<(Vec<CookieItem>, String, CookieStoreProbe), DomainError> {
        let entry = self.get_profile(profile_id)?;
        let vault = profile_vault_dir(&self.data_root, profile_id);
        let cookies_db = match entry.kernel_choice {
            KernelChoice::CamoufoxV2 => entry.user_data_dir.join("cookies.sqlite"),
            KernelChoice::EdgeCompat => entry
                .user_data_dir
                .join("Default")
                .join("Network")
                .join("Cookies"),
        };
        let items = if entry.runtime_state == ProfileState::Stopped && cookies_db.is_file() {
            let lock = ExclusiveProfileLock::acquire(&entry.user_data_dir)?;
            let live_res = match entry.kernel_choice {
                KernelChoice::CamoufoxV2 => read_camoufox_cookies(&entry.user_data_dir),
                KernelChoice::EdgeCompat => read_chromium_cookies_v10(&entry.user_data_dir),
            };
            drop(lock);
            match live_res {
                Ok(live) if !live.is_empty() => {
                    let _ = save_vault_cookies(&vault, &live);
                    live
                }
                Ok(_) => load_vault_cookies(&vault)?,
                Err(e) => return Err(e),
            }
        } else {
            load_vault_cookies(&vault)?
        };
        let text = match format.to_ascii_lowercase().as_str() {
            "netscape" | "txt" => export_cookies_netscape(&items),
            _ => export_cookies_json(&items)?,
        };
        let probe = Self::probe_entry_cookies(&entry);
        Ok((items, text, probe))
    }

    pub fn probe_cookies(&self, profile_id: &str) -> Result<CookieStoreProbe, DomainError> {
        let entry = self.get_profile(profile_id)?;
        Ok(Self::probe_entry_cookies(&entry))
    }
}

fn copy_dir_excluding_locks(src: &Path, dst: &Path) -> Result<(), DomainError> {
    std::fs::create_dir_all(dst).map_err(|e| {
        DomainError::new(ErrorCode::StorageError, format!("mkdir during clone: {e}"))
    })?;
    for entry in std::fs::read_dir(src)
        .map_err(|e| DomainError::new(ErrorCode::StorageError, format!("readdir clone: {e}")))?
    {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        let name = entry.file_name().to_string_lossy().into_owned();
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
                | ".jjh-launch-cfg.json"
        ) {
            continue;
        }
        let s_path = entry.path();
        let d_path = dst.join(&name);
        if s_path.is_dir() {
            copy_dir_excluding_locks(&s_path, &d_path)?;
        } else if s_path.is_file() {
            let _ = std::fs::copy(&s_path, &d_path);
        }
    }
    Ok(())
}
