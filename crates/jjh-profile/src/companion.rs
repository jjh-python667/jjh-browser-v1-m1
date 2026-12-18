use crate::model::companion_antigravity_root;
use crate::ProfileManager;
use jjh_daemon::epoch_ms_now;
use jjh_domain::{DomainError, ErrorCode};
use jjh_kernel::{
    inspect_antigravity, validate_and_build_antigravity_launch, AntigravityLaunchSpec,
    AntigravityTrustMode, INHERITED_ANTIGRAVITY_ENV_STRIP,
};
use jjh_platform_win::{
    enum_top_level_windows_for_pids, open_process_limited, select_wm_close_targets,
    send_wm_close_to_windows, spawn_suspended_with_env_and_removals, wait_for_process_exit,
    BoundChild, ExclusiveProfileLock, JobObject,
};
use jjh_proxy::{
    preflight_proxy, HeaderRewriteRules, ProxyBridge, ProxyScheme, UpstreamProxyConfig,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyOwnerRole {
    Browser,
    Antigravity,
}

pub struct SharedProfileProxy {
    pub port: u16,
    pub upstream_summary: String,
    pub bridge: ProxyBridge,
    pub browser_active: bool,
    pub antigravity_active: bool,
}

#[derive(Clone, Default)]
pub struct SharedProxyCoordinator {
    inner: Arc<Mutex<HashMap<String, SharedProfileProxy>>>,
}

impl SharedProxyCoordinator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Acquires (or reuses) a single loopback M2 ProxyBridge for `profile_id`.
    /// Runs `preflight_proxy` fail-closed BEFORE spawning any child when starting fresh.
    pub fn acquire(
        &self,
        profile_id: &str,
        role: ProxyOwnerRole,
        proxy_opt: Option<&UpstreamProxyConfig>,
        header_rules: HeaderRewriteRules,
    ) -> Result<(Option<u16>, Option<String>), DomainError> {
        let mut map = self.inner.lock().expect("shared proxy lock");
        if let Some(existing) = map.get_mut(profile_id) {
            match role {
                ProxyOwnerRole::Browser => existing.browser_active = true,
                ProxyOwnerRole::Antigravity => existing.antigravity_active = true,
            }
            return Ok((Some(existing.port), Some(existing.upstream_summary.clone())));
        }

        let Some(upstream) = proxy_opt else {
            return Ok((None, None));
        };
        if upstream.scheme == ProxyScheme::Direct {
            return Ok((None, Some("DIRECT".to_string())));
        }

        // Fail-Closed preflight before starting bridge or process
        if let Err(e) = preflight_proxy(upstream, 5000) {
            if upstream.fail_closed {
                return Err(DomainError::new(
                    ErrorCode::ProxyPreflightFailed,
                    format!("代理预检失败 (Fail-Closed): {}", e.message),
                ));
            }
        }

        let bridge = ProxyBridge::start(upstream.clone(), header_rules).map_err(|e| {
            DomainError::new(
                ErrorCode::ProxyBridgeError,
                format!("启动本地代理桥失败: {}", e.message),
            )
        })?;
        let port = bridge.local_port();
        let summary = upstream.sanitized_summary();
        map.insert(
            profile_id.to_string(),
            SharedProfileProxy {
                port,
                upstream_summary: summary.clone(),
                bridge,
                browser_active: role == ProxyOwnerRole::Browser,
                antigravity_active: role == ProxyOwnerRole::Antigravity,
            },
        );
        Ok((Some(port), Some(summary)))
    }

    pub fn release(&self, profile_id: &str, role: ProxyOwnerRole) {
        let mut map = self.inner.lock().expect("shared proxy lock");
        let should_remove = if let Some(entry) = map.get_mut(profile_id) {
            match role {
                ProxyOwnerRole::Browser => entry.browser_active = false,
                ProxyOwnerRole::Antigravity => entry.antigravity_active = false,
            }
            !entry.browser_active && !entry.antigravity_active
        } else {
            false
        };
        if should_remove {
            map.remove(profile_id);
        }
    }

    pub fn active_info(&self, profile_id: &str) -> Option<(u16, String, bool, bool)> {
        let map = self.inner.lock().expect("shared proxy lock");
        map.get(profile_id).map(|e| {
            (
                e.port,
                e.upstream_summary.clone(),
                e.browser_active,
                e.antigravity_active,
            )
        })
    }

    pub fn clear_all(&self) {
        let mut map = self.inner.lock().expect("shared proxy lock");
        map.clear();
    }
}

pub struct ManagedCompanionSession {
    pub profile_id: String,
    pub companion_dir: PathBuf,
    pub user_data_dir: PathBuf,
    pub extensions_dir: PathBuf,
    pub home_dir: PathBuf,
    pub gemini_data_dir: PathBuf,
    pub binary_path: String,
    pub trust_mode: AntigravityTrustMode,
    pub job: JobObject,
    pub _lock: ExclusiveProfileLock,
    pub root_child: BoundChild,
    pub proxy_port: Option<u16>,
    pub proxy_summary: Option<String>,
    pub started_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompanionStatusReport {
    pub running: bool,
    pub profile_id: String,
    pub root_pid: Option<u32>,
    pub job_pids: Vec<u32>,
    pub proxy_local_port: Option<u16>,
    pub proxy_summary: Option<String>,
    pub companion_dir: String,
    pub user_data_dir: String,
    pub extensions_dir: String,
    #[serde(default)]
    pub home_dir: String,
    pub lock_held: bool,
    pub trust_mode: Option<AntigravityTrustMode>,
    pub binary_path: Option<String>,
}

#[derive(Clone, Default)]
pub struct CompanionFleet {
    sessions: Arc<Mutex<HashMap<String, ManagedCompanionSession>>>,
}

impl CompanionFleet {
    pub fn new() -> Self {
        Self::default()
    }

    fn prune_exited(&self, shared_proxies: &SharedProxyCoordinator, profile_id: &str) {
        let mut map = self.sessions.lock().expect("companion sessions lock");
        let exited = if let Some(s) = map.get(profile_id) {
            let root_exited =
                wait_for_process_exit(&s.root_child.process_handle, 0).unwrap_or(true);
            let job_empty = s
                .job
                .query_process_ids(8)
                .map_or(true, |q| q.pids.is_empty());
            root_exited && job_empty
        } else {
            false
        };
        if exited {
            map.remove(profile_id);
            shared_proxies.release(profile_id, ProxyOwnerRole::Antigravity);
        }
    }

    pub fn status(
        &self,
        mgr: &ProfileManager,
        shared_proxies: &SharedProxyCoordinator,
        profile_id: &str,
    ) -> CompanionStatusReport {
        self.prune_exited(shared_proxies, profile_id);
        let companion_dir = companion_antigravity_root(mgr.data_root(), profile_id);
        let user_data_dir = companion_dir.join("user-data");
        let extensions_dir = companion_dir.join("extensions");
        let home_dir = companion_dir.join("home");
        let map = self.sessions.lock().expect("companion sessions lock");
        if let Some(s) = map.get(profile_id) {
            let pids = s
                .job
                .query_process_ids(8)
                .map(|q| q.pids)
                .unwrap_or_default();
            return CompanionStatusReport {
                running: true,
                profile_id: profile_id.to_string(),
                root_pid: Some(s.root_child.pid),
                job_pids: pids,
                proxy_local_port: s.proxy_port,
                proxy_summary: s.proxy_summary.clone(),
                companion_dir: companion_dir.to_string_lossy().into_owned(),
                user_data_dir: user_data_dir.to_string_lossy().into_owned(),
                extensions_dir: extensions_dir.to_string_lossy().into_owned(),
                home_dir: s.home_dir.to_string_lossy().into_owned(),
                lock_held: true,
                trust_mode: Some(s.trust_mode),
                binary_path: Some(s.binary_path.clone()),
            };
        }
        let proxy_info = shared_proxies.active_info(profile_id);
        CompanionStatusReport {
            running: false,
            profile_id: profile_id.to_string(),
            root_pid: None,
            job_pids: Vec::new(),
            proxy_local_port: proxy_info.as_ref().map(|p| p.0),
            proxy_summary: proxy_info.map(|p| p.1),
            companion_dir: companion_dir.to_string_lossy().into_owned(),
            user_data_dir: user_data_dir.to_string_lossy().into_owned(),
            extensions_dir: extensions_dir.to_string_lossy().into_owned(),
            home_dir: home_dir.to_string_lossy().into_owned(),
            lock_held: false,
            trust_mode: None,
            binary_path: None,
        }
    }

    pub fn start_antigravity(
        &self,
        mgr: &ProfileManager,
        shared_proxies: &SharedProxyCoordinator,
        profile_id: &str,
        custom_exe: Option<&Path>,
    ) -> Result<CompanionStatusReport, DomainError> {
        self.prune_exited(shared_proxies, profile_id);
        {
            let map = self.sessions.lock().expect("companion sessions lock");
            if map.contains_key(profile_id) {
                drop(map);
                return Ok(self.status(mgr, shared_proxies, profile_id));
            }
        }

        let entry = mgr.get_profile(profile_id)?;
        if entry.archived {
            return Err(DomainError::new(
                ErrorCode::InvalidTransition,
                "已归档环境不能启动 Antigravity",
            ));
        }

        let install = inspect_antigravity(custom_exe);
        if !install.installed || !install.trust_verified {
            return Err(DomainError::new(
                ErrorCode::KernelTrustFailed,
                install.detail,
            ));
        }
        let exe_str = install.binary_path.clone().ok_or_else(|| {
            DomainError::new(ErrorCode::BrowserNotInstalled, "未找到 Antigravity.exe")
        })?;

        let companion_dir = companion_antigravity_root(mgr.data_root(), profile_id);
        let user_data_dir = companion_dir.join("user-data");
        let extensions_dir = companion_dir.join("extensions");
        let home_dir = companion_dir.join("home");
        let gemini_data_dir = home_dir.join(".gemini").join("antigravity");

        // Exclusive filesystem lock for this profile's Antigravity instance
        let lock = ExclusiveProfileLock::acquire_named(&companion_dir, "jjh.antigravity.lock")?;

        // Acquire or reuse the profile's shared M2 ProxyBridge
        let (proxy_port, proxy_summary) = match shared_proxies.acquire(
            profile_id,
            ProxyOwnerRole::Antigravity,
            entry.proxy.as_ref(),
            HeaderRewriteRules::default(),
        ) {
            Ok(res) => res,
            Err(e) => {
                drop(lock);
                return Err(e);
            }
        };

        let spec = AntigravityLaunchSpec {
            user_data_dir: user_data_dir.clone(),
            extensions_dir: extensions_dir.clone(),
            gemini_data_dir: gemini_data_dir.clone(),
            home_dir: home_dir.clone(),
            workspace_path: entry.workspace_path.clone(),
            proxy_local_port: proxy_port,
        };
        let (args, env_overrides) = match validate_and_build_antigravity_launch(&spec) {
            Ok(v) => v,
            Err(e) => {
                shared_proxies.release(profile_id, ProxyOwnerRole::Antigravity);
                drop(lock);
                return Err(e);
            }
        };

        let job = match JobObject::create_kill_on_close() {
            Ok(j) => j,
            Err(e) => {
                shared_proxies.release(profile_id, ProxyOwnerRole::Antigravity);
                drop(lock);
                return Err(e);
            }
        };

        let suspended = match spawn_suspended_with_env_and_removals(
            &job,
            Path::new(&exe_str),
            &args,
            None,
            None,
            Some(&env_overrides),
            INHERITED_ANTIGRAVITY_ENV_STRIP,
        ) {
            Ok(s) => s,
            Err(e) => {
                shared_proxies.release(profile_id, ProxyOwnerRole::Antigravity);
                drop(lock);
                return Err(e);
            }
        };

        if !suspended.was_in_job_before_resume {
            shared_proxies.release(profile_id, ProxyOwnerRole::Antigravity);
            drop(lock);
            return Err(DomainError::new(
                ErrorCode::NotInJobAfterAssign,
                "Antigravity 进程未在恢复前绑定到 Job Object",
            ));
        }

        let root_child = match suspended.verify_suspended_and_resume() {
            Ok(c) => c,
            Err(e) => {
                shared_proxies.release(profile_id, ProxyOwnerRole::Antigravity);
                drop(lock);
                return Err(e);
            }
        };

        // Brief wait so Antigravity Electron initializes its child tree or catches early failure
        let settle_deadline = Instant::now() + Duration::from_millis(1200);
        while Instant::now() < settle_deadline {
            if wait_for_process_exit(&root_child.process_handle, 100).unwrap_or(false) {
                break;
            }
            if job.query_process_ids(8).map_or(0, |q| q.pids.len()) >= 2 {
                break;
            }
        }

        let _ = mgr.record_event(
            profile_id,
            "antigravity_started",
            &serde_json::json!({
                "root_pid": root_child.pid,
                "proxy_local_port": proxy_port,
                "trust_mode": install.trust_mode,
            }),
        );

        let sess = ManagedCompanionSession {
            profile_id: profile_id.to_string(),
            companion_dir,
            user_data_dir,
            extensions_dir,
            home_dir,
            gemini_data_dir,
            binary_path: exe_str,
            trust_mode: install.trust_mode,
            job,
            _lock: lock,
            root_child,
            proxy_port,
            proxy_summary,
            started_at_ms: epoch_ms_now(),
        };

        {
            let mut map = self.sessions.lock().expect("companion sessions lock");
            map.insert(profile_id.to_string(), sess);
        }

        Ok(self.status(mgr, shared_proxies, profile_id))
    }

    pub fn stop_antigravity(
        &self,
        mgr: &ProfileManager,
        shared_proxies: &SharedProxyCoordinator,
        profile_id: &str,
        timeout_ms: u32,
    ) -> Result<(usize, usize), DomainError> {
        let sess_opt = {
            let mut map = self.sessions.lock().expect("companion sessions lock");
            map.remove(profile_id)
        };
        let Some(sess) = sess_opt else {
            shared_proxies.release(profile_id, ProxyOwnerRole::Antigravity);
            return Ok((0, 0));
        };

        let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(2500) as u64);
        let mut total_sent = 0usize;
        let mut last_send: Option<Instant> = None;

        loop {
            let mut pids = sess
                .job
                .query_process_ids(16)
                .map(|q| q.pids)
                .unwrap_or_default();
            if !pids.contains(&sess.root_child.pid)
                && !wait_for_process_exit(&sess.root_child.process_handle, 0).unwrap_or(true)
            {
                pids.push(sess.root_child.pid);
            }

            if pids.is_empty() {
                break;
            }

            if last_send.is_none_or(|t| t.elapsed() >= Duration::from_millis(1200)) {
                let all_wins = enum_top_level_windows_for_pids(&pids);
                let wins = select_wm_close_targets(&all_wins);
                if !wins.is_empty() {
                    total_sent += send_wm_close_to_windows(&wins, 3000);
                    last_send = Some(Instant::now());
                }
            }

            if Instant::now() >= deadline {
                // Re-insert so state isn't lost if WM_CLOSE timed out
                let rem = sess
                    .job
                    .query_process_ids(16)
                    .map(|q| q.pids.len())
                    .unwrap_or(1);
                let mut map = self.sessions.lock().expect("companion sessions lock");
                map.insert(profile_id.to_string(), sess);
                return Err(DomainError::new(
                    ErrorCode::WindowCloseTimeout,
                    format!(
                        "Antigravity 优雅关闭超时 ({timeout_ms}ms，剩余进程={rem})，可使用强关"
                    ),
                ));
            }
            std::thread::sleep(Duration::from_millis(120));
        }

        drop(sess._lock);
        drop(sess.job);
        shared_proxies.release(profile_id, ProxyOwnerRole::Antigravity);
        let _ = mgr.record_event(
            profile_id,
            "antigravity_stopped",
            &serde_json::json!({"wm_close_sent": total_sent}),
        );
        Ok((total_sent, 0))
    }

    pub fn force_kill_antigravity(
        &self,
        mgr: &ProfileManager,
        shared_proxies: &SharedProxyCoordinator,
        profile_id: &str,
    ) -> Result<usize, DomainError> {
        let sess_opt = {
            let mut map = self.sessions.lock().expect("companion sessions lock");
            map.remove(profile_id)
        };
        let Some(sess) = sess_opt else {
            shared_proxies.release(profile_id, ProxyOwnerRole::Antigravity);
            return Ok(0);
        };

        // Strictly terminate ONLY processes in THIS profile's Job Object via KILL_ON_JOB_CLOSE!
        let pids = sess
            .job
            .query_process_ids(16)
            .map(|q| q.pids)
            .unwrap_or_default();
        let child_handles: Vec<_> = pids
            .iter()
            .filter_map(|&pid| open_process_limited(pid, true).ok())
            .collect();
        drop(sess.job);
        let _ = wait_for_process_exit(&sess.root_child.process_handle, 2500);
        for h in &child_handles {
            let _ = wait_for_process_exit(h, 1500);
        }
        drop(child_handles);
        drop(sess.root_child);
        drop(sess._lock);
        shared_proxies.release(profile_id, ProxyOwnerRole::Antigravity);
        let _ = mgr.record_event(
            profile_id,
            "antigravity_force_killed",
            &serde_json::json!({"killed_pids": pids}),
        );
        Ok(0)
    }

    pub fn shutdown_all(&self, shared_proxies: &SharedProxyCoordinator) {
        let mut map = self.sessions.lock().expect("companion sessions lock");
        for (pid, sess) in map.drain() {
            drop(sess.job);
            drop(sess.root_child);
            drop(sess._lock);
            shared_proxies.release(&pid, ProxyOwnerRole::Antigravity);
        }
    }
}
