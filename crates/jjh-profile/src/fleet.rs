use crate::addons::resolve_addon_paths_for_profile;
use crate::companion::{
    CompanionFleet, CompanionStatusReport, ProxyOwnerRole, SharedProxyCoordinator,
};
use crate::manager::ProfileManager;
use crate::model::ProfileEntry;
use jjh_daemon::{epoch_ms_now, LaunchConfig};
use jjh_domain::{
    DomainError, ErrorCode, IpcRequest, IpcResponse, KernelChoice, ProfileState, TreeSnapshotReport,
};
use jjh_kernel::{CamoufoxAdapter, KernelAdapter, OfficialChromiumAdapter};
use jjh_platform_win::{client_roundtrip, connect_named_pipe_client, terminate_process_force};
use jjh_proxy::HeaderRewriteRules;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Read;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub struct ActiveDaemonHandle {
    pub profile_id: String,
    pub child: Child,
    pub daemon_pid: u32,
    pub pipe: Option<std::fs::File>,
    pub pipe_name: String,
    pub report: TreeSnapshotReport,
    stopped: bool,
}

impl Drop for ActiveDaemonHandle {
    fn drop(&mut self) {
        drop(self.pipe.take());
        if !self.stopped {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceStatusReport {
    pub profile_id: String,
    pub browser_running: bool,
    pub browser_pid: Option<u32>,
    pub antigravity_running: bool,
    pub antigravity_pid: Option<u32>,
    pub shared_proxy_port: Option<u16>,
    pub shared_proxy_summary: Option<String>,
    pub companion: CompanionStatusReport,
}

#[derive(Clone)]
pub struct ProfileFleet {
    daemon_exe: PathBuf,
    allow_edge_compat: bool,
    sessions: Arc<Mutex<HashMap<String, ActiveDaemonHandle>>>,
    shared_proxies: SharedProxyCoordinator,
    companions: CompanionFleet,
}

impl ProfileFleet {
    pub fn new(daemon_exe: PathBuf, allow_edge_compat: bool) -> Self {
        Self {
            daemon_exe,
            allow_edge_compat,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            shared_proxies: SharedProxyCoordinator::new(),
            companions: CompanionFleet::new(),
        }
    }

    pub fn shared_proxies(&self) -> &SharedProxyCoordinator {
        &self.shared_proxies
    }

    pub fn companions(&self) -> &CompanionFleet {
        &self.companions
    }

    pub fn active_count(&self) -> usize {
        self.sessions.lock().expect("fleet lock").len()
    }

    pub fn snapshot_active(&self) -> Vec<(String, u32, TreeSnapshotReport)> {
        let mut map = self.sessions.lock().expect("fleet lock");
        let mut dead = Vec::new();
        for (id, h) in map.iter_mut() {
            if let Ok(Some(_)) = h.child.try_wait() {
                dead.push(id.clone());
            }
        }
        for d in dead {
            map.remove(&d);
        }
        map.iter()
            .map(|(id, h)| (id.clone(), h.daemon_pid, h.report.clone()))
            .collect()
    }

    /// Launches a profile in its own isolated `jjh-daemon.exe` OS process (Job Object + ProxyBridge + ExclusiveLock).
    pub fn start_profile(
        &self,
        mgr: &ProfileManager,
        profile_id: &str,
        override_url: Option<&str>,
        route_loopback_through_proxy: bool,
        stabilize_ms: u64,
    ) -> Result<TreeSnapshotReport, DomainError> {
        {
            let mut map = self.sessions.lock().expect("fleet lock");
            if let Some(existing) = map.get_mut(profile_id) {
                if existing.child.try_wait().ok().flatten().is_none() {
                    return Ok(existing.report.clone());
                }
                map.remove(profile_id);
            }
        }

        let entry: ProfileEntry = mgr.get_profile(profile_id)?;
        if entry.archived {
            return Err(DomainError::new(
                ErrorCode::InvalidTransition,
                "cannot start archived profile",
            ));
        }

        mgr.set_runtime_state(
            profile_id,
            ProfileState::Starting,
            None,
            None,
            None,
            None,
            false,
        )?;

        let pipe_name = format!(
            r"\\.\pipe\jjh-v1-{profile_id}-{}-{}",
            std::process::id(),
            epoch_ms_now()
        );
        let initial_url = override_url
            .map(str::to_string)
            .or_else(|| entry.startup_urls.first().cloned())
            .unwrap_or_else(|| "about:blank".to_string());

        let mut fp = entry.fingerprint.clone();
        fp.auto_geo_align = fp.auto_geo_align || entry.auto_geo_align;
        if fp.auto_geo_align {
            if let Some(ref upstream) = entry.proxy {
                if upstream.scheme != jjh_proxy::ProxyScheme::Direct {
                    if let Ok(pf) = jjh_proxy::preflight_proxy(upstream, 5000) {
                        if let Some(eip) = pf.egress_ip {
                            if let Ok(geo) = jjh_proxy::lookup_ip_geo(mgr.data_root(), &eip) {
                                fp.apply_geo_alignment(&geo);
                                let _ = mgr.set_last_geo(profile_id, &geo, Some(&fp));
                            }
                        }
                    }
                }
            }
        }

        let (shared_proxy_port, _) = self.shared_proxies.acquire(
            profile_id,
            ProxyOwnerRole::Browser,
            entry.proxy.as_ref(),
            HeaderRewriteRules::default(),
        )?;

        let addon_paths = resolve_addon_paths_for_profile(mgr.data_root(), &entry.addon_ids);
        let launch_cfg = LaunchConfig {
            initial_url,
            kernel_choice: entry.kernel_choice,
            addon_paths,
            proxy: entry.proxy.clone(),
            fingerprint: Some(fp),
            route_loopback_through_proxy,
            geoip_data_dir: Some(mgr.data_root().to_path_buf()),
            shared_proxy_port,
            ..LaunchConfig::default()
        };

        std::fs::create_dir_all(&entry.user_data_dir).map_err(|e| {
            DomainError::new(
                ErrorCode::StorageError,
                format!("create user_data_dir: {e}"),
            )
        })?;
        let cfg_path = entry.user_data_dir.join(".jjh-launch-cfg.json");
        let cfg_raw = serde_json::to_string(&launch_cfg).map_err(|e| {
            DomainError::new(
                ErrorCode::StorageError,
                format!("serialize launch cfg: {e}"),
            )
        })?;
        std::fs::write(&cfg_path, cfg_raw).map_err(|e| {
            DomainError::new(ErrorCode::StorageError, format!("write launch cfg: {e}"))
        })?;

        let db_path = mgr.data_root().join("daemon-runtime.sqlite3");
        let mut cmd = Command::new(&self.daemon_exe);
        cmd.arg("--test-mode")
            .arg("--pipe")
            .arg(&pipe_name)
            .arg("--profile-id")
            .arg(profile_id)
            .arg("--user-data-dir")
            .arg(&entry.user_data_dir)
            .arg("--db")
            .arg(&db_path)
            .arg("--stabilize-ms")
            .arg(stabilize_ms.to_string())
            .arg("--tree-timeout-ms")
            .arg("15000")
            .arg("--launch-config")
            .arg(&cfg_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if self.allow_edge_compat {
            cmd.arg("--allow-edge-compat");
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                let _ = std::fs::remove_file(&cfg_path);
                let _ = mgr.set_runtime_state(
                    profile_id,
                    ProfileState::Blocked,
                    None,
                    None,
                    None,
                    Some(e.to_string()),
                    false,
                );
                return Err(DomainError::new(
                    ErrorCode::IpcError,
                    format!("spawn jjh-daemon failed: {e}"),
                ));
            }
        };
        let daemon_pid = child.id();

        let mut pipe = match connect_named_pipe_client(&pipe_name, 20000) {
            Ok(p) => p,
            Err(e) => {
                let _ = std::fs::remove_file(&cfg_path);
                let _ = child.kill();
                let _ = child.wait();
                let _ = mgr.set_runtime_state(
                    profile_id,
                    ProfileState::Blocked,
                    None,
                    None,
                    None,
                    Some(e.message.clone()),
                    false,
                );
                return Err(e);
            }
        };

        let mut buf = Vec::new();
        let mut b = [0u8; 1];
        loop {
            match pipe.read(&mut b) {
                Ok(0) => break,
                Ok(_) if b[0] == b'\n' => break,
                Ok(_) => buf.push(b[0]),
                Err(e) => {
                    let _ = std::fs::remove_file(&cfg_path);
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(DomainError::new(
                        ErrorCode::IpcError,
                        format!("reading daemon ready failed: {e}"),
                    ));
                }
            }
        }
        let _ = std::fs::remove_file(&cfg_path);
        let ready_line = String::from_utf8_lossy(&buf)
            .trim_end_matches('\r')
            .to_string();
        let resp: IpcResponse = serde_json::from_str(&ready_line).map_err(|e| {
            let _ = child.kill();
            let _ = child.wait();
            let _ = mgr.set_runtime_state(
                profile_id,
                ProfileState::Blocked,
                None,
                None,
                None,
                Some(format!("bad ready JSON: {e}")),
                false,
            );
            DomainError::new(
                ErrorCode::IpcError,
                format!("bad ready JSON `{ready_line}`: {e}"),
            )
        })?;

        match resp {
            IpcResponse::Ready { report } => {
                let rep = *report;
                mgr.set_runtime_state(
                    profile_id,
                    ProfileState::Running,
                    Some(daemon_pid),
                    Some(rep.browser_pid),
                    rep.proxy_local_port,
                    None,
                    true,
                )?;
                let _ = mgr.record_event(
                    profile_id,
                    "profile_started",
                    &serde_json::json!({
                        "daemon_pid": daemon_pid,
                        "browser_pid": rep.browser_pid,
                        "proxy_port": rep.proxy_local_port,
                    }),
                );
                self.sessions.lock().expect("fleet lock").insert(
                    profile_id.to_string(),
                    ActiveDaemonHandle {
                        profile_id: profile_id.to_string(),
                        child,
                        daemon_pid,
                        pipe: Some(pipe),
                        pipe_name,
                        report: rep.clone(),
                        stopped: false,
                    },
                );
                Ok(rep)
            }
            IpcResponse::Error {
                code,
                message,
                win32_error,
            } => {
                let _ = child.kill();
                let _ = child.wait();
                self.shared_proxies
                    .release(profile_id, ProxyOwnerRole::Browser);
                let _ = mgr.set_runtime_state(
                    profile_id,
                    ProfileState::Blocked,
                    None,
                    None,
                    None,
                    Some(message.clone()),
                    false,
                );
                Err(DomainError {
                    code,
                    message,
                    win32_error,
                })
            }
            other => {
                let _ = child.kill();
                let _ = child.wait();
                self.shared_proxies
                    .release(profile_id, ProxyOwnerRole::Browser);
                Err(DomainError::new(
                    ErrorCode::IpcError,
                    format!("unexpected ready response: {other:?}"),
                ))
            }
        }
    }

    pub fn stop_profile(
        &self,
        mgr: &ProfileManager,
        profile_id: &str,
        timeout_ms: u32,
    ) -> Result<(usize, usize, bool), DomainError> {
        let mut handle = self
            .sessions
            .lock()
            .expect("fleet lock")
            .remove(profile_id)
            .ok_or_else(|| {
                DomainError::new(
                    ErrorCode::InvalidTransition,
                    format!("profile `{profile_id}` is not currently running in fleet"),
                )
            })?;

        let _ = mgr.set_runtime_state(
            profile_id,
            ProfileState::Stopping,
            Some(handle.daemon_pid),
            Some(handle.report.browser_pid),
            handle.report.proxy_local_port,
            None,
            false,
        );

        let req =
            serde_json::to_string(&IpcRequest::NormalClose { timeout_ms }).unwrap_or_default();
        let pipe_ref = handle.pipe.as_mut().ok_or_else(|| {
            DomainError::new(ErrorCode::IpcError, "daemon pipe handle already closed")
        })?;
        let line = client_roundtrip(pipe_ref, &req)?;
        let resp: IpcResponse = serde_json::from_str(&line).map_err(|e| {
            DomainError::new(
                ErrorCode::IpcError,
                format!("bad close response `{line}`: {e}"),
            )
        })?;
        drop(handle.pipe.take());

        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(timeout_ms as u64 + 3000) {
            if let Ok(Some(_)) = handle.child.try_wait() {
                handle.stopped = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        if !handle.stopped {
            let _ = handle.child.kill();
            let _ = handle.child.wait();
            handle.stopped = true;
        }

        match resp {
            IpcResponse::Closed {
                wm_close_sent_count,
                remaining_job_pids,
                jjh_lock_released,
            } => {
                self.shared_proxies
                    .release(profile_id, ProxyOwnerRole::Browser);
                let _ = mgr.set_runtime_state(
                    profile_id,
                    ProfileState::Stopped,
                    None,
                    None,
                    None,
                    None,
                    false,
                );
                let _ = mgr.record_event(
                    profile_id,
                    "profile_stopped_wm_close",
                    &serde_json::json!({
                        "wm_close_sent": wm_close_sent_count,
                        "remaining": remaining_job_pids,
                        "lock_released": jjh_lock_released,
                    }),
                );
                Ok((wm_close_sent_count, remaining_job_pids, jjh_lock_released))
            }
            IpcResponse::Error {
                code,
                message,
                win32_error,
            } => Err(DomainError {
                code,
                message,
                win32_error,
            }),
            other => Err(DomainError::new(
                ErrorCode::IpcError,
                format!("unexpected stop response: {other:?}"),
            )),
        }
    }

    /// Simulates or executes emergency Daemon kill (TerminateProcess) and removes from active fleet.
    pub fn force_kill_daemon(
        &self,
        mgr: &ProfileManager,
        profile_id: &str,
    ) -> Result<(u32, TreeSnapshotReport), DomainError> {
        let mut handle = self
            .sessions
            .lock()
            .expect("fleet lock")
            .remove(profile_id)
            .ok_or_else(|| {
                DomainError::new(
                    ErrorCode::InvalidTransition,
                    format!("profile `{profile_id}` not active"),
                )
            })?;
        let dpid = handle.daemon_pid;
        let rep = handle.report.clone();
        handle.stopped = true;
        drop(handle.pipe.take());
        terminate_process_force(handle.child.as_raw_handle() as isize, 9)?;
        let _ = handle.child.wait();
        self.shared_proxies
            .release(profile_id, ProxyOwnerRole::Browser);
        let _ = mgr.set_runtime_state(
            profile_id,
            ProfileState::Stopped,
            None,
            None,
            None,
            Some("killed_externally".to_string()),
            false,
        );
        Ok((dpid, rep))
    }

    pub fn stop_all(&self, mgr: &ProfileManager) {
        let ids: Vec<String> = self
            .sessions
            .lock()
            .expect("fleet lock")
            .keys()
            .cloned()
            .collect();
        for id in ids {
            let _ = self.stop_profile(mgr, &id, 10000);
        }
        self.companions.shutdown_all(&self.shared_proxies);
        self.shared_proxies.clear_all();
    }

    pub fn companion_status(
        &self,
        mgr: &ProfileManager,
        profile_id: &str,
    ) -> CompanionStatusReport {
        self.companions
            .status(mgr, &self.shared_proxies, profile_id)
    }

    pub fn workspace_status(
        &self,
        mgr: &ProfileManager,
        profile_id: &str,
    ) -> WorkspaceStatusReport {
        let comp = self.companion_status(mgr, profile_id);
        let browser_pid = self
            .sessions
            .lock()
            .expect("fleet lock")
            .get(profile_id)
            .map(|h| h.report.browser_pid);
        let proxy_info = self.shared_proxies.active_info(profile_id);
        WorkspaceStatusReport {
            profile_id: profile_id.to_string(),
            browser_running: browser_pid.is_some(),
            browser_pid,
            antigravity_running: comp.running,
            antigravity_pid: comp.root_pid,
            shared_proxy_port: proxy_info.as_ref().map(|p| p.0).or(comp.proxy_local_port),
            shared_proxy_summary: proxy_info
                .map(|p| p.1)
                .or_else(|| comp.proxy_summary.clone()),
            companion: comp,
        }
    }

    pub fn start_antigravity(
        &self,
        mgr: &ProfileManager,
        profile_id: &str,
        custom_exe: Option<&Path>,
    ) -> Result<CompanionStatusReport, DomainError> {
        self.companions
            .start_antigravity(mgr, &self.shared_proxies, profile_id, custom_exe)
    }

    pub fn stop_antigravity(
        &self,
        mgr: &ProfileManager,
        profile_id: &str,
        timeout_ms: u32,
    ) -> Result<(usize, usize), DomainError> {
        self.companions
            .stop_antigravity(mgr, &self.shared_proxies, profile_id, timeout_ms)
    }

    pub fn force_kill_antigravity(
        &self,
        mgr: &ProfileManager,
        profile_id: &str,
    ) -> Result<usize, DomainError> {
        self.companions
            .force_kill_antigravity(mgr, &self.shared_proxies, profile_id)
    }

    pub fn start_workspace(
        &self,
        mgr: &ProfileManager,
        profile_id: &str,
        custom_antigravity_exe: Option<&Path>,
    ) -> Result<WorkspaceStatusReport, DomainError> {
        let _rep = self.start_profile(mgr, profile_id, None, true, 2200)?;
        self.start_antigravity(mgr, profile_id, custom_antigravity_exe)?;
        Ok(self.workspace_status(mgr, profile_id))
    }

    pub fn stop_workspace(
        &self,
        mgr: &ProfileManager,
        profile_id: &str,
        timeout_ms: u32,
    ) -> Result<WorkspaceStatusReport, DomainError> {
        let mut errs = Vec::new();
        if self.companion_status(mgr, profile_id).running {
            if let Err(e) = self.stop_antigravity(mgr, profile_id, timeout_ms) {
                errs.push(e.message);
            }
        }
        let browser_active = self
            .sessions
            .lock()
            .expect("fleet lock")
            .contains_key(profile_id);
        if browser_active {
            if let Err(e) = self.stop_profile(mgr, profile_id, timeout_ms) {
                errs.push(e.message);
            }
        }
        if !errs.is_empty() {
            return Err(DomainError::new(
                ErrorCode::WindowCloseTimeout,
                errs.join("；"),
            ));
        }
        Ok(self.workspace_status(mgr, profile_id))
    }

    pub fn force_kill_workspace(
        &self,
        mgr: &ProfileManager,
        profile_id: &str,
    ) -> Result<WorkspaceStatusReport, DomainError> {
        let _ = self.force_kill_antigravity(mgr, profile_id);
        let browser_active = self
            .sessions
            .lock()
            .expect("fleet lock")
            .contains_key(profile_id);
        if browser_active {
            let _ = self.force_kill_daemon(mgr, profile_id);
        }
        Ok(self.workspace_status(mgr, profile_id))
    }

    /// Opens an http/https URL (e.g., Google OAuth login URL) inside the profile's isolated browser.
    /// If the browser is stopped, launches it first with the profile's proxy & fingerprint.
    pub fn open_url_in_profile(
        &self,
        mgr: &ProfileManager,
        profile_id: &str,
        raw_url: &str,
    ) -> Result<WorkspaceStatusReport, DomainError> {
        let u = raw_url.trim();
        if !(u.starts_with("https://") || u.starts_with("http://"))
            || u.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(DomainError::new(
                ErrorCode::UnsafeLaunchArgument,
                "授权链接必须以 https:// 或 http:// 开头且不能包含空白或控制字符",
            ));
        }

        let is_running = self
            .sessions
            .lock()
            .expect("fleet lock")
            .contains_key(profile_id);
        if !is_running {
            self.start_profile(mgr, profile_id, Some(u), true, 2200)?;
            return Ok(self.workspace_status(mgr, profile_id));
        }

        let entry = mgr.get_profile(profile_id)?;
        match entry.kernel_choice {
            KernelChoice::CamoufoxV2 => {
                let target = CamoufoxAdapter::new(Some(mgr.data_root())).select_target(true)?;
                Command::new(&target.binary_path)
                    .arg("-profile")
                    .arg(&entry.user_data_dir)
                    .arg("-new-tab")
                    .arg(u)
                    .spawn()
                    .map_err(|e| {
                        DomainError::new(
                            ErrorCode::Win32Error,
                            format!("在已运行的 Camoufox 中打开链接失败: {e}"),
                        )
                    })?;
            }
            KernelChoice::EdgeCompat => {
                let target = OfficialChromiumAdapter.select_target(self.allow_edge_compat)?;
                Command::new(&target.binary_path)
                    .arg(format!("--user-data-dir={}", entry.user_data_dir.display()))
                    .arg(u)
                    .spawn()
                    .map_err(|e| {
                        DomainError::new(
                            ErrorCode::Win32Error,
                            format!("在已运行的浏览器中打开链接失败: {e}"),
                        )
                    })?;
            }
        }
        let _ = mgr.record_event(
            profile_id,
            "open_url_dispatched",
            &serde_json::json!({ "url_scheme": if u.starts_with("https://") { "https" } else { "http" } }),
        );
        Ok(self.workspace_status(mgr, profile_id))
    }
}

pub fn discover_daemon_exe_next_to_self() -> Result<PathBuf, DomainError> {
    let cur = std::env::current_exe()
        .map_err(|e| DomainError::new(ErrorCode::Win32Error, format!("current_exe: {e}")))?;
    let dir = cur
        .parent()
        .ok_or_else(|| DomainError::new(ErrorCode::Win32Error, "missing parent"))?;
    let cand = dir.join("jjh-daemon.exe");
    if cand.is_file() {
        Ok(cand)
    } else {
        Err(DomainError::new(
            ErrorCode::BrowserNotInstalled,
            format!("jjh-daemon.exe not found at {}", Path::display(&cand)),
        ))
    }
}
