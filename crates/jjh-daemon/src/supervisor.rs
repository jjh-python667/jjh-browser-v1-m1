use jjh_domain::{
    BrowserKind, DomainError, ErrorCode, KernelBinding, KernelChoice, ProcessIdentity, ProcessRole,
    ProcessState, ProfileRecord, SandboxTokenEvidence, TreeSnapshotReport,
};
use jjh_fingerprint::{
    build_camoufox_fingerprint_payload, validate_fingerprint, FingerprintApplier,
    FingerprintProfile, LayeredFingerprintEngine,
};
use jjh_kernel::{
    check_camoufox_forbidden_arg, check_camoufox_forbidden_env, prepare_camoufox_user_js,
    prepare_profile_preferences, CamoufoxAdapter, CamoufoxUserJsOptions, KernelAdapter, LaunchSpec,
    OfficialChromiumAdapter,
};
use jjh_network::{M1DirectNetworkStub, NetworkBoundary, NetworkModeBoundary, NetworkProfilePlan};
use jjh_platform_win::{
    classify_browser_role, enum_top_level_windows_for_pids, inspect_process_sandbox_token,
    inspect_profile_locks, open_process_limited, query_process_command_line,
    query_process_creation_time_100ns, query_process_image_name, select_wm_close_targets,
    send_wm_close_to_windows, spawn_suspended_with_env, wait_for_process_exit,
    wait_native_profile_locks_released, BoundChild, ExclusiveProfileLock, JobObject,
};
use jjh_proxy::{
    lookup_ip_geo, preflight_proxy, GeoLocationInfo, HeaderRewriteRules, ProxyBridge, ProxyScheme,
    UpstreamProxyConfig,
};
use jjh_storage::Storage;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub fn epoch_ms_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LaunchConfig {
    pub initial_url: String,
    #[serde(default)]
    pub kernel_choice: KernelChoice,
    #[serde(default)]
    pub addon_paths: Vec<PathBuf>,
    pub proxy: Option<UpstreamProxyConfig>,
    pub header_rules: HeaderRewriteRules,
    #[serde(default)]
    pub fingerprint: Option<FingerprintProfile>,
    #[serde(default)]
    pub route_loopback_through_proxy: bool,
    #[serde(default)]
    pub geoip_data_dir: Option<PathBuf>,
    pub extra_args: Vec<String>,
    pub extra_env: Vec<(String, String)>,
    pub prefs_patch: Option<serde_json::Map<String, serde_json::Value>>,
    pub webrtc_leak_protection: bool,
    #[serde(default)]
    pub shared_proxy_port: Option<u16>,
}

impl Default for LaunchConfig {
    fn default() -> Self {
        Self {
            initial_url: "about:blank".into(),
            kernel_choice: KernelChoice::EdgeCompat,
            addon_paths: Vec::new(),
            proxy: None,
            header_rules: HeaderRewriteRules::default(),
            fingerprint: None,
            route_loopback_through_proxy: false,
            geoip_data_dir: None,
            extra_args: Vec::new(),
            extra_env: Vec::new(),
            prefs_patch: None,
            webrtc_leak_protection: true,
            shared_proxy_port: None,
        }
    }
}

pub struct ManagedBrowserSession {
    pub profile_id: String,
    pub user_data_dir: PathBuf,
    pub kernel: KernelBinding,
    pub job: JobObject,
    pub _profile_lock: ExclusiveProfileLock,
    pub proxy_bridge: Option<ProxyBridge>,
    pub proxy_local_port: Option<u16>,
    pub proxy_summary: Option<String>,
    pub browser_child: BoundChild,
    pub launched_at: Instant,
    pub outer_job_present: bool,
    pub initial_expansion_events: Vec<usize>,
    pub stable_processes: Vec<ProcessIdentity>,
    pub sandbox_evidences: Vec<SandboxTokenEvidence>,
}

pub struct ProcessSupervisor;

impl ProcessSupervisor {
    #[allow(clippy::too_many_arguments)]
    pub fn launch_and_stabilize(
        profile_id: &str,
        profile_name: &str,
        user_data_dir: &Path,
        allow_edge_compat: bool,
        stabilize_ms: u64,
        tree_timeout_ms: u64,
        storage: Option<&Storage>,
    ) -> Result<ManagedBrowserSession, DomainError> {
        Self::launch_with_config(
            profile_id,
            profile_name,
            user_data_dir,
            allow_edge_compat,
            stabilize_ms,
            tree_timeout_ms,
            storage,
            &LaunchConfig::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn launch_with_config(
        profile_id: &str,
        profile_name: &str,
        user_data_dir: &Path,
        allow_edge_compat: bool,
        stabilize_ms: u64,
        tree_timeout_ms: u64,
        storage: Option<&Storage>,
        cfg: &LaunchConfig,
    ) -> Result<ManagedBrowserSession, DomainError> {
        let abs_user_data_dir =
            std::path::absolute(user_data_dir).unwrap_or_else(|_| user_data_dir.to_path_buf());
        let user_data_dir = abs_user_data_dir.as_path();

        // Discover & validate kernel + initial fingerprint BEFORE preflight / locking / spawning.
        let chromium_adapter = OfficialChromiumAdapter;
        let camoufox_adapter = CamoufoxAdapter::new(cfg.geoip_data_dir.as_deref());
        let adapter: &dyn KernelAdapter = match cfg.kernel_choice {
            KernelChoice::EdgeCompat => &chromium_adapter,
            KernelChoice::CamoufoxV2 => &camoufox_adapter,
        };
        let kernel: KernelBinding = adapter.select_target(allow_edge_compat)?;
        if let Some(fp) = &cfg.fingerprint {
            let _ = validate_fingerprint(fp, Some(&kernel))?;
        }
        let mut effective_fp = cfg.fingerprint.clone();

        let use_bridge = cfg
            .proxy
            .as_ref()
            .is_some_and(|p| p.scheme != ProxyScheme::Direct);
        let initial_headers_nonempty =
            cfg.header_rules != HeaderRewriteRules::default() || effective_fp.is_some();

        M1DirectNetworkStub.validate_m1_boundary(&NetworkProfilePlan {
            profile_id: profile_id.to_string(),
            mode: if use_bridge || (!kernel.browser_kind.is_gecko() && initial_headers_nonempty) {
                NetworkModeBoundary::ManagedLocalBridgeM2
            } else {
                NetworkModeBoundary::DirectLocalM1
            },
        })?;

        // Step A0: Preflight proxy BEFORE locking / building final GeoIP-aligned fingerprint plan
        let mut proxy_summary: Option<String> = None;
        let mut aligned_geo: Option<GeoLocationInfo> = None;
        let mut egress_ip_seen: Option<String> = None;
        let upstream_opt = cfg.proxy.clone();

        if use_bridge {
            let upstream = upstream_opt.clone().unwrap_or_default();
            match preflight_proxy(&upstream, 5000) {
                Ok(pf) => {
                    let mut sum = format!("{} ({}ms)", upstream.sanitized_summary(), pf.latency_ms);
                    egress_ip_seen = pf.egress_ip.clone();
                    if let (Some(eip), Some(ref mut fp)) = (&pf.egress_ip, &mut effective_fp) {
                        if fp.auto_geo_align {
                            let geo_root = cfg.geoip_data_dir.clone().unwrap_or_else(|| {
                                user_data_dir
                                    .parent()
                                    .and_then(|p| p.parent())
                                    .unwrap_or(user_data_dir)
                                    .to_path_buf()
                            });
                            if let Ok(geo) = lookup_ip_geo(&geo_root, eip) {
                                fp.apply_geo_alignment(&geo);
                                sum.push_str(&format!(
                                    " | Geo:{}/{} ({})",
                                    geo.country_code,
                                    geo.city.as_deref().unwrap_or("-"),
                                    geo.timezone_id
                                ));
                                aligned_geo = Some(geo);
                            }
                        }
                    }
                    proxy_summary = Some(sum);
                }
                Err(e) => {
                    if upstream.fail_closed {
                        return Err(DomainError::new(
                            ErrorCode::ProxyPreflightFailed,
                            format!("proxy preflight fail-closed: {}", e.message),
                        ));
                    }
                }
            }
        }

        let is_gecko = kernel.browser_kind.is_gecko();
        let fp_plan = if is_gecko {
            None
        } else {
            effective_fp
                .as_ref()
                .map(|fp| LayeredFingerprintEngine.build_plan(fp, Some(&kernel)))
                .transpose()?
        };
        let camoufox_payload = if is_gecko {
            let base_fp = effective_fp
                .clone()
                .unwrap_or_else(|| FingerprintProfile::from_hardware_template(1001, Some(0)));
            Some(build_camoufox_fingerprint_payload(
                &base_fp,
                &cfg.addon_paths,
                egress_ip_seen.as_deref(),
            )?)
        } else {
            None
        };

        let mut merged_headers = cfg.header_rules.clone();
        if merged_headers == HeaderRewriteRules::default() {
            if let Some(plan) = &fp_plan {
                merged_headers = plan.header_rules.clone();
            } else if let Some(cf) = &camoufox_payload {
                if let Some(fp) = &effective_fp {
                    merged_headers = HeaderRewriteRules {
                        user_agent: Some(cf.user_agent.clone()),
                        accept_language: Some(fp.accept_languages.clone()),
                        ..HeaderRewriteRules::default()
                    };
                }
            }
        }

        let has_proxy_or_headers =
            use_bridge || (!is_gecko && merged_headers != HeaderRewriteRules::default());
        let mut proxy_bridge: Option<ProxyBridge> = None;
        let mut active_proxy_local_port: Option<u16> = cfg.shared_proxy_port;
        let mut extra_safe_args = Vec::new();
        if let Some(plan) = &fp_plan {
            extra_safe_args.extend(plan.extra_args.clone());
        }
        for arg in &cfg.extra_args {
            if is_gecko {
                check_camoufox_forbidden_arg(arg)?;
            }
            extra_safe_args.push(arg.clone());
        }

        if let Some(shared_port) = cfg.shared_proxy_port {
            let upstream = upstream_opt.clone().unwrap_or_default();
            if proxy_summary.is_none() {
                proxy_summary = Some(upstream.sanitized_summary());
            }
            if !is_gecko {
                extra_safe_args.push(format!("--proxy-server=http://127.0.0.1:{shared_port}"));
                if cfg.route_loopback_through_proxy {
                    extra_safe_args.push("--proxy-bypass-list=<-loopback>".to_string());
                }
                if upstream.remote_dns && use_bridge {
                    extra_safe_args.push(
                        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1".to_string(),
                    );
                }
                if cfg.webrtc_leak_protection {
                    extra_safe_args.push(
                        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".to_string(),
                    );
                }
            }
        } else if has_proxy_or_headers {
            let upstream = upstream_opt.unwrap_or_default();
            if proxy_summary.is_none() {
                proxy_summary = Some("DIRECT+HEADER_BRIDGE".to_string());
            }

            let bridge = ProxyBridge::start(upstream.clone(), merged_headers).map_err(|e| {
                DomainError::new(
                    ErrorCode::ProxyBridgeError,
                    format!("failed starting local proxy bridge: {}", e.message),
                )
            })?;
            active_proxy_local_port = Some(bridge.local_port());
            if !is_gecko {
                extra_safe_args.push(bridge.chromium_proxy_flag());
                if cfg.route_loopback_through_proxy {
                    extra_safe_args.push("--proxy-bypass-list=<-loopback>".to_string());
                }
                if upstream.remote_dns && use_bridge {
                    extra_safe_args.push(
                        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1".to_string(),
                    );
                }
                if cfg.webrtc_leak_protection {
                    extra_safe_args.push(
                        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".to_string(),
                    );
                }
            }
            proxy_bridge = Some(bridge);
        }

        // Step A: acquire JJH exclusive profile lock (held by Daemon) & drain transient browser native lock race
        let lock = ExclusiveProfileLock::acquire(user_data_dir)?;
        wait_native_profile_locks_released(user_data_dir, 3000)?;

        // Step B: validate args & materialize non-sensitive Preferences / user.js
        let args = adapter.validate_and_build_args(&LaunchSpec {
            user_data_dir: user_data_dir.to_path_buf(),
            initial_url: cfg.initial_url.clone(),
            extra_safe_args,
        })?;
        let mut merged_prefs = serde_json::Map::new();
        if let Some(plan) = &fp_plan {
            for (k, v) in &plan.prefs_patch {
                merged_prefs.insert(k.clone(), v.clone());
            }
        }
        if let Some(patch) = &cfg.prefs_patch {
            for (k, v) in patch {
                merged_prefs.insert(k.clone(), v.clone());
            }
        }
        if is_gecko {
            let cf_opts = CamoufoxUserJsOptions {
                locale: effective_fp
                    .as_ref()
                    .map_or_else(|| "en-US".to_string(), |f| f.locale.clone()),
                device_scale_factor: effective_fp
                    .as_ref()
                    .map_or(1.0, |f| f.device_scale_factor as f64),
                proxy_local_port: active_proxy_local_port,
                route_loopback_through_proxy: cfg.route_loopback_through_proxy,
                webrtc_leak_protection: cfg.webrtc_leak_protection,
            };
            let _ = prepare_camoufox_user_js(user_data_dir, &cf_opts)?;
        } else {
            let _ = prepare_profile_preferences(
                user_data_dir,
                cfg.webrtc_leak_protection,
                (!merged_prefs.is_empty()).then_some(&merged_prefs),
            )?;
        }

        if let Some(st) = storage {
            let prefs_bytes = if is_gecko {
                std::fs::read(user_data_dir.join("user.js")).unwrap_or_default()
            } else {
                std::fs::read(user_data_dir.join("Default\\Preferences")).unwrap_or_default()
            };
            let _ = st.record_config_integrity(&format!("prefs:{profile_id}"), &prefs_bytes);
            if let Some(plan) = &fp_plan {
                let _ = st.record_audit(
                    profile_id,
                    "fingerprint_plan_applied",
                    &serde_json::json!({
                        "seed": plan.v2_kernel_patch.seed,
                        "preset_locale": effective_fp.as_ref().map(|f| &f.locale),
                        "geoip_aligned": aligned_geo,
                        "v2_hook_schema": plan.v2_kernel_patch.schema_version,
                    }),
                );
            } else if let Some(cf) = &camoufox_payload {
                let _ = st.record_audit(
                    profile_id,
                    "camoufox_v2_fingerprint_applied",
                    &serde_json::json!({
                        "timezone": cf.config.get("timezone"),
                        "canvas_aa_offset": cf.canvas_aa_offset,
                        "audio_sample_rate": cf.audio_sample_rate,
                        "geoip_aligned": aligned_geo,
                        "addons_count": cfg.addon_paths.len(),
                    }),
                );
            }
        }

        // Step C: create private non-inheritable Job Object with KILL_ON_JOB_CLOSE
        let outer_job_present = JobObject::is_current_process_in_any_job().unwrap_or(false);
        let job = JobObject::create_kill_on_close()?;

        // Step D: CreateProcessW(CREATE_SUSPENDED, bInheritHandles=FALSE) -> Assign -> IsProcessInJob -> verify suspended -> ResumeThread
        let bin_path = PathBuf::from(&kernel.binary_path);
        let mut merged_env = Vec::new();
        if let Some(plan) = &fp_plan {
            merged_env.extend(plan.extra_env.clone());
        }
        if let Some(cf) = &camoufox_payload {
            merged_env.extend(cf.env_vars.clone());
        }
        merged_env.extend(cfg.extra_env.clone());
        if is_gecko {
            check_camoufox_forbidden_env(&merged_env)?;
        }
        let env_slice = (!merged_env.is_empty()).then_some(merged_env.as_slice());
        let suspended = spawn_suspended_with_env(&job, &bin_path, &args, None, None, env_slice)?;
        if !suspended.was_in_job_before_resume {
            return Err(DomainError::new(
                ErrorCode::NotInJobAfterAssign,
                "child was not in job before ResumeThread",
            ));
        }
        let browser_child = suspended.verify_suspended_and_resume()?;
        let launched_at = Instant::now();

        if let Some(st) = storage {
            let rec = ProfileRecord {
                profile_id: profile_id.to_string(),
                name: profile_name.to_string(),
                user_data_dir: user_data_dir.to_string_lossy().into_owned(),
                state: jjh_domain::ProfileState::Starting,
                process_state: ProcessState::Running,
                browser_pid: Some(browser_child.pid),
                browser_creation_time_100ns: Some(browser_child.creation_time_100ns),
                kernel: Some(kernel.clone()),
                updated_at_epoch_ms: epoch_ms_now(),
            };
            let _ = st.upsert_profile(&rec);
            let _ = st.record_audit(
                profile_id,
                "launched_suspended_bound_resumed",
                &serde_json::json!({
                    "browser_pid": browser_child.pid,
                    "browser_kind": kernel.browser_kind,
                    "version": kernel.version,
                    "resume_prev_suspend": browser_child.resume_prev_suspend_count,
                    "outer_job_present": outer_job_present
                }),
            );
        }

        // Step E: Poll QueryInformationJobObject every 100ms until Browser+GPU+(Renderer|Utility) stable for `stabilize_ms`
        let deadline = Instant::now() + Duration::from_millis(tree_timeout_ms.max(3000));
        let mut stable_since: Option<Instant> = None;
        let mut all_expansions = Vec::new();
        #[allow(unused_assignments)]
        let mut last_snapshot: Vec<ProcessIdentity> = Vec::new();

        loop {
            if wait_for_process_exit(&browser_child.process_handle, 0)? {
                return Err(DomainError::new(
                    ErrorCode::ProcessTreeTimeout,
                    format!(
                        "browser root pid {} exited prematurely before stabilizing",
                        browser_child.pid
                    ),
                ));
            }

            // Use small initial capacity (2) to exercise real ERROR_MORE_DATA expansion during polling
            let q = job.query_process_ids(2)?;
            if !q.expansion_events.is_empty() && all_expansions.is_empty() {
                all_expansions = q.expansion_events.clone();
            }

            let mut snap = Vec::with_capacity(q.pids.len());
            let mut has_browser = false;
            let mut has_gpu = false;
            let mut has_renderer_or_utility = false;

            for &pid in &q.pids {
                let Ok(h) = open_process_limited(pid, false) else {
                    continue;
                };
                let ctime = query_process_creation_time_100ns(&h).unwrap_or(0);
                let exe = query_process_image_name(&h)
                    .ok()
                    .and_then(|p| {
                        Path::new(&p)
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                    })
                    .unwrap_or_else(|| "unknown".to_string());
                let cmd = query_process_command_line(&h).ok().flatten();
                let role = classify_browser_role(
                    kernel.browser_kind,
                    pid,
                    browser_child.pid,
                    cmd.as_deref(),
                );
                let in_job = job.is_process_in_job(&h).unwrap_or(false);

                match role {
                    ProcessRole::Browser => has_browser = true,
                    ProcessRole::Gpu => has_gpu = true,
                    ProcessRole::Renderer | ProcessRole::Utility | ProcessRole::NetworkService => {
                        has_renderer_or_utility = true;
                    }
                    _ => {}
                }

                snap.push(ProcessIdentity {
                    pid,
                    parent_pid: None,
                    creation_time_100ns: ctime,
                    role,
                    exe_name: exe,
                    in_job,
                    command_line_hint: cmd.map(|s| s.chars().take(160).collect()),
                });
            }

            last_snapshot = snap;
            let roles_ok = if is_gecko {
                has_browser && has_renderer_or_utility
            } else {
                has_browser && has_gpu && has_renderer_or_utility
            };
            if roles_ok {
                let started = stable_since.get_or_insert_with(Instant::now);
                if started.elapsed() >= Duration::from_millis(stabilize_ms) {
                    break;
                }
            } else {
                stable_since = None;
            }

            if Instant::now() >= deadline {
                return Err(DomainError::new(
                    ErrorCode::ProcessTreeTimeout,
                    format!(
                        "timed out after {}ms waiting for Browser+GPU+(Renderer/Utility) stability; observed {} procs (browser={}, gpu={}, worker={})",
                        tree_timeout_ms,
                        last_snapshot.len(),
                        has_browser,
                        has_gpu,
                        has_renderer_or_utility
                    ),
                ));
            }
            std::thread::sleep(Duration::from_millis(100));
        }

        // Collect real Windows TokenIntegrityLevel & TokenIsAppContainer evidence for Renderer/Utility processes
        let mut sandbox_evidences = Vec::new();
        let now = epoch_ms_now();
        for p in &last_snapshot {
            if matches!(
                p.role,
                ProcessRole::Renderer | ProcessRole::Utility | ProcessRole::NetworkService
            ) {
                if let Ok(ev) = inspect_process_sandbox_token(p.pid, p.role, &kernel.version, now) {
                    sandbox_evidences.push(ev);
                }
            }
        }

        if let Some(st) = storage {
            let rec = ProfileRecord {
                profile_id: profile_id.to_string(),
                name: profile_name.to_string(),
                user_data_dir: user_data_dir.to_string_lossy().into_owned(),
                state: jjh_domain::ProfileState::Running,
                process_state: ProcessState::Running,
                browser_pid: Some(browser_child.pid),
                browser_creation_time_100ns: Some(browser_child.creation_time_100ns),
                kernel: Some(kernel.clone()),
                updated_at_epoch_ms: now,
            };
            let _ = st.upsert_profile(&rec);
            let _ = st.record_audit(
                profile_id,
                "tree_stabilized",
                &serde_json::json!({
                    "process_count": last_snapshot.len(),
                    "sandbox_verified_count": sandbox_evidences.iter().filter(|e| e.sandbox_verified).count()
                }),
            );
        }

        Ok(ManagedBrowserSession {
            profile_id: profile_id.to_string(),
            user_data_dir: user_data_dir.to_path_buf(),
            kernel,
            job,
            _profile_lock: lock,
            proxy_bridge,
            proxy_local_port: active_proxy_local_port,
            proxy_summary,
            browser_child,
            launched_at,
            outer_job_present,
            initial_expansion_events: all_expansions,
            stable_processes: last_snapshot,
            sandbox_evidences,
        })
    }

    pub fn build_tree_report(
        session: &ManagedBrowserSession,
    ) -> Result<TreeSnapshotReport, DomainError> {
        let self_pid = std::process::id();
        let self_h = open_process_limited(self_pid, false)?;
        let daemon_ctime = query_process_creation_time_100ns(&self_h)?;

        // Refresh latest Job PID snapshot right before reporting
        let q = session.job.query_process_ids(2)?;
        let mut by_pid: HashMap<u32, ProcessIdentity> = session
            .stable_processes
            .iter()
            .cloned()
            .map(|p| (p.pid, p))
            .collect();
        let mut current = Vec::new();
        for pid in q.pids {
            if let Some(existing) = by_pid.remove(&pid) {
                current.push(existing);
            } else if let Ok(h) = open_process_limited(pid, false) {
                let ctime = query_process_creation_time_100ns(&h).unwrap_or(0);
                let exe = query_process_image_name(&h)
                    .ok()
                    .and_then(|p| {
                        Path::new(&p)
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                    })
                    .unwrap_or_else(|| "unknown".into());
                let cmd = query_process_command_line(&h).ok().flatten();
                let role = classify_browser_role(
                    session.kernel.browser_kind,
                    pid,
                    session.browser_child.pid,
                    cmd.as_deref(),
                );
                current.push(ProcessIdentity {
                    pid,
                    parent_pid: None,
                    creation_time_100ns: ctime,
                    role,
                    exe_name: exe,
                    in_job: session.job.is_process_in_job(&h).unwrap_or(false),
                    command_line_hint: cmd.map(|s| s.chars().take(160).collect()),
                });
            }
        }

        let mut expansions = session.initial_expansion_events.clone();
        if expansions.is_empty() {
            expansions = q.expansion_events;
        }

        Ok(TreeSnapshotReport {
            daemon_pid: self_pid,
            daemon_creation_time_100ns: daemon_ctime,
            browser_pid: session.browser_child.pid,
            browser_creation_time_100ns: session.browser_child.creation_time_100ns,
            browser_kind: session.kernel.browser_kind,
            browser_version: session.kernel.version.clone(),
            user_data_dir: session.user_data_dir.to_string_lossy().into_owned(),
            jjh_lock_path: session._profile_lock.path().to_string_lossy().into_owned(),
            outer_job_present: session.outer_job_present,
            inner_job_active: session.job.verify_kill_on_close_enabled().unwrap_or(false),
            job_expansion_events: expansions,
            proxy_local_port: session.proxy_local_port,
            proxy_summary: session.proxy_summary.clone(),
            processes: current,
            sandbox_evidences: session.sandbox_evidences.clone(),
        })
    }

    /// Gracefully closes browser via EnumWindows + WM_CLOSE only (NEVER TerminateJobObject).
    pub fn graceful_wm_close(
        session: ManagedBrowserSession,
        timeout_ms: u32,
        storage: Option<&Storage>,
    ) -> Result<(usize, usize, bool), DomainError> {
        let ManagedBrowserSession {
            profile_id,
            user_data_dir,
            kernel,
            job,
            _profile_lock,
            proxy_bridge,
            proxy_local_port: _,
            proxy_summary: _,
            browser_child,
            launched_at,
            outer_job_present: _,
            initial_expansion_events: _,
            stable_processes: _,
            sandbox_evidences: _,
        } = session;

        // Firefox/Camoufox 142 runs XPIProvider + BuiltInThemes asynchronously during
        // `browser-idle-startup` (~2-4s after window creation). Sending WM_CLOSE before
        // `browser-idle-startup` finishes can trigger an XPIProvider AsyncShutdown deadlock
        // in `quit-application`. Wait until the browser has been alive >= 7.5s before sending
        // the first WM_CLOSE so Gecko completes idle startup and exits cleanly in <1s.
        const GECKO_IDLE_STARTUP_GUARD_MS: u64 = 7500;
        let is_gecko = kernel.browser_kind.is_gecko();
        if is_gecko {
            let min_ready = Duration::from_millis(GECKO_IDLE_STARTUP_GUARD_MS);
            while launched_at.elapsed() < min_ready {
                if wait_for_process_exit(&browser_child.process_handle, 100)?
                    && job.query_process_ids(16)?.pids.is_empty()
                {
                    break;
                }
            }
        }

        let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(2000) as u64);
        let mut total_sent = 0usize;
        let mut last_send_at: Option<Instant> = None;

        loop {
            let job_q = job.query_process_ids(16)?;
            let mut target_pids = job_q.pids.clone();
            if !target_pids.contains(&browser_child.pid) {
                target_pids.push(browser_child.pid);
            }

            let should_send =
                last_send_at.is_none_or(|t| t.elapsed() >= Duration::from_millis(1200));
            if should_send {
                let all_wins = enum_top_level_windows_for_pids(&target_pids);
                let wins = select_wm_close_targets(&all_wins);
                if !wins.is_empty() {
                    total_sent += send_wm_close_to_windows(&wins, 4000);
                    last_send_at = Some(Instant::now());
                }
            }

            let root_exited = wait_for_process_exit(&browser_child.process_handle, 150)?;
            let remaining = job.query_process_ids(16)?.pids.len();
            if root_exited && remaining == 0 {
                break;
            }
            if Instant::now() >= deadline {
                // Record failure; do NOT use TerminateJobObject to fake normal close!
                // Simply report WindowCloseTimeout. Caller/test cleanup handles leftovers explicitly if any.
                drop(_profile_lock);
                return Err(DomainError::new(
                    ErrorCode::WindowCloseTimeout,
                    format!(
                        "WM_CLOSE timed out after {timeout_ms}ms (wm_close_sent={total_sent}, remaining_job_pids={remaining}, root_exited={root_exited})"
                    ),
                ));
            }
            std::thread::sleep(Duration::from_millis(120));
        }

        // Release JJH exclusive profile lock & stop proxy bridge explicitly after browser tree exits
        drop(proxy_bridge);
        drop(_profile_lock);
        let locks = inspect_profile_locks(&user_data_dir);
        let released = !locks.jjh_lock_held;

        if let Some(st) = storage {
            let _ = st.record_audit(
                &profile_id,
                "wm_close_completed",
                &serde_json::json!({
                    "wm_close_sent": total_sent,
                    "jjh_lock_released": released,
                    "native_lock_files": locks.chromium_native_lock_files,
                }),
            );
        }

        if !released {
            return Err(DomainError::new(
                ErrorCode::ProfileLockNotReleased,
                "jjh.profile.lock remained locked after WM_CLOSE exit",
            ));
        }
        Ok((total_sent, 0, true))
    }
}

pub fn describe_browser_kind(k: BrowserKind) -> &'static str {
    match k {
        BrowserKind::GoogleChrome => "GoogleChrome",
        BrowserKind::UpstreamChromium => "UpstreamChromium",
        BrowserKind::MicrosoftEdge => "MicrosoftEdge (compat)",
        BrowserKind::Camoufox => "Camoufox (V2 C++ Anti-Detect)",
        BrowserKind::ThirdPartyChromiumFork => "ThirdPartyChromiumFork",
    }
}
