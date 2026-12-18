use crate::token::constant_time_eq;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use jjh_backup::{export_encrypted_backup, import_encrypted_backup, import_encrypted_backup_bytes};
use jjh_domain::{BrowserKind, DomainError, ErrorCode, KernelChoice, TreeSnapshotReport};
use jjh_fingerprint::{
    build_camoufox_fingerprint_payload, hardware_templates, validate_fingerprint,
    FingerprintApplier, FingerprintProfile, KernelCapability, LayeredFingerprintEngine,
};
use jjh_kernel::{inspect_antigravity, CamoufoxAdapter, KernelAdapter, OfficialChromiumAdapter};
use jjh_platform_win::toolhelp_process_snapshot;
use jjh_profile::{
    delete_addon, discover_daemon_exe_next_to_self, install_addon_xpi_bytes, list_installed_addons,
    resolve_addon_paths_for_profile, CreateProfileRequest, ProfileEntry, ProfileFilter,
    ProfileFleet, ProfileManager, RecoveryReport, UpdateProfileRequest,
};
use jjh_proxy::{
    ensure_geoip_db, lookup_ip_geo, parse_proxy_line, preflight_proxy, GeoDbStatus,
    UpstreamProxyConfig,
};
use jjh_sync::{find_sync_window_for_pid, SyncCoordinator};
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;

#[derive(RustEmbed)]
#[folder = "assets/"]
struct WebAssets;

#[derive(Clone)]
pub struct AppState {
    pub mgr: Arc<ProfileManager>,
    pub fleet: ProfileFleet,
    pub sync: SyncCoordinator,
    pub auth_token: String,
    pub allow_edge_compat: bool,
    pub data_dir: PathBuf,
    pub last_recovery: Arc<std::sync::Mutex<RecoveryReport>>,
    pub geo_db_status: Arc<std::sync::Mutex<GeoDbStatus>>,
    pub bound_port: Arc<AtomicU16>,
    pub custom_antigravity_exe: Arc<std::sync::Mutex<Option<PathBuf>>>,
}

impl AppState {
    pub fn build(
        data_dir: PathBuf,
        auth_token: String,
        allow_edge_compat: bool,
        daemon_exe: Option<PathBuf>,
    ) -> Result<Self, DomainError> {
        let mgr = ProfileManager::open(&data_dir)?;
        let recovery = mgr.reconcile_startup_state()?;
        let geo_status = ensure_geoip_db(mgr.data_root(), false);
        let daemon = match daemon_exe {
            Some(p) => p,
            None => discover_daemon_exe_next_to_self()?,
        };
        let fleet = ProfileFleet::new(daemon, allow_edge_compat);
        Ok(Self {
            mgr: Arc::new(mgr),
            fleet,
            sync: SyncCoordinator::new(),
            auth_token,
            allow_edge_compat,
            data_dir,
            last_recovery: Arc::new(std::sync::Mutex::new(recovery)),
            geo_db_status: Arc::new(std::sync::Mutex::new(geo_status)),
            bound_port: Arc::new(AtomicU16::new(0)),
            custom_antigravity_exe: Arc::new(std::sync::Mutex::new(None)),
        })
    }
}

fn json_err(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    (
        status,
        Json(serde_json::json!({
            "ok": false,
            "error_code": code,
            "message": message.into(),
        })),
    )
        .into_response()
}

fn domain_err_response(e: DomainError) -> Response {
    let status = match e.code {
        ErrorCode::ProfileLocked => StatusCode::CONFLICT,
        ErrorCode::FingerprintConsistencyError
        | ErrorCode::InvalidTransition
        | ErrorCode::UnsafeLaunchArgument
        | ErrorCode::GeoIpError
        | ErrorCode::SyncError => StatusCode::BAD_REQUEST,
        ErrorCode::BackupAuthFailed => StatusCode::UNAUTHORIZED,
        ErrorCode::CookieAppBoundUnsupported => StatusCode::UNPROCESSABLE_ENTITY,
        ErrorCode::ProxyPreflightFailed => StatusCode::BAD_GATEWAY,
        ErrorCode::BrowserNotInstalled | ErrorCode::KernelTrustFailed => {
            StatusCode::PRECONDITION_FAILED
        }
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    json_err(status, &format!("{:?}", e.code), e.to_string())
}

async fn api_auth_middleware(
    State(st): State<AppState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let headers = req.headers();
    // CSRF guard: if browser attached Origin, permit strictly loopback origins matching bound port
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        let p = st.bound_port.load(Ordering::Relaxed);
        let allowed_127 = format!("http://127.0.0.1:{p}");
        let allowed_loc = format!("http://localhost:{p}");
        let ok_origin = if p == 0 {
            origin.starts_with("http://127.0.0.1") || origin.starts_with("http://localhost")
        } else {
            origin == allowed_127 || origin == allowed_loc
        };
        if !ok_origin {
            return json_err(
                StatusCode::FORBIDDEN,
                "ForbiddenOrigin",
                "cross-origin API access denied",
            );
        }
    }

    let provided = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));

    match provided {
        Some(tok) if constant_time_eq(tok.as_bytes(), st.auth_token.as_bytes()) => {
            next.run(req).await
        }
        _ => json_err(
            StatusCode::UNAUTHORIZED,
            "Unauthorized",
            "missing or invalid bearer token",
        ),
    }
}

pub fn build_router(state: AppState) -> Router {
    let api = Router::new()
        .route("/diagnostics", get(get_diagnostics))
        .route("/profiles", get(list_profiles).post(create_profile))
        .route("/profiles/recover", post(recover_profiles))
        .route("/profiles/batch/start", post(batch_start))
        .route("/profiles/batch/stop", post(batch_stop))
        .route(
            "/profiles/:id",
            get(get_profile).put(update_profile).delete(delete_profile),
        )
        .route("/profiles/:id/clone", post(clone_profile))
        .route("/profiles/:id/archive", post(archive_profile))
        .route("/profiles/:id/start", post(start_profile))
        .route("/profiles/:id/stop", post(stop_profile))
        .route("/profiles/:id/open-url", post(open_url_route))
        .route(
            "/profiles/:id/workspace/status",
            get(workspace_status_route),
        )
        .route("/profiles/:id/workspace/start", post(workspace_start_route))
        .route("/profiles/:id/workspace/stop", post(workspace_stop_route))
        .route(
            "/profiles/:id/workspace/force-kill",
            post(workspace_force_kill_route),
        )
        .route(
            "/profiles/:id/antigravity/start",
            post(antigravity_start_route),
        )
        .route(
            "/profiles/:id/antigravity/stop",
            post(antigravity_stop_route),
        )
        .route(
            "/profiles/:id/antigravity/force-kill",
            post(antigravity_force_kill_route),
        )
        .route("/companion/discover", get(companion_discover_route))
        .route("/companion/verify", post(companion_verify_route))
        .route("/profiles/:id/cookies/import", post(import_cookies))
        .route("/profiles/:id/cookies/export", get(export_cookies))
        .route("/profiles/:id/cookies/probe", get(probe_cookies))
        .route("/proxy/test", post(test_proxy))
        .route("/proxy/parse-and-test", post(parse_and_test_proxy))
        .route("/fingerprint/preview", post(preview_fingerprint))
        .route("/geoip/ensure", post(ensure_geoip_route))
        .route("/geoip/lookup", get(geoip_lookup_route))
        .route("/kernels/status", get(kernels_status_route))
        .route("/addons", get(list_addons_route))
        .route("/addons/install", post(install_addon_route))
        .route("/addons/:id", delete(delete_addon_route))
        .route("/sync/status", get(sync_status_route))
        .route("/sync/start", post(sync_start_route))
        .route("/sync/stop", post(sync_stop_route))
        .route("/backup/export", post(backup_export_route))
        .route("/backup/import", post(backup_import_route))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            api_auth_middleware,
        ));

    Router::new()
        .route("/", get(serve_index))
        .nest("/api", api)
        .with_state(state)
}

async fn serve_index() -> impl IntoResponse {
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    headers.insert(
        header::X_FRAME_OPTIONS,
        "DENY".parse().expect("header value"),
    );
    let html = WebAssets::get("index.html")
        .map(|f| String::from_utf8_lossy(f.data.as_ref()).into_owned())
        .unwrap_or_else(|| "<h1>Missing assets/index.html</h1>".to_string());
    (headers, Html(html))
}

#[derive(Deserialize)]
struct ListQuery {
    group: Option<String>,
    q: Option<String>,
    archived: Option<bool>,
}

async fn list_profiles(State(st): State<AppState>, Query(q): Query<ListQuery>) -> Response {
    let all = match st.mgr.list_profiles(&ProfileFilter {
        include_archived: true,
        ..ProfileFilter::default()
    }) {
        Ok(v) => v,
        Err(e) => return domain_err_response(e),
    };
    let groups: Vec<String> = all
        .iter()
        .map(|p| p.group_name.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let filtered = match st.mgr.list_profiles(&ProfileFilter {
        group_name: q.group,
        query: q.q,
        include_archived: q.archived.unwrap_or(false),
    }) {
        Ok(v) => v,
        Err(e) => return domain_err_response(e),
    };
    let sanitized: Vec<ProfileEntry> = filtered.iter().map(ProfileEntry::sanitized).collect();
    let workspaces: std::collections::HashMap<String, jjh_profile::WorkspaceStatusReport> =
        filtered
            .iter()
            .map(|p| {
                (
                    p.profile_id.clone(),
                    st.fleet.workspace_status(&st.mgr, &p.profile_id),
                )
            })
            .collect();
    let custom_exe = st
        .custom_antigravity_exe
        .lock()
        .expect("custom exe lock")
        .clone();
    let antigravity_status = inspect_antigravity(custom_exe.as_deref());
    let presets: Vec<_> = FingerprintProfile::preset_catalog()
        .into_iter()
        .enumerate()
        .map(|(idx, (id, locale, tz))| {
            serde_json::json!({
                "index": idx,
                "id": id,
                "locale": locale,
                "timezone_id": tz,
            })
        })
        .collect();
    Json(serde_json::json!({
        "ok": true,
        "profiles": sanitized,
        "workspaces": workspaces,
        "antigravity_status": antigravity_status,
        "groups": groups,
        "presets": presets,
        "hardware_template_count": hardware_templates().len(),
        "active_count": st.fleet.active_count(),
        "sync_status": st.sync.status(),
        "geo_db_status": st.geo_db_status.lock().expect("geo status lock").clone(),
    }))
    .into_response()
}

async fn get_profile(State(st): State<AppState>, Path(id): Path<String>) -> Response {
    match st.mgr.get_profile(&id) {
        Ok(p) => Json(serde_json::json!({ "ok": true, "profile": p.sanitized() })).into_response(),
        Err(e) => domain_err_response(e),
    }
}

async fn create_profile(
    State(st): State<AppState>,
    Json(req): Json<CreateProfileRequest>,
) -> Response {
    if let Some(ref fp) = req.fingerprint {
        if let Err(e) = validate_fingerprint(fp, None) {
            return domain_err_response(e);
        }
    }
    match st.mgr.create_profile(req) {
        Ok(p) => (
            StatusCode::CREATED,
            Json(serde_json::json!({ "ok": true, "profile": p.sanitized() })),
        )
            .into_response(),
        Err(e) => domain_err_response(e),
    }
}

async fn update_profile(
    State(st): State<AppState>,
    Path(id): Path<String>,
    Json(mut req): Json<UpdateProfileRequest>,
) -> Response {
    let existing = match st.mgr.get_profile(&id) {
        Ok(p) => p,
        Err(e) => return domain_err_response(e),
    };
    if let Some(ref fp) = req.fingerprint {
        if let Err(e) = validate_fingerprint(fp, None) {
            return domain_err_response(e);
        }
    }
    // Preserve sealed password if caller submitted redacted "***" placeholder unchanged
    if let Some(Some(ref mut proxy_cfg)) = req.proxy {
        if proxy_cfg.password.as_deref() == Some("***") {
            proxy_cfg.password = existing.proxy.and_then(|ep| ep.password);
        }
    }
    match st.mgr.update_profile(&id, req) {
        Ok(p) => Json(serde_json::json!({ "ok": true, "profile": p.sanitized() })).into_response(),
        Err(e) => domain_err_response(e),
    }
}

async fn delete_profile(State(st): State<AppState>, Path(id): Path<String>) -> Response {
    match st.mgr.delete_profile(&id) {
        Ok(()) => Json(serde_json::json!({ "ok": true, "deleted_id": id })).into_response(),
        Err(e) => domain_err_response(e),
    }
}

#[derive(Deserialize)]
struct ClonePayload {
    new_id: Option<String>,
    new_name: String,
    reset_seed: Option<u64>,
    #[serde(default = "default_true")]
    copy_user_data: bool,
}
fn default_true() -> bool {
    true
}

async fn clone_profile(
    State(st): State<AppState>,
    Path(id): Path<String>,
    Json(body): Json<ClonePayload>,
) -> Response {
    match st.mgr.clone_profile(
        &id,
        body.new_id,
        body.new_name,
        body.reset_seed,
        body.copy_user_data,
    ) {
        Ok(p) => (
            StatusCode::CREATED,
            Json(serde_json::json!({ "ok": true, "profile": p.sanitized() })),
        )
            .into_response(),
        Err(e) => domain_err_response(e),
    }
}

#[derive(Deserialize)]
struct ArchivePayload {
    archived: bool,
}

async fn archive_profile(
    State(st): State<AppState>,
    Path(id): Path<String>,
    Json(body): Json<ArchivePayload>,
) -> Response {
    match st.mgr.update_profile(
        &id,
        UpdateProfileRequest {
            archived: Some(body.archived),
            ..UpdateProfileRequest::default()
        },
    ) {
        Ok(p) => Json(serde_json::json!({ "ok": true, "profile": p.sanitized() })).into_response(),
        Err(e) => domain_err_response(e),
    }
}

#[derive(Deserialize, Default)]
struct StartPayload {
    override_url: Option<String>,
    #[serde(default)]
    route_loopback_through_proxy: bool,
    stabilize_ms: Option<u64>,
}

async fn start_profile(
    State(st): State<AppState>,
    Path(id): Path<String>,
    body: Option<Json<StartPayload>>,
) -> Response {
    let cfg = body.map(|b| b.0).unwrap_or_default();
    let mgr = st.mgr.clone();
    let fleet = st.fleet.clone();
    let stab = cfg.stabilize_ms.unwrap_or(1800);
    let url = cfg.override_url.clone();
    let route_lb = cfg.route_loopback_through_proxy;
    let id_clone = id.clone();

    let res = tokio::task::spawn_blocking(move || {
        fleet.start_profile(&mgr, &id_clone, url.as_deref(), route_lb, stab)
    })
    .await;
    match res {
        Ok(Ok(rep)) => Json(serde_json::json!({ "ok": true, "report": rep })).into_response(),
        Ok(Err(e)) => domain_err_response(e),
        Err(e) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "JoinError",
            e.to_string(),
        ),
    }
}

async fn stop_profile(State(st): State<AppState>, Path(id): Path<String>) -> Response {
    let mgr = st.mgr.clone();
    let fleet = st.fleet.clone();
    let id_clone = id.clone();
    let res = tokio::task::spawn_blocking(move || fleet.stop_profile(&mgr, &id_clone, 12000)).await;
    match res {
        Ok(Ok((wm_sent, remaining, lock_rel))) => Json(serde_json::json!({
            "ok": true,
            "profile_id": id,
            "wm_close_sent": wm_sent,
            "remaining_job_pids": remaining,
            "jjh_lock_released": lock_rel,
        }))
        .into_response(),
        Ok(Err(e)) => domain_err_response(e),
        Err(e) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "JoinError",
            e.to_string(),
        ),
    }
}

#[derive(Deserialize)]
struct BatchIdsPayload {
    profile_ids: Vec<String>,
}

async fn batch_start(State(st): State<AppState>, Json(body): Json<BatchIdsPayload>) -> Response {
    let mgr = st.mgr.clone();
    let fleet = st.fleet.clone();
    let ids = body.profile_ids;
    let res = tokio::task::spawn_blocking(move || {
        let mut results = Vec::new();
        for id in ids {
            match fleet.start_profile(&mgr, &id, None, false, 1800) {
                Ok(rep) => results.push(serde_json::json!({"profile_id": id, "ok": true, "browser_pid": rep.browser_pid, "proxy_port": rep.proxy_local_port})),
                Err(e) => results.push(serde_json::json!({"profile_id": id, "ok": false, "error": e.to_string()})),
            }
        }
        results
    })
    .await;
    match res {
        Ok(results) => Json(serde_json::json!({ "ok": true, "results": results })).into_response(),
        Err(e) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "JoinError",
            e.to_string(),
        ),
    }
}

async fn batch_stop(State(st): State<AppState>, Json(body): Json<BatchIdsPayload>) -> Response {
    let mgr = st.mgr.clone();
    let fleet = st.fleet.clone();
    let ids = body.profile_ids;
    let res = tokio::task::spawn_blocking(move || {
        let mut results = Vec::new();
        for id in ids {
            match fleet.stop_profile(&mgr, &id, 12000) {
                Ok((sent, rem, rel)) => results.push(serde_json::json!({"profile_id": id, "ok": true, "wm_sent": sent, "remaining": rem, "lock_released": rel})),
                Err(e) => results.push(serde_json::json!({"profile_id": id, "ok": false, "error": e.to_string()})),
            }
        }
        results
    })
    .await;
    match res {
        Ok(results) => Json(serde_json::json!({ "ok": true, "results": results })).into_response(),
        Err(e) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "JoinError",
            e.to_string(),
        ),
    }
}

async fn recover_profiles(State(st): State<AppState>) -> Response {
    match st.mgr.reconcile_startup_state() {
        Ok(rep) => {
            *st.last_recovery.lock().expect("recovery lock") = rep.clone();
            Json(serde_json::json!({ "ok": true, "recovery": rep })).into_response()
        }
        Err(e) => domain_err_response(e),
    }
}

#[derive(Deserialize)]
struct ProxyTestPayload {
    profile_id: Option<String>,
    proxy: UpstreamProxyConfig,
}

async fn test_proxy(
    State(st): State<AppState>,
    Json(mut body): Json<ProxyTestPayload>,
) -> Response {
    if body.proxy.password.as_deref() == Some("***") {
        if let Some(pid) = &body.profile_id {
            if let Ok(p) = st.mgr.get_profile(pid) {
                body.proxy.password = p.proxy.and_then(|pr| pr.password);
            }
        }
    }
    let cfg = body.proxy;
    let data_root = st.mgr.data_root().to_path_buf();
    let res = tokio::task::spawn_blocking(move || preflight_proxy(&cfg, 5000)).await;
    match res {
        Ok(Ok(rep)) => {
            let geo = rep
                .egress_ip
                .as_deref()
                .and_then(|ip| lookup_ip_geo(&data_root, ip).ok());
            Json(serde_json::json!({ "ok": true, "report": rep, "geo": geo })).into_response()
        }
        Ok(Err(e)) => Json(serde_json::json!({ "ok": false, "error_code": format!("{:?}", e.code), "message": e.to_string() })).into_response(),
        Err(e) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "JoinError",
            e.to_string(),
        ),
    }
}

#[derive(Deserialize)]
struct FingerprintPreviewPayload {
    seed: Option<u64>,
    preset_idx: Option<usize>,
    #[serde(default)]
    use_hardware_templates: bool,
    template_idx: Option<usize>,
    #[serde(default)]
    auto_geo_align: bool,
    geo_ip: Option<String>,
    fingerprint: Option<FingerprintProfile>,
    #[serde(default)]
    kernel_choice: KernelChoice,
    #[serde(default)]
    addon_ids: Vec<String>,
}

async fn preview_fingerprint(
    State(st): State<AppState>,
    Json(body): Json<FingerprintPreviewPayload>,
) -> Response {
    let mut fp = body.fingerprint.unwrap_or_else(|| {
        let seed = body.seed.unwrap_or(1001);
        if body.use_hardware_templates || body.preset_idx.is_none() {
            let mut derived = FingerprintProfile::from_hardware_template(seed, body.template_idx);
            derived.auto_geo_align = body.auto_geo_align;
            derived
        } else {
            let mut derived = FingerprintProfile::from_seed_and_preset(seed, body.preset_idx);
            derived.auto_geo_align = body.auto_geo_align;
            derived
        }
    });
    let mut matched_geo = None;
    if let Some(ip) = &body.geo_ip {
        if let Ok(g) = lookup_ip_geo(st.mgr.data_root(), ip) {
            fp.apply_geo_alignment(&g);
            matched_geo = Some(g);
        }
    }
    let addon_paths = resolve_addon_paths_for_profile(st.mgr.data_root(), &body.addon_ids);
    let camoufox_payload = if body.kernel_choice == KernelChoice::CamoufoxV2 {
        build_camoufox_fingerprint_payload(&fp, &addon_paths, body.geo_ip.as_deref()).ok()
    } else {
        None
    };
    let kernel_capability = match body.kernel_choice {
        KernelChoice::CamoufoxV2 => {
            KernelCapability::probe_for(BrowserKind::Camoufox, "142.0.1-fork.26")
        }
        KernelChoice::EdgeCompat => KernelCapability::probe_for(BrowserKind::MicrosoftEdge, "157"),
    };
    match LayeredFingerprintEngine.build_plan(&fp, None) {
        Ok(plan) => Json(serde_json::json!({
            "ok": true,
            "fingerprint": fp,
            "geo": matched_geo,
            "warnings": plan.consistency_warnings,
            "header_rules": plan.header_rules,
            "v2_hook_patch": plan.v2_kernel_patch,
            "camoufox_payload": camoufox_payload,
            "kernel_capability": kernel_capability,
            "capability_badge": kernel_capability.summary_badge(),
        }))
        .into_response(),
        Err(e) => domain_err_response(e),
    }
}

#[derive(Deserialize)]
struct CookieImportPayload {
    format: String,
    payload: String,
}

async fn import_cookies(
    State(st): State<AppState>,
    Path(id): Path<String>,
    Json(body): Json<CookieImportPayload>,
) -> Response {
    match st.mgr.import_cookies_text(&id, &body.format, &body.payload) {
        Ok((count, probe)) => Json(serde_json::json!({
            "ok": true,
            "imported_count": count,
            "probe": probe,
        }))
        .into_response(),
        Err(e) => domain_err_response(e),
    }
}

#[derive(Deserialize)]
struct CookieExportQuery {
    format: Option<String>,
}

async fn export_cookies(
    State(st): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<CookieExportQuery>,
) -> Response {
    let fmt = q.format.unwrap_or_else(|| "json".to_string());
    match st.mgr.export_cookies_text(&id, &fmt) {
        Ok((items, text, probe)) => Json(serde_json::json!({
            "ok": true,
            "count": items.len(),
            "format": fmt,
            "text": text,
            "probe": probe,
        }))
        .into_response(),
        Err(e) => domain_err_response(e),
    }
}

async fn probe_cookies(State(st): State<AppState>, Path(id): Path<String>) -> Response {
    match st.mgr.probe_cookies(&id) {
        Ok(probe) => Json(serde_json::json!({ "ok": true, "probe": probe })).into_response(),
        Err(e) => domain_err_response(e),
    }
}

#[derive(Serialize)]
struct ActiveFleetSummary {
    profile_id: String,
    daemon_pid: u32,
    report: TreeSnapshotReport,
}

async fn get_diagnostics(State(st): State<AppState>) -> Response {
    let adapter = OfficialChromiumAdapter;
    let discovered = adapter.discover_all();
    let official_res = adapter.select_target(false);
    let active_res = adapter.select_target(st.allow_edge_compat);
    let capability = active_res
        .as_ref()
        .ok()
        .map(|k| KernelCapability::probe_for(k.browser_kind, &k.version));

    let active_sessions: Vec<ActiveFleetSummary> = st
        .fleet
        .snapshot_active()
        .into_iter()
        .map(|(profile_id, daemon_pid, report)| ActiveFleetSummary {
            profile_id,
            daemon_pid,
            report,
        })
        .collect();

    let host_daemons: Vec<_> = toolhelp_process_snapshot()
        .unwrap_or_default()
        .into_iter()
        .filter(|p| p.exe_name.eq_ignore_ascii_case("jjh-daemon.exe"))
        .map(|p| serde_json::json!({"pid": p.pid, "parent_pid": p.parent_pid}))
        .collect();

    let last_recovery = st.last_recovery.lock().expect("recovery lock").clone();
    let geo_status = st.geo_db_status.lock().expect("geo lock").clone();
    let camoufox_status = CamoufoxAdapter::new(Some(st.mgr.data_root())).inspect_status();
    let camoufox_cap = KernelCapability::probe_for(
        BrowserKind::Camoufox,
        camoufox_status.version.as_deref().unwrap_or("uninstalled"),
    );
    let addons = list_installed_addons(st.mgr.data_root());

    Json(serde_json::json!({
        "ok": true,
        "security_posture": {
            "bind_host": "127.0.0.1",
            "bound_port": st.bound_port.load(Ordering::Relaxed),
            "bearer_auth_required": true,
            "csrf_origin_checked": true,
            "no_sandbox_forbidden": true,
            "moz_disable_sandbox_forbidden": true,
            "remote_cdp_forbidden": true,
            "data_dir": st.data_dir,
        },
        "kernel": {
            "official_chrome_ok": official_res.is_ok(),
            "official_chrome_status": match &official_res {
                Ok(k) => format!("REAL {:?} {}", k.browser_kind, k.version),
                Err(_) => "BLOCKED: Google Chrome / Upstream Chromium not installed (non-elevated user cannot elevate winget)".to_string(),
            },
            "allow_edge_compat": st.allow_edge_compat,
            "active_binding": active_res.ok(),
            "discovered_binaries": discovered,
            "capability_matrix": capability,
            "camoufox": camoufox_status,
            "camoufox_capability_matrix": camoufox_cap,
            "addons": addons,
        },
        "v15_capabilities": {
            "geo_db": geo_status,
            "hardware_template_count": hardware_templates().len(),
            "sync_status": st.sync.status(),
        },
        "active_fleet": active_sessions,
        "host_daemon_processes": host_daemons,
        "last_recovery": last_recovery,
    }))
    .into_response()
}

// === V2.0 Kernel Trust Status & Offline .xpi Addon Routes ===

async fn kernels_status_route(State(st): State<AppState>) -> Response {
    let adapter = OfficialChromiumAdapter;
    let camou_st = CamoufoxAdapter::new(Some(st.mgr.data_root())).inspect_status();
    let camou_cap = KernelCapability::probe_for(
        BrowserKind::Camoufox,
        camou_st.version.as_deref().unwrap_or("not_installed"),
    );
    let edge_res = adapter.select_target(st.allow_edge_compat).ok();
    let edge_cap = edge_res
        .as_ref()
        .map(|b| KernelCapability::probe_for(b.browser_kind, &b.version));
    let addons = list_installed_addons(st.mgr.data_root());
    Json(serde_json::json!({
        "ok": true,
        "edge_compat": {
            "available": edge_res.is_some(),
            "binding": edge_res,
            "capability": edge_cap,
        },
        "camoufox": camou_st,
        "camoufox_capability": camou_cap,
        "addons": addons,
    }))
    .into_response()
}

async fn list_addons_route(State(st): State<AppState>) -> Response {
    let addons = list_installed_addons(st.mgr.data_root());
    Json(serde_json::json!({ "ok": true, "addons": addons })).into_response()
}

#[derive(Deserialize)]
struct InstallAddonPayload {
    filename: String,
    data_base64: String,
    #[serde(default)]
    global_default: bool,
}

async fn install_addon_route(
    State(st): State<AppState>,
    Json(body): Json<InstallAddonPayload>,
) -> Response {
    let bytes = match b64_decode(&body.data_base64) {
        Ok(b) => b,
        Err(e) => return domain_err_response(e),
    };
    match install_addon_xpi_bytes(
        st.mgr.data_root(),
        &body.filename,
        &bytes,
        body.global_default,
    ) {
        Ok(info) => (
            StatusCode::CREATED,
            Json(serde_json::json!({ "ok": true, "addon": info })),
        )
            .into_response(),
        Err(e) => domain_err_response(e),
    }
}

async fn delete_addon_route(State(st): State<AppState>, Path(id): Path<String>) -> Response {
    match delete_addon(st.mgr.data_root(), &id) {
        Ok(()) => Json(serde_json::json!({ "ok": true, "deleted_id": id })).into_response(),
        Err(e) => domain_err_response(e),
    }
}

// === V1.5 GeoIP / Sync / Encrypted Backup Routes ===

fn b64_encode(input: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let t = (b0 << 16) | (b1 << 8) | b2;
        out.push(TBL[((t >> 18) & 0x3f) as usize] as char);
        out.push(TBL[((t >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TBL[((t >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TBL[(t & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn b64_decode(input: &str) -> Result<Vec<u8>, DomainError> {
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
        let cp = chunk[2] == b'=';
        let dp = chunk[3] == b'=';
        let c = if cp {
            0
        } else {
            val(chunk[2]).ok_or_else(|| DomainError::new(ErrorCode::StorageError, "b64"))?
        };
        let d = if dp {
            0
        } else {
            val(chunk[3]).ok_or_else(|| DomainError::new(ErrorCode::StorageError, "b64"))?
        };
        let t = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((t >> 16) & 0xff) as u8);
        if !cp {
            out.push(((t >> 8) & 0xff) as u8);
        }
        if !dp {
            out.push((t & 0xff) as u8);
        }
    }
    Ok(out)
}

async fn ensure_geoip_route(State(st): State<AppState>) -> Response {
    let dir = st.mgr.data_root().to_path_buf();
    let res = tokio::task::spawn_blocking(move || ensure_geoip_db(&dir, true)).await;
    match res {
        Ok(status) => {
            *st.geo_db_status.lock().expect("geo lock") = status.clone();
            Json(serde_json::json!({ "ok": true, "geo_db": status })).into_response()
        }
        Err(e) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "JoinError",
            e.to_string(),
        ),
    }
}

#[derive(Deserialize)]
struct GeoLookupQuery {
    ip: String,
}

async fn geoip_lookup_route(
    State(st): State<AppState>,
    Query(q): Query<GeoLookupQuery>,
) -> Response {
    match lookup_ip_geo(st.mgr.data_root(), &q.ip) {
        Ok(geo) => Json(serde_json::json!({ "ok": true, "geo": geo })).into_response(),
        Err(e) => domain_err_response(e),
    }
}

async fn sync_status_route(State(st): State<AppState>) -> Response {
    Json(serde_json::json!({ "ok": true, "sync": st.sync.status() })).into_response()
}

#[derive(Deserialize)]
struct SyncStartPayload {
    master_profile_id: String,
    follower_profile_ids: Vec<String>,
}

async fn sync_start_route(
    State(st): State<AppState>,
    Json(body): Json<SyncStartPayload>,
) -> Response {
    let active = st.fleet.snapshot_active();
    let find_target = |pid: &str| {
        active
            .iter()
            .find(|(id, _, _)| id == pid)
            .and_then(|(_, _, rep)| find_sync_window_for_pid(rep.browser_pid))
    };
    let Some(master_tgt) = find_target(&body.master_profile_id) else {
        return domain_err_response(DomainError::new(
            ErrorCode::SyncError,
            format!(
                "主控环境 `{}` 未运行或未找到可见窗口",
                body.master_profile_id
            ),
        ));
    };
    let mut followers = Vec::new();
    for fid in &body.follower_profile_ids {
        if fid == &body.master_profile_id {
            continue;
        }
        if let Some(ftgt) = find_target(fid) {
            followers.push((fid.clone(), ftgt));
        }
    }
    match st
        .sync
        .start_sync(body.master_profile_id, master_tgt, followers)
    {
        Ok(snap) => Json(serde_json::json!({ "ok": true, "sync": snap })).into_response(),
        Err(e) => domain_err_response(e),
    }
}

#[derive(Deserialize, Default)]
struct SyncStopPayload {
    reason: Option<String>,
}

async fn sync_stop_route(
    State(st): State<AppState>,
    body: Option<Json<SyncStopPayload>>,
) -> Response {
    let reason = body
        .and_then(|b| b.0.reason)
        .unwrap_or_else(|| "webui_manual_stop".to_string());
    let snap = st.sync.stop_sync(&reason);
    Json(serde_json::json!({ "ok": true, "sync": snap })).into_response()
}

#[derive(Deserialize)]
struct BackupExportPayload {
    #[serde(default)]
    profile_ids: Vec<String>,
    passphrase: String,
    #[serde(default = "default_true")]
    include_user_data_snapshot: bool,
    output_path: Option<String>,
    #[serde(default)]
    return_base64: bool,
}

async fn backup_export_route(
    State(st): State<AppState>,
    Json(body): Json<BackupExportPayload>,
) -> Response {
    let mgr = st.mgr.clone();
    let default_path = st.mgr.data_root().join("backups").join(format!(
        "jjh-snapshot-{}.jjhbak",
        jjh_daemon::epoch_ms_now()
    ));
    let out_path = body
        .output_path
        .as_deref()
        .map(PathBuf::from)
        .unwrap_or(default_path);
    let ret_b64 = body.return_base64;
    let res = tokio::task::spawn_blocking(move || {
        export_encrypted_backup(
            &mgr,
            &body.profile_ids,
            &body.passphrase,
            body.include_user_data_snapshot,
            &out_path,
        )
    })
    .await;
    match res {
        Ok(Ok(rep)) => {
            let file_base64 = if ret_b64 {
                std::fs::read(&rep.output_path).ok().map(|b| b64_encode(&b))
            } else {
                None
            };
            Json(serde_json::json!({
                "ok": true,
                "report": rep,
                "file_base64": file_base64,
            }))
            .into_response()
        }
        Ok(Err(e)) => domain_err_response(e),
        Err(e) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "JoinError",
            e.to_string(),
        ),
    }
}

#[derive(Deserialize)]
struct BackupImportPayload {
    passphrase: String,
    #[serde(default = "default_true")]
    overwrite_existing: bool,
    backup_path: Option<String>,
    data_base64: Option<String>,
}

async fn backup_import_route(
    State(st): State<AppState>,
    Json(body): Json<BackupImportPayload>,
) -> Response {
    let mgr = st.mgr.clone();
    let res = tokio::task::spawn_blocking(move || {
        if let Some(b64) = body.data_base64 {
            let raw = b64_decode(&b64)?;
            import_encrypted_backup_bytes(&mgr, &raw, &body.passphrase, body.overwrite_existing)
        } else if let Some(path) = body.backup_path {
            import_encrypted_backup(
                &mgr,
                PathBuf::from(path).as_path(),
                &body.passphrase,
                body.overwrite_existing,
            )
        } else {
            Err(DomainError::new(
                ErrorCode::StorageError,
                "必须提供 backup_path 或上传 .jjhbak 文件字节 (data_base64)",
            ))
        }
    })
    .await;
    match res {
        Ok(Ok(rep)) => Json(serde_json::json!({ "ok": true, "report": rep })).into_response(),
        Ok(Err(e)) => domain_err_response(e),
        Err(e) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "JoinError",
            e.to_string(),
        ),
    }
}

#[derive(Deserialize)]
struct ParseProxyLinePayload {
    proxy_line: String,
    #[serde(default = "default_true")]
    test_preflight: bool,
}

async fn parse_and_test_proxy(
    State(st): State<AppState>,
    Json(body): Json<ParseProxyLinePayload>,
) -> Response {
    let cfg = match parse_proxy_line(&body.proxy_line) {
        Ok(c) => c,
        Err(msg) => return json_err(StatusCode::BAD_REQUEST, "InvalidProxyLine", msg),
    };
    let sanitized_proxy = UpstreamProxyConfig {
        password: cfg.password.as_ref().map(|_| "***".to_string()),
        ..cfg.clone()
    };
    let parsed_summary = cfg.sanitized_summary();
    if !body.test_preflight || cfg.scheme == jjh_proxy::ProxyScheme::Direct {
        return Json(serde_json::json!({
            "ok": true,
            "parsed_summary": parsed_summary,
            "proxy": sanitized_proxy,
            "preflight": serde_json::Value::Null,
            "geo": serde_json::Value::Null,
        }))
        .into_response();
    }

    let data_root = st.mgr.data_root().to_path_buf();
    let cfg_clone = cfg.clone();
    let res = tokio::task::spawn_blocking(move || {
        let pf = preflight_proxy(&cfg_clone, 5000)?;
        let geo = pf
            .egress_ip
            .as_deref()
            .and_then(|ip| lookup_ip_geo(&data_root, ip).ok());
        Ok::<_, DomainError>((pf, geo))
    })
    .await;

    match res {
        Ok(Ok((pf, geo))) => Json(serde_json::json!({
            "ok": pf.ok,
            "parsed_summary": parsed_summary,
            "proxy": sanitized_proxy,
            "preflight": pf,
            "geo": geo,
        }))
        .into_response(),
        Ok(Err(e)) => domain_err_response(e),
        Err(e) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "JoinError",
            e.to_string(),
        ),
    }
}

async fn companion_discover_route(State(st): State<AppState>) -> Response {
    let custom = st
        .custom_antigravity_exe
        .lock()
        .expect("custom exe lock")
        .clone();
    let status = tokio::task::spawn_blocking(move || inspect_antigravity(custom.as_deref())).await;
    match status {
        Ok(s) => Json(serde_json::json!({ "ok": true, "antigravity": s })).into_response(),
        Err(e) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "JoinError",
            e.to_string(),
        ),
    }
}

#[derive(Deserialize)]
struct CompanionVerifyPayload {
    binary_path: String,
}

async fn companion_verify_route(
    State(st): State<AppState>,
    Json(body): Json<CompanionVerifyPayload>,
) -> Response {
    let trimmed = body.binary_path.trim().to_string();
    let p = if trimmed.is_empty() {
        None
    } else {
        Some(PathBuf::from(&trimmed))
    };
    let status = tokio::task::spawn_blocking(move || inspect_antigravity(p.as_deref())).await;
    match status {
        Ok(s) => {
            if s.installed && s.trust_verified {
                *st.custom_antigravity_exe.lock().expect("custom exe lock") =
                    s.binary_path.as_ref().map(PathBuf::from);
                Json(serde_json::json!({ "ok": true, "antigravity": s })).into_response()
            } else {
                json_err(
                    StatusCode::PRECONDITION_FAILED,
                    "KernelTrustFailed",
                    s.detail,
                )
            }
        }
        Err(e) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "JoinError",
            e.to_string(),
        ),
    }
}

async fn workspace_status_route(State(st): State<AppState>, Path(id): Path<String>) -> Response {
    if let Err(e) = st.mgr.get_profile(&id) {
        return domain_err_response(e);
    }
    let ws = st.fleet.workspace_status(&st.mgr, &id);
    Json(serde_json::json!({ "ok": true, "workspace": ws })).into_response()
}

async fn workspace_start_route(State(st): State<AppState>, Path(id): Path<String>) -> Response {
    let mgr = st.mgr.clone();
    let fleet = st.fleet.clone();
    let custom = st
        .custom_antigravity_exe
        .lock()
        .expect("custom exe lock")
        .clone();
    let res =
        tokio::task::spawn_blocking(move || fleet.start_workspace(&mgr, &id, custom.as_deref()))
            .await;
    match res {
        Ok(Ok(ws)) => Json(serde_json::json!({ "ok": true, "workspace": ws })).into_response(),
        Ok(Err(e)) => domain_err_response(e),
        Err(e) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "JoinError",
            e.to_string(),
        ),
    }
}

async fn workspace_stop_route(State(st): State<AppState>, Path(id): Path<String>) -> Response {
    let mgr = st.mgr.clone();
    let fleet = st.fleet.clone();
    let res = tokio::task::spawn_blocking(move || fleet.stop_workspace(&mgr, &id, 15000)).await;
    match res {
        Ok(Ok(ws)) => Json(serde_json::json!({ "ok": true, "workspace": ws })).into_response(),
        Ok(Err(e)) => domain_err_response(e),
        Err(e) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "JoinError",
            e.to_string(),
        ),
    }
}

async fn workspace_force_kill_route(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> Response {
    let mgr = st.mgr.clone();
    let fleet = st.fleet.clone();
    let res = tokio::task::spawn_blocking(move || fleet.force_kill_workspace(&mgr, &id)).await;
    match res {
        Ok(Ok(ws)) => Json(serde_json::json!({ "ok": true, "workspace": ws })).into_response(),
        Ok(Err(e)) => domain_err_response(e),
        Err(e) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "JoinError",
            e.to_string(),
        ),
    }
}

async fn antigravity_start_route(State(st): State<AppState>, Path(id): Path<String>) -> Response {
    let mgr = st.mgr.clone();
    let fleet = st.fleet.clone();
    let custom = st
        .custom_antigravity_exe
        .lock()
        .expect("custom exe lock")
        .clone();
    let res =
        tokio::task::spawn_blocking(move || fleet.start_antigravity(&mgr, &id, custom.as_deref()))
            .await;
    match res {
        Ok(Ok(rep)) => Json(serde_json::json!({ "ok": true, "companion": rep })).into_response(),
        Ok(Err(e)) => domain_err_response(e),
        Err(e) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "JoinError",
            e.to_string(),
        ),
    }
}

async fn antigravity_stop_route(State(st): State<AppState>, Path(id): Path<String>) -> Response {
    let mgr = st.mgr.clone();
    let fleet = st.fleet.clone();
    let res = tokio::task::spawn_blocking(move || fleet.stop_antigravity(&mgr, &id, 15000)).await;
    match res {
        Ok(Ok((sent, rem))) => Json(serde_json::json!({
            "ok": true,
            "wm_close_sent_count": sent,
            "remaining_job_pids": rem,
        }))
        .into_response(),
        Ok(Err(e)) => domain_err_response(e),
        Err(e) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "JoinError",
            e.to_string(),
        ),
    }
}

async fn antigravity_force_kill_route(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> Response {
    let mgr = st.mgr.clone();
    let fleet = st.fleet.clone();
    let res = tokio::task::spawn_blocking(move || fleet.force_kill_antigravity(&mgr, &id)).await;
    match res {
        Ok(Ok(rem)) => {
            Json(serde_json::json!({ "ok": true, "remaining_job_pids": rem })).into_response()
        }
        Ok(Err(e)) => domain_err_response(e),
        Err(e) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "JoinError",
            e.to_string(),
        ),
    }
}

#[derive(Deserialize)]
struct OpenUrlPayload {
    url: String,
}

async fn open_url_route(
    State(st): State<AppState>,
    Path(id): Path<String>,
    Json(body): Json<OpenUrlPayload>,
) -> Response {
    let mgr = st.mgr.clone();
    let fleet = st.fleet.clone();
    let res =
        tokio::task::spawn_blocking(move || fleet.open_url_in_profile(&mgr, &id, &body.url)).await;
    match res {
        Ok(Ok(ws)) => Json(serde_json::json!({ "ok": true, "workspace": ws })).into_response(),
        Ok(Err(e)) => domain_err_response(e),
        Err(e) => json_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "JoinError",
            e.to_string(),
        ),
    }
}
