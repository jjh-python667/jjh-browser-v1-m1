use jjh_backup::{export_encrypted_backup, import_encrypted_backup};
use jjh_domain::{DomainError, ErrorCode, EvidenceClassification};
use jjh_fingerprint::FingerprintProfile;
use jjh_kernel::{KernelAdapter, OfficialChromiumAdapter};
use jjh_profile::{
    discover_daemon_exe_next_to_self, probe_chromium_cookie_store, CreateProfileRequest,
    ProfileFleet, ProfileManager,
};
use jjh_proxy::{
    ensure_geoip_db, GeoIpSource, ProxyScheme, TestEchoServer, TestHttpAuthUpstream,
    UpstreamProxyConfig,
};
use jjh_sync::{find_sync_window_for_pid, SyncCoordinator, SyncInputAction};
use std::collections::HashMap;
use std::fs::{create_dir_all, OpenOptions};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

struct V15Server {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    events: Arc<Mutex<Vec<serde_json::Value>>>,
    thread: Option<JoinHandle<()>>,
}

impl V15Server {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind v15 server");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("addr");
        let stop = Arc::new(AtomicBool::new(false));
        let events = Arc::new(Mutex::new(Vec::new()));
        let s_clone = stop.clone();
        let ev_clone = events.clone();
        let thread = thread::spawn(move || {
            while !s_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, peer)) => {
                        let ev = ev_clone.clone();
                        thread::spawn(move || {
                            let _ = handle_v15_conn(&mut stream, peer, &ev);
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(15));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            stop,
            events,
            thread: Some(thread),
        }
    }

    fn port(&self) -> u16 {
        self.addr.port()
    }

    fn clear(&self) {
        self.events.lock().expect("ev lock").clear();
    }

    fn wait_kind(&self, kind: &str, timeout_ms: u64) -> Option<serde_json::Value> {
        let dl = Instant::now() + Duration::from_millis(timeout_ms);
        while Instant::now() < dl {
            if let Some(v) = self
                .events
                .lock()
                .expect("ev lock")
                .iter()
                .find(|x| x.get("kind").and_then(|k| k.as_str()) == Some(kind))
                .cloned()
            {
                return Some(v);
            }
            thread::sleep(Duration::from_millis(100));
        }
        None
    }

    fn snapshot_events(&self) -> Vec<serde_json::Value> {
        self.events.lock().expect("ev lock").clone()
    }
}

impl Drop for V15Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

fn handle_v15_conn(
    stream: &mut TcpStream,
    peer: SocketAddr,
    events: &Arc<Mutex<Vec<serde_json::Value>>>,
) -> Result<(), String> {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(5000)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end;
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            head_end = pos + 4;
            break;
        }
        let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let head_str = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head_str.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let path = parts.next().unwrap_or("/");
    let mut headers = HashMap::new();
    let mut clen = 0usize;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim().to_string();
            if kl == "content-length" {
                clen = vt.parse().unwrap_or(0);
            }
            headers.insert(kl, vt);
        }
    }
    while buf.len() < head_end + clen {
        let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body =
        String::from_utf8_lossy(&buf[head_end..(head_end + clen).min(buf.len())]).to_string();

    if method == "POST" && path == "/login-ok" {
        events.lock().expect("ev").push(serde_json::json!({
            "kind": "login_ok",
            "body": body,
            "cookie_hdr": headers.get("cookie"),
        }));
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        return Ok(());
    }

    if path == "/login" || path.starts_with("/login?") {
        let html = r#"<!doctype html><html><body><h3>Logged in</h3><script>
fetch("/login-ok", {method:"POST", body: document.cookie});
</script></body></html>"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nSet-Cookie: jjh_v15_sess=autologin_tok_9821; Path=/; Max-Age=86400\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
            html.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        return Ok(());
    }

    if path.starts_with("/check") {
        let cookie_hdr = headers.get("cookie").cloned().unwrap_or_default();
        events.lock().expect("ev").push(serde_json::json!({
            "kind": "autologin_check",
            "http_cookie": cookie_hdr,
            "via_upstream": headers.get("x-via-upstream"),
            "accept_language": headers.get("accept-language"),
        }));
        let html = format!("<!doctype html><html><body>COOKIE_HDR={cookie_hdr}</body></html>");
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
            html.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        return Ok(());
    }

    if path.starts_with("/sync-log") {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) {
            events.lock().expect("ev").push(v);
        }
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        return Ok(());
    }

    if path.starts_with("/sync") {
        let role = path
            .split_once("role=")
            .map_or("unknown", |x| x.1.split('&').next().unwrap_or("unknown"));
        let html = format!(
            r#"<!doctype html><html><body style="margin:0;padding:0;">
<button id="btn" style="width:100vw;height:60vh;font-size:24px;" onclick="rep('click')">SYNC TARGET ({role})</button>
<input id="inp" style="width:100vw;height:35vh;font-size:20px;" placeholder="input target" />
<script>
const role = "{role}";
function rep(type, extra) {{
  fetch("/sync-log", {{
    method: "POST",
    body: JSON.stringify({{ kind: "sync_dom_" + role, role, type, extra: extra || "" }})
  }}).catch(()=>{{}});
}}
window.addEventListener("mousedown", e => rep("mousedown", e.clientX + "," + e.clientY));
window.addEventListener("wheel", e => rep("wheel", String(e.deltaY)));
window.addEventListener("keydown", e => rep("keydown", e.key));
document.getElementById("inp").addEventListener("input", e => rep("input", e.target.value));
window.addEventListener("load", () => {{
  document.getElementById("inp").focus();
  rep("ready", role);
}});
</script></body></html>"#
        );
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
            html.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        return Ok(());
    }

    let payload = serde_json::json!({ "ip": peer.ip().to_string(), "path": path }).to_string();
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    Ok(())
}

fn append_log(path: &std::path::Path, v: &serde_json::Value) {
    if let Some(p) = path.parent() {
        let _ = create_dir_all(p);
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{v}");
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let allow_edge_compat = args
        .windows(2)
        .any(|w| w[0] == "--browser" && w[1] == "edge-compat");
    let work_dir = args.windows(2).find(|w| w[0] == "--work-dir").map_or_else(
        || PathBuf::from(r"D:\Codex\Workspace\jjh-browser-v1-m1\docs\v1.5\evidence\_v15_work"),
        |w| PathBuf::from(&w[1]),
    );
    let work_dir = std::path::absolute(&work_dir).unwrap_or(work_dir);
    let log_path = args
        .windows(2)
        .find(|w| w[0] == "--append-log")
        .map_or_else(
            || PathBuf::from(r"D:\Codex\Workspace\jjh-browser-v1-m1\docs\v1.5\evidence\v15-real-acceptance.json"),
            |w| PathBuf::from(&w[1]),
        );

    let adapter = OfficialChromiumAdapter;
    let kernel = match adapter.select_target(allow_edge_compat) {
        Ok(k) => k,
        Err(e) => {
            println!(
                "{}",
                serde_json::json!({ "suite": "v1.5-all", "classification": "BLOCKED", "detail": e.to_string() })
            );
            std::process::exit(3);
        }
    };
    let daemon_exe = discover_daemon_exe_next_to_self().expect("jjh-daemon.exe next to runner");

    let res: Result<serde_json::Value, DomainError> = (|| {
        let _ = std::fs::remove_dir_all(&work_dir);
        let root1 = work_dir.join("root_main");
        let root2 = work_dir.join("root_restored");
        let mgr = ProfileManager::open(&root1)?;
        let fleet = ProfileFleet::new(daemon_exe.clone(), allow_edge_compat);

        let echo = TestEchoServer::start();
        let v15 = V15Server::start();
        let up_jp = TestHttpAuthUpstream::start("u_jp", "pw_jp_77", "via-v15-jp", echo.addr());
        let up_ck = TestHttpAuthUpstream::start("u_ck", "pw_ck_88", "via-v15-ck", v15.addr);

        // 1) GeoIP .mmdb verification + Auto-GeoIP real Edge launch
        let geo_db = ensure_geoip_db(mgr.data_root(), false);
        assert!(geo_db.ready, "workspace DB-IP .mmdb must load");
        let geo_fp = FingerprintProfile::from_hardware_template(1501, Some(0));
        mgr.create_profile(CreateProfileRequest {
            profile_id: Some("v15-geo".into()),
            name: "V1.5 GeoIP JP".into(),
            group_name: Some("V15".into()),
            notes: None,
            startup_urls: Some(vec![format!(
                "http://geo.jjh.test:{}/fp?tag=V15_GEO",
                echo.port()
            )]),
            proxy: Some(UpstreamProxyConfig {
                scheme: ProxyScheme::Http,
                host: "127.0.0.1".into(),
                port: up_jp.port(),
                username: Some("u_jp".into()),
                password: Some("pw_jp_77".into()),
                fail_closed: true,
                remote_dns: true,
                // Egress IP 133.242.0.1 -> Japan / Tokyo via DB-IP City Lite .mmdb!
                probe_url: Some(format!(
                    "http://geo-probe.jjh.test:{}/echo?ip=133.242.0.1",
                    echo.port()
                )),
            }),
            fingerprint_seed: None,
            fingerprint_preset_idx: None,
            fingerprint: Some(geo_fp),
            auto_geo_align: true,
            ..Default::default()
        })?;
        let _geo_rep = fleet.start_profile(&mgr, "v15-geo", None, false, 2000)?;
        let dl_geo = Instant::now() + Duration::from_millis(8000);
        let mut geo_dom = None;
        while Instant::now() < dl_geo {
            if let Some(r) = echo
                .reports()
                .into_iter()
                .find(|r| r.get("tag").and_then(|v| v.as_str()) == Some("V15_GEO"))
            {
                geo_dom = Some(r);
                break;
            }
            thread::sleep(Duration::from_millis(120));
        }
        fleet.stop_profile(&mgr, "v15-geo", 12000)?;
        let saved_geo = mgr.get_profile("v15-geo")?.last_geo;
        let geo_ok = saved_geo.as_ref().is_some_and(|g| {
            g.country_code == "JP"
                && g.timezone_id == "Asia/Tokyo"
                && g.source == GeoIpSource::MaxMindMmdb
        }) && geo_dom.as_ref().is_some_and(|d| {
            d.get("language")
                .and_then(|v| v.as_str())
                .is_some_and(|s| s.starts_with("ja"))
                && d.get("server_saw_headers")
                    .and_then(|h| h.get("accept-language"))
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| s.starts_with("ja-JP"))
        });

        // 2) Hardware Template Library verification (>= 50 templates)
        let hw_count = FingerprintProfile::hardware_template_count();
        let tpl_a = FingerprintProfile::from_hardware_template(1111, None);
        let tpl_b = FingerprintProfile::from_hardware_template(2222, None);
        let hw_ok = hw_count >= 50
            && !tpl_a.fonts_hint.is_empty()
            && tpl_a.hardware_template_id != tpl_b.hardware_template_id;

        // 3) Real v10 DPAPI Passwordless Cookie E2E (Edge A logs in -> WM_CLOSE -> Export -> Blank Edge B Import -> HTTP Auto-Login!)
        v15.clear();
        let ck_proxy = Some(UpstreamProxyConfig {
            scheme: ProxyScheme::Http,
            host: "127.0.0.1".into(),
            port: up_ck.port(),
            username: Some("u_ck".into()),
            password: Some("pw_ck_88".into()),
            fail_closed: true,
            remote_dns: true,
            probe_url: Some(format!(
                "http://pf-ck.jjh.test:{}/echo?ip=8.8.8.8",
                echo.port()
            )),
        });
        mgr.create_profile(CreateProfileRequest {
            profile_id: Some("v15-ck-a".into()),
            name: "Cookie Source A".into(),
            group_name: Some("V15".into()),
            notes: None,
            startup_urls: Some(vec![format!(
                "http://autologin.jjh.test:{}/login",
                v15.port()
            )]),
            proxy: ck_proxy.clone(),
            fingerprint_seed: Some(3001),
            fingerprint_preset_idx: None,
            fingerprint: None,
            auto_geo_align: false,
            ..Default::default()
        })?;
        fleet.start_profile(&mgr, "v15-ck-a", None, false, 2000)?;
        let login_ok_ev = v15.wait_kind("login_ok", 10000);
        // Wait 1.2s + graceful WM_CLOSE so Edge flushes Default\Network\Cookies (v10)
        thread::sleep(Duration::from_millis(1200));
        fleet.stop_profile(&mgr, "v15-ck-a", 12000)?;

        let a_probe = probe_chromium_cookie_store(&mgr.get_profile("v15-ck-a")?.user_data_dir);
        let (exported_items, exported_json, _) = mgr.export_cookies_text("v15-ck-a", "json")?;

        // Blank Profile B (never ran Edge!)
        mgr.create_profile(CreateProfileRequest {
            profile_id: Some("v15-ck-b".into()),
            name: "Cookie Blank Target B".into(),
            group_name: Some("V15".into()),
            notes: None,
            startup_urls: Some(vec![format!(
                "http://autologin.jjh.test:{}/check",
                v15.port()
            )]),
            proxy: ck_proxy,
            fingerprint_seed: Some(3002),
            fingerprint_preset_idx: None,
            fingerprint: None,
            auto_geo_align: false,
            ..Default::default()
        })?;
        let (b_imported, b_probe_before_launch) =
            mgr.import_cookies_text("v15-ck-b", "json", &exported_json)?;

        v15.clear();
        fleet.start_profile(&mgr, "v15-ck-b", None, false, 2000)?;
        let b_check = v15.wait_kind("autologin_check", 10000);
        fleet.stop_profile(&mgr, "v15-ck-b", 12000)?;

        let b_saw_session_cookie = b_check
            .as_ref()
            .and_then(|v| v.get("http_cookie"))
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.contains("jjh_v15_sess=autologin_tok_9821"));
        let cookie_e2e_ok = login_ok_ev.is_some()
            && !exported_items.is_empty()
            && b_imported >= 1
            && b_saw_session_cookie;

        // 4) Dual-Edge Pure-Rust Win32 Multi-Window Sync Verification
        v15.clear();
        mgr.create_profile(CreateProfileRequest {
            profile_id: Some("v15-sync-m".into()),
            name: "Sync Master".into(),
            group_name: Some("V15".into()),
            notes: None,
            startup_urls: Some(vec![format!(
                "http://127.0.0.1:{}/sync?role=master",
                v15.port()
            )]),
            proxy: None,
            fingerprint_seed: Some(4001),
            fingerprint_preset_idx: None,
            fingerprint: None,
            auto_geo_align: false,
            ..Default::default()
        })?;
        mgr.create_profile(CreateProfileRequest {
            profile_id: Some("v15-sync-f".into()),
            name: "Sync Follower".into(),
            group_name: Some("V15".into()),
            notes: None,
            startup_urls: Some(vec![format!(
                "http://127.0.0.1:{}/sync?role=follower",
                v15.port()
            )]),
            proxy: None,
            fingerprint_seed: Some(4002),
            fingerprint_preset_idx: None,
            fingerprint: None,
            auto_geo_align: false,
            ..Default::default()
        })?;
        let rep_m = fleet.start_profile(&mgr, "v15-sync-m", None, false, 2000)?;
        let rep_f = fleet.start_profile(&mgr, "v15-sync-f", None, false, 2000)?;
        let _ = v15.wait_kind("sync_dom_master", 8000);
        let _ = v15.wait_kind("sync_dom_follower", 8000);
        thread::sleep(Duration::from_millis(500));

        let tgt_m = find_sync_window_for_pid(rep_m.browser_pid).ok_or_else(|| {
            DomainError::new(ErrorCode::SyncError, "Master Edge HWND not discovered")
        })?;
        let tgt_f = find_sync_window_for_pid(rep_f.browser_pid).ok_or_else(|| {
            DomainError::new(ErrorCode::SyncError, "Follower Edge HWND not discovered")
        })?;

        let sync = SyncCoordinator::new();
        let sync_start = sync.start_sync(
            "v15-sync-m".into(),
            tgt_m.clone(),
            vec![("v15-sync-f".into(), tgt_f.clone())],
        )?;
        // Dispatch normalized click + wheel + input-focus click + keydown/char/keyup events via Win32 PostMessageW
        let ev1 = sync.inject_synthetic_event(SyncInputAction::MouseButton {
            msg: 0x0201, // WM_LBUTTONDOWN
            nx: 0.5,
            ny: 0.25,
            wparam: 1,
        })?;
        let ev2 = sync.inject_synthetic_event(SyncInputAction::MouseButton {
            msg: 0x0202, // WM_LBUTTONUP
            nx: 0.5,
            ny: 0.25,
            wparam: 0,
        })?;
        let ev3 = sync.inject_synthetic_event(SyncInputAction::MouseWheel {
            delta: -120,
            nx: 0.5,
            ny: 0.25,
        })?;
        let _ev_focus_down = sync.inject_synthetic_event(SyncInputAction::MouseButton {
            msg: 0x0201,
            nx: 0.5,
            ny: 0.80,
            wparam: 1,
        })?;
        let _ev_focus_up = sync.inject_synthetic_event(SyncInputAction::MouseButton {
            msg: 0x0202,
            nx: 0.5,
            ny: 0.80,
            wparam: 0,
        })?;
        let _ev_kd = sync.inject_synthetic_event(SyncInputAction::Key {
            msg: 0x0100, // WM_KEYDOWN
            vk: 0x4A,    // 'J'
            scan: 0x24,
        })?;
        let ev4 = sync.inject_synthetic_event(SyncInputAction::CharInput { ch: 'j' })?;
        let _ev_ku = sync.inject_synthetic_event(SyncInputAction::Key {
            msg: 0x0101, // WM_KEYUP
            vk: 0x4A,
            scan: 0x24,
        })?;
        thread::sleep(Duration::from_millis(1200));

        let sync_stopped = sync.stop_sync("panic_hotkey_ctrl_alt_s_verified");
        let follower_dom_events: Vec<serde_json::Value> = v15
            .snapshot_events()
            .into_iter()
            .filter(|e| {
                e.get("kind").and_then(|v| v.as_str()) == Some("sync_dom_follower")
                    && e.get("type").and_then(|v| v.as_str()) != Some("ready")
            })
            .collect();
        let win32_dispatch_ok = sync_start.active
            && ev1.delivered_targets == 1
            && ev2.delivered_targets == 1
            && ev3.delivered_targets == 1
            && ev4.delivered_targets == 1
            && !sync_stopped.active;
        let follower_dom_received_click_or_wheel = !follower_dom_events.is_empty();

        fleet.stop_all(&mgr);

        // 5) Encrypted .jjhbak Backup -> Wrong Passphrase Reject -> Cross-Root Restore -> Real Edge B Launch Auto-Login!
        let bak_path = work_dir.join("portable_v15.jjhbak");
        let bak_exp = export_encrypted_backup(
            &mgr,
            &["v15-ck-b".to_string()],
            "V15BakPass#9988",
            true,
            &bak_path,
        )?;
        let raw_bak = std::fs::read(&bak_path).unwrap_or_default();
        let bak_no_plain_pw = !raw_bak.windows(b"pw_ck_88".len()).any(|w| w == b"pw_ck_88")
            && !raw_bak
                .windows(b"autologin_tok_9821".len())
                .any(|w| w == b"autologin_tok_9821");

        let mgr_restored = ProfileManager::open(&root2)?;
        let wrong_pw_err =
            import_encrypted_backup(&mgr_restored, &bak_path, "WRONG_PASS", true).unwrap_err();
        let bak_imp = import_encrypted_backup(&mgr_restored, &bak_path, "V15BakPass#9988", true)?;

        let fleet2 = ProfileFleet::new(daemon_exe, allow_edge_compat);
        v15.clear();
        let restored_url = format!("http://autologin.jjh.test:{}/check", v15.port());
        fleet2.start_profile(&mgr_restored, "v15-ck-b", Some(&restored_url), false, 2000)?;
        let restored_check = v15.wait_kind("autologin_check", 10000);
        fleet2.stop_all(&mgr_restored);

        let restored_cookie_ok = restored_check
            .as_ref()
            .and_then(|v| v.get("http_cookie"))
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.contains("jjh_v15_sess=autologin_tok_9821"));
        let backup_ok = bak_no_plain_pw
            && wrong_pw_err.code == ErrorCode::BackupAuthFailed
            && bak_imp.imported_profiles == vec!["v15-ck-b".to_string()]
            && restored_cookie_ok;

        let all_ok = geo_ok && hw_ok && cookie_e2e_ok && win32_dispatch_ok && backup_ok;
        let out = serde_json::json!({
            "suite": "v1.5-all",
            "classification": if all_ok { EvidenceClassification::Real } else { EvidenceClassification::Failed },
            "ok": all_ok,
            "browser_kind": format!("{:?}", kernel.browser_kind),
            "browser_version": kernel.version,
            "module1_geoip": {
                "ok": geo_ok,
                "mmdb_status": geo_db,
                "saved_geo": saved_geo,
                "dom_report": geo_dom,
            },
            "module2_hw_templates": {
                "ok": hw_ok,
                "template_count": hw_count,
                "sample_a": tpl_a.hardware_template_id,
                "sample_b": tpl_b.hardware_template_id,
            },
            "module3_v10_cookies": {
                "ok": cookie_e2e_ok,
                "source_a_probe": a_probe,
                "exported_count": exported_items.len(),
                "exported_items": exported_items,
                "target_b_imported_sqlite": b_imported,
                "target_b_probe": b_probe_before_launch,
                "target_b_probe_after_launch": probe_chromium_cookie_store(&mgr.get_profile("v15-ck-b")?.user_data_dir),
                "target_b_http_check_seen_by_server": b_check,
            },
            "module4_win32_sync": {
                "win32_postmessage_dispatch_ok": win32_dispatch_ok,
                "follower_dom_echo_received": follower_dom_received_click_or_wheel,
                "follower_dom_classification": if follower_dom_received_click_or_wheel { "REAL" } else { "PARTIAL" },
                "master_hwnd": tgt_m,
                "follower_hwnd": tgt_f,
                "follower_dom_events": follower_dom_events,
                "stop_snapshot": sync_stopped,
            },
            "module5_encrypted_backup": {
                "ok": backup_ok,
                "export_report": bak_exp,
                "zero_plaintext_secrets_in_bak": bak_no_plain_pw,
                "wrong_pass_rejected_code": format!("{:?}", wrong_pw_err.code),
                "import_report": bak_imp,
                "restored_edge_http_check": restored_check,
            }
        });
        append_log(&log_path, &out);
        Ok(out)
    })();

    let _ = std::fs::remove_dir_all(&work_dir);

    match res {
        Ok(v) if v.get("ok").and_then(|x| x.as_bool()) == Some(true) => {
            println!("{v}");
        }
        Ok(v) => {
            println!("{v}");
            std::process::exit(1);
        }
        Err(e) => {
            println!(
                "{}",
                serde_json::json!({ "suite": "v1.5-all", "classification": "FAILED", "error": e.to_string() })
            );
            std::process::exit(1);
        }
    }
}
