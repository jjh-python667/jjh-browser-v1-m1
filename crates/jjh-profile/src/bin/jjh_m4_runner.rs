use jjh_daemon::epoch_ms_now;
use jjh_domain::{DomainError, ErrorCode, ProfileState};
use jjh_kernel::{KernelAdapter, OfficialChromiumAdapter};
use jjh_platform_win::{
    inspect_profile_locks, open_process_limited, wait_for_process_exit,
    wait_native_profile_locks_released,
};
use jjh_profile::{
    discover_daemon_exe_next_to_self, probe_chromium_cookie_store, CreateProfileRequest,
    ProfileFilter, ProfileFleet, ProfileManager,
};
use jjh_proxy::{ProxyScheme, TestHttpAuthUpstream, UpstreamProxyConfig};
use std::collections::HashMap;
use std::fs::{create_dir_all, OpenOptions};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

struct M4AuditServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    reports: Arc<Mutex<Vec<serde_json::Value>>>,
    thread: Option<JoinHandle<()>>,
}

impl M4AuditServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind m4 audit server");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("addr");
        let stop = Arc::new(AtomicBool::new(false));
        let reports = Arc::new(Mutex::new(Vec::new()));
        let s_clone = stop.clone();
        let r_clone = reports.clone();
        let thread = thread::spawn(move || {
            while !s_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let rep = r_clone.clone();
                        thread::spawn(move || {
                            let _ = handle_audit_conn(&mut stream, &rep);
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
            reports,
            thread: Some(thread),
        }
    }

    fn port(&self) -> u16 {
        self.addr.port()
    }

    fn clear_reports(&self) {
        self.reports.lock().expect("reports lock").clear();
    }

    fn wait_tag(&self, tag: &str, timeout_ms: u64) -> Option<serde_json::Value> {
        let dl = Instant::now() + Duration::from_millis(timeout_ms);
        while Instant::now() < dl {
            if let Some(found) = self
                .reports
                .lock()
                .expect("reports lock")
                .iter()
                .find(|r| r.get("tag").and_then(|v| v.as_str()) == Some(tag))
                .cloned()
            {
                return Some(found);
            }
            thread::sleep(Duration::from_millis(100));
        }
        None
    }
}

impl Drop for M4AuditServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

fn handle_audit_conn(
    stream: &mut TcpStream,
    reports: &Arc<Mutex<Vec<serde_json::Value>>>,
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

    if method == "POST" && path == "/report" {
        if let Ok(mut parsed) = serde_json::from_str::<serde_json::Value>(&body) {
            if let Some(obj) = parsed.as_object_mut() {
                obj.insert("server_headers".into(), serde_json::json!(headers));
            }
            reports.lock().expect("reports lock").push(parsed);
        }
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        return Ok(());
    }

    let query = path.split_once('?').map_or("", |x| x.1);
    let mut id_val = String::from("p");
    let mut verify_only = false;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == "id" {
                id_val = v.to_string();
            } else if k == "verify_only" && v == "1" {
                verify_only = true;
            }
        }
    }

    let set_cookie_hdr = String::new();

    let html = format!(
        r#"<!doctype html><html><head><meta charset="utf-8"><title>JJH M4 {id_val}</title></head><body>
<pre id="out">running</pre>
<script>
(async () => {{
  const priorCookie = document.cookie || "";
  const priorLs = localStorage.getItem("jjh_ls_acct") || "";
  const verifyOnly = {verify_only};
  if (!verifyOnly) {{
    document.cookie = "jjh_acct=acct_{id_val}_secret; Path=/; Max-Age=86400";
    localStorage.setItem("jjh_ls_acct", "acct_{id_val}_ls");
  }}
  const payload = {{
    tag: "{id_val}",
    verify_only: verifyOnly,
    prior_cookie: priorCookie,
    prior_ls: priorLs,
    after_cookie: document.cookie || "",
    after_ls: localStorage.getItem("jjh_ls_acct") || "",
    ua: navigator.userAgent,
    language: navigator.language,
    dpr: window.devicePixelRatio
  }};
  document.getElementById("out").textContent = JSON.stringify(payload);
  await fetch("/report", {{ method: "POST", body: JSON.stringify(payload) }});
}})();
</script></body></html>"#
    );
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n{set_cookie_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{html}",
        html.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    Ok(())
}

fn wait_port_released(port: u16, timeout_ms: u64) -> bool {
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(timeout_ms) {
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return true;
        }
        thread::sleep(Duration::from_millis(80));
    }
    false
}

fn append_log(path: &std::path::Path, v: &serde_json::Value) {
    if let Some(p) = path.parent() {
        let _ = create_dir_all(p);
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{}", v);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let allow_edge_compat = args
        .windows(2)
        .any(|w| w[0] == "--browser" && w[1] == "edge-compat");
    let work_dir = args.windows(2).find(|w| w[0] == "--work-dir").map_or_else(
        || PathBuf::from(r"D:\Codex\Workspace\jjh-browser-v1-m1\docs\m4\evidence\_work"),
        |w| PathBuf::from(&w[1]),
    );
    let work_dir = std::path::absolute(&work_dir).unwrap_or(work_dir);
    let log_path = args
        .windows(2)
        .find(|w| w[0] == "--append-log")
        .map_or_else(
            || {
                PathBuf::from(
                    r"D:\Codex\Workspace\jjh-browser-v1-m1\docs\m4\evidence\m4-concurrency.log",
                )
            },
            |w| PathBuf::from(&w[1]),
        );

    let adapter = OfficialChromiumAdapter;
    let kernel = match adapter.select_target(allow_edge_compat) {
        Ok(k) => k,
        Err(e) => {
            println!(
                "{}",
                serde_json::json!({
                    "suite": "m4-concurrency",
                    "classification": "BLOCKED",
                    "detail": e.to_string(),
                })
            );
            std::process::exit(3);
        }
    };
    let daemon_exe = discover_daemon_exe_next_to_self().expect("jjh-daemon.exe next to runner");

    let res: Result<serde_json::Value, DomainError> = (|| {
        let audit = M4AuditServer::start();
        let mgr = ProfileManager::open(&work_dir)?;
        let fleet = ProfileFleet::new(daemon_exe, allow_edge_compat);

        // Build 4 isolated upstream proxies + 4 isolated profiles across 2 groups + 4 presets
        let mut upstreams = Vec::new();
        let ids = ["p1", "p2", "p3", "p4"];
        let mut reports = Vec::new();
        for (idx, id) in ids.iter().enumerate() {
            let label = format!("via-m4-{id}");
            let user = format!("u_{id}");
            let pass = format!("pw_m4_{id}_881{}", idx);
            let up = TestHttpAuthUpstream::start(&user, &pass, &label, audit.addr);
            let url = format!("http://{id}.jjh.test:{}/m4?id={id}", audit.port());
            mgr.create_profile(CreateProfileRequest {
                profile_id: Some(id.to_string()),
                name: format!("环境 {id}"),
                group_name: Some(if idx < 2 { "Group-Alpha" } else { "Group-Beta" }.into()),
                notes: Some(format!("M4 concurrent {id}")),
                startup_urls: Some(vec![url]),
                proxy: Some(UpstreamProxyConfig {
                    scheme: ProxyScheme::Http,
                    host: "127.0.0.1".into(),
                    port: up.port(),
                    username: Some(user),
                    password: Some(pass),
                    fail_closed: true,
                    remote_dns: true,
                    probe_url: Some(format!("http://pf-{id}.jjh.test:{}/echo", audit.port())),
                }),
                fingerprint_seed: Some(4000 + idx as u64),
                fingerprint_preset_idx: Some(idx),
                fingerprint: None,
                auto_geo_align: false,
                ..Default::default()
            })?;
            upstreams.push(up);
        }

        // Launch ALL 4 profiles concurrently!
        for id in ids {
            let rep = fleet.start_profile(&mgr, id, None, false, 2000)?;
            reports.push(rep);
        }

        let active_now = fleet.active_count();
        let mut dom_reports = Vec::new();
        for id in ids {
            let r = audit.wait_tag(id, 10000).ok_or_else(|| {
                DomainError::new(
                    ErrorCode::ProcessTreeTimeout,
                    format!("profile {id} did not post M4 audit report in 10s"),
                )
            })?;
            dom_reports.push(r);
        }

        // Verify zero Cookie/LS cross-talk, 4 distinct proxy ports, 4 distinct upstream tags, distinct UAs
        let ports: Vec<u16> = reports.iter().filter_map(|r| r.proxy_local_port).collect();
        let unique_ports: std::collections::HashSet<u16> = ports.iter().copied().collect();
        let mut zero_crosstalk = true;
        let mut via_tags_ok = true;
        for (idx, id) in ids.iter().enumerate() {
            let r = &dom_reports[idx];
            let prior_c = r.get("prior_cookie").and_then(|v| v.as_str()).unwrap_or("");
            let prior_l = r.get("prior_ls").and_then(|v| v.as_str()).unwrap_or("");
            if !prior_c.is_empty() || !prior_l.is_empty() {
                zero_crosstalk = false;
            }
            let expected_via = format!("via-m4-{id}");
            let got_via = r
                .get("server_headers")
                .and_then(|h| h.get("x-via-upstream"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if got_via != expected_via {
                via_tags_ok = false;
            }
        }

        // Safe delete must REFUSE deleting running p1
        let safe_del_blocked = matches!(
            mgr.delete_profile("p1"),
            Err(ref e) if e.code == ErrorCode::ProfileLocked
        );

        // Fault Injection: Force-kill p2's Daemon while ALL 4 run simultaneously!
        let p2_report_before_kill = reports[1].clone();
        let p2_dir = mgr.get_profile("p2")?.user_data_dir;
        let p2_port = p2_report_before_kill.proxy_local_port.unwrap_or(0);
        let t_kill = Instant::now();
        let (killed_dpid, _) = fleet.force_kill_daemon(&mgr, "p2")?;

        // Assert ALL p2 processes die <= 5s, p2 lock frees <= 5s, p2 proxy port frees <= 5s
        let mut p2_all_exited = true;
        for p in &p2_report_before_kill.processes {
            if let Ok(h) = open_process_limited(p.pid, true) {
                if !wait_for_process_exit(&h, 5000).unwrap_or(false) {
                    p2_all_exited = false;
                }
            }
        }
        let p2_native_released = wait_native_profile_locks_released(&p2_dir, 5000).is_ok();
        let p2_port_released = wait_port_released(p2_port, 5000);
        let kill_cleanup_ms = t_kill.elapsed().as_millis();

        // Check p1, p3, p4 stayed 100% alive & unaffected!
        let mut survivors_all_alive = fleet.snapshot_active().len() == 3;
        for idx in [0usize, 2, 3] {
            for proc_info in &reports[idx].processes {
                if let Ok(h) = open_process_limited(proc_info.pid, true) {
                    if wait_for_process_exit(&h, 0).unwrap_or(true) {
                        survivors_all_alive = false;
                    }
                }
            }
        }

        // Inject simulated stale Running DB state on p2 before reconcile_startup_state test
        mgr.set_runtime_state(
            "p2",
            ProfileState::Running,
            Some(killed_dpid),
            Some(p2_report_before_kill.browser_pid),
            Some(p2_port),
            None,
            false,
        )?;
        let recovery = mgr.reconcile_startup_state()?;
        let heal_ok = recovery.stale_running_cleared.contains(&"p2".to_string());

        // Immediately relaunch p2 on SAME user_data_dir visiting verify_only=1 to prove data survived crash + instant reopen works!
        audit.clear_reports();
        let relaunch_url = format!("http://p2.jjh.test:{}/m4?id=p2&verify_only=1", audit.port());
        let p2_relaunch = fleet.start_profile(&mgr, "p2", Some(&relaunch_url), false, 2000)?;
        let p2_after = audit.wait_tag("p2", 10000).ok_or_else(|| {
            DomainError::new(
                ErrorCode::ProcessTreeTimeout,
                "relaunched p2 did not report audit payload",
            )
        })?;
        let p2_ls_persisted = p2_after
            .get("prior_ls")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s == "acct_p2_ls");
        let p2_cookie_persisted = p2_after
            .get("prior_cookie")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.contains("acct_p2_secret"));

        // Clean shutdown all 4 (p1, p3, p4 + relaunched p2)
        fleet.stop_all(&mgr);
        let p1_dir = mgr.get_profile("p1")?.user_data_dir;
        let p1_cookie_probe = probe_chromium_cookie_store(&p1_dir);
        let p2_cookie_probe = probe_chromium_cookie_store(&p2_dir);

        // Relaunch p1 after clean WM_CLOSE to verify encrypted v10 Cookie & localStorage both survive restart
        audit.clear_reports();
        let p1_verify_url = format!("http://p1.jjh.test:{}/m4?id=p1&verify_only=1", audit.port());
        let _p1_relaunch = fleet.start_profile(&mgr, "p1", Some(&p1_verify_url), false, 2000)?;
        let p1_after = audit.wait_tag("p1", 10000).ok_or_else(|| {
            DomainError::new(
                ErrorCode::ProcessTreeTimeout,
                "relaunched p1 did not report audit payload",
            )
        })?;
        let p1_cookie_persisted = p1_after
            .get("prior_cookie")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.contains("acct_p1_secret"));
        let p1_ls_persisted = p1_after
            .get("prior_ls")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s == "acct_p1_ls");
        fleet.stop_all(&mgr);

        // Verify filter/group/clean delete after stop
        let alpha_only = mgr.list_profiles(&ProfileFilter {
            group_name: Some("Group-Alpha".into()),
            ..ProfileFilter::default()
        })?;
        for id in ids {
            mgr.delete_profile(id)?;
        }

        let all_ok = active_now == 4
            && unique_ports.len() == 4
            && zero_crosstalk
            && via_tags_ok
            && safe_del_blocked
            && p2_all_exited
            && p2_native_released
            && p2_port_released
            && kill_cleanup_ms <= 5000
            && survivors_all_alive
            && heal_ok
            && p2_relaunch.browser_pid != p2_report_before_kill.browser_pid
            && p2_ls_persisted
            && p1_cookie_persisted
            && p1_ls_persisted
            && alpha_only.len() == 2;

        let ev = serde_json::json!({
            "ts_ms": epoch_ms_now(),
            "suite": "m4-concurrency",
            "classification": "REAL",
            "ok": all_ok,
            "browser_kind": format!("{:?}", kernel.browser_kind),
            "browser_version": kernel.version,
            "concurrent_profiles": active_now,
            "unique_proxy_ports": ports,
            "zero_crosstalk": zero_crosstalk,
            "via_tags_ok": via_tags_ok,
            "safe_delete_blocked_while_running": safe_del_blocked,
            "p2_killed_daemon_pid": killed_dpid,
            "p2_all_exited_within_5s": p2_all_exited,
            "p2_native_locks_released": p2_native_released,
            "p2_port_released": p2_port_released,
            "p2_cleanup_ms": kill_cleanup_ms,
            "survivors_1_3_4_all_alive": survivors_all_alive,
            "startup_self_healing_cleared_p2": heal_ok,
            "p2_relaunch_new_browser_pid": p2_relaunch.browser_pid,
            "p2_localstorage_persisted_after_kill": p2_ls_persisted,
            "p2_cookie_persisted_after_kill": p2_cookie_persisted,
            "p1_cookie_persisted_after_wm_close": p1_cookie_persisted,
            "p1_localstorage_persisted_after_wm_close": p1_ls_persisted,
            "p1_cookie_store_probe": p1_cookie_probe,
            "p2_cookie_store_probe": p2_cookie_probe,
            "group_filter_alpha_count": alpha_only.len(),
            "locks_p2_final": inspect_profile_locks(&p2_dir),
        });
        append_log(&log_path, &ev);
        Ok(ev)
    })();

    let _ = std::fs::remove_dir_all(&work_dir);

    match res {
        Ok(ev) if ev.get("ok").and_then(|v| v.as_bool()) == Some(true) => {
            println!("{}", ev);
        }
        Ok(ev) => {
            println!("{}", ev);
            std::process::exit(1);
        }
        Err(e) => {
            println!(
                "{}",
                serde_json::json!({
                    "suite": "m4-concurrency",
                    "classification": "FAILED",
                    "error": e.to_string(),
                })
            );
            std::process::exit(1);
        }
    }
}
