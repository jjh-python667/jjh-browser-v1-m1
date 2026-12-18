use jjh_backup::{export_encrypted_backup, import_encrypted_backup};
use jjh_domain::{DomainError, ErrorCode, EvidenceClassification, KernelChoice};
use jjh_fingerprint::{FingerprintProfile, GeoCoords};
use jjh_kernel::{generate_camoufox_trust_lock, verify_camoufox_trust_dir, CamoufoxAdapter};
use jjh_platform_win::inspect_profile_locks;
use jjh_profile::{
    discover_daemon_exe_next_to_self, install_addon_xpi_bytes, CreateProfileRequest, ProfileFleet,
    ProfileManager,
};
use jjh_proxy::{ProxyScheme, TestHttpAuthUpstream, UpstreamProxyConfig};
use std::collections::HashMap;
use std::fs::{create_dir_all, OpenOptions};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

struct V2ProbeServer {
    addr: SocketAddr,
    events: Arc<Mutex<Vec<serde_json::Value>>>,
}

impl V2ProbeServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind V2 probe server");
        listener.set_nonblocking(true).ok();
        let addr = listener.local_addr().unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let ev_clone = Arc::clone(&events);
        thread::spawn(move || loop {
            match listener.accept() {
                Ok((mut stream, peer)) => {
                    let ev = Arc::clone(&ev_clone);
                    thread::spawn(move || {
                        let _ = handle_v2_conn(&mut stream, peer, &ev);
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        });
        Self { addr, events }
    }

    fn port(&self) -> u16 {
        self.addr.port()
    }

    fn clear(&self) {
        self.events.lock().expect("ev").clear();
    }

    fn wait_kind_tag(
        &self,
        kind: &str,
        tag: Option<&str>,
        timeout_ms: u64,
    ) -> Option<serde_json::Value> {
        let dl = Instant::now() + Duration::from_millis(timeout_ms);
        while Instant::now() < dl {
            let found = {
                let g = self.events.lock().expect("ev");
                g.iter()
                    .find(|v| {
                        v.get("kind").and_then(|x| x.as_str()) == Some(kind)
                            && tag.is_none_or(|t| v.get("tag").and_then(|x| x.as_str()) == Some(t))
                    })
                    .cloned()
            };
            if found.is_some() {
                return found;
            }
            thread::sleep(Duration::from_millis(80));
        }
        None
    }
}

fn handle_v2_conn(
    stream: &mut TcpStream,
    _peer: SocketAddr,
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

    if path.starts_with("/addon-ping") {
        events.lock().expect("ev").push(serde_json::json!({
            "kind": "addon_ping",
            "path": path,
            "tag": path.split("tag=").nth(1).unwrap_or("default"),
        }));
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        return Ok(());
    }

    if method == "POST" && path.starts_with("/probe-report") {
        let mut parsed = serde_json::from_str::<serde_json::Value>(&body).unwrap_or_default();
        if let Some(obj) = parsed.as_object_mut() {
            obj.insert("kind".into(), serde_json::json!("v2_fp_probe"));
            obj.insert(
                "http_headers".into(),
                serde_json::json!({
                    "user_agent": headers.get("user-agent"),
                    "accept_language": headers.get("accept-language"),
                    "via_upstream": headers.get("x-via-upstream"),
                    "host": headers.get("host"),
                }),
            );
        }
        events.lock().expect("ev").push(parsed);
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        return Ok(());
    }

    if path.starts_with("/probe") {
        let tag = path
            .split_once("tag=")
            .map_or("DEFAULT", |x| x.1.split('&').next().unwrap_or("DEFAULT"));
        let req_headers_json = serde_json::to_string(&serde_json::json!({
            "user_agent": headers.get("user-agent"),
            "accept_language": headers.get("accept-language"),
            "via_upstream": headers.get("x-via-upstream"),
        }))
        .unwrap_or_else(|_| "{}".into());

        let html = format!(
            r##"<!doctype html><html><head><meta charset="utf-8"><title>JJH V2 Probe {tag}</title></head><body>
<canvas id="cv" width="280" height="60"></canvas>
<div id="fonts-box" style="position:absolute;visibility:hidden;font-size:24px;"></div>
<script>
(async () => {{
  const out = {{ tag: "{tag}", nav_req_headers: {req_headers_json} }};
  out.tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
  out.tz_offset = new Date().getTimezoneOffset();
  out.ua = navigator.userAgent;
  out.webdriver = (navigator.webdriver === undefined) ? null : navigator.webdriver;
  out.hardware_concurrency = navigator.hardwareConcurrency;
  out.language = navigator.language;
  out.languages = navigator.languages;
  out.screen_w = screen.width;
  out.screen_h = screen.height;
  out.dpr = window.devicePixelRatio;
  out.addon_dom_tag = document.documentElement.dataset.jjhV2Ext || null;

  // Canvas 2D complex draw (constant input across runs to isolate C++ aaOffset determinism)
  const cv = document.getElementById("cv");
  const ctx = cv.getContext("2d");
  ctx.textBaseline = "top";
  ctx.fillStyle = "#f60";
  ctx.fillRect(10, 4, 90, 22);
  ctx.fillStyle = "#069";
  ctx.font = "15px Arial, sans-serif";
  ctx.fillText("JJH-V2-Camoufox-Canvas-2D", 14, 8);
  ctx.beginPath();
  ctx.arc(210, 28, 18, 0.1, Math.PI * 1.65);
  ctx.lineWidth = 3.5;
  ctx.strokeStyle = "#22a";
  ctx.stroke();
  const dataUrl = cv.toDataURL();
  let fnv = 2166136261 >>> 0;
  for (let i = 0; i < dataUrl.length; i++) {{
    fnv ^= dataUrl.charCodeAt(i);
    fnv = Math.imul(fnv, 16777619) >>> 0;
  }}
  out.canvas_hash = fnv;

  // WebGL Vendor & Renderer
  try {{
    const gl = document.createElement("canvas").getContext("webgl");
    const dbg = gl && gl.getExtension("WEBGL_debug_renderer_info");
    out.webgl_vendor = dbg ? gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) : null;
    out.webgl_renderer = dbg ? gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) : null;
  }} catch (e) {{
    out.webgl_err = String(e);
  }}

  // AudioContext surface + OfflineAudioContext signal hash
  try {{
    const ac = new AudioContext();
    out.audio_sample_rate = ac.sampleRate;
    out.audio_max_channels = ac.destination.maxChannelCount;
    out.audio_output_latency = ac.outputLatency;
    await ac.close();
    const oac = new OfflineAudioContext(1, 4410, out.audio_sample_rate || 44100);
    const osc = oac.createOscillator();
    osc.type = "triangle";
    osc.frequency.value = 2400;
    const comp = oac.createDynamicsCompressor();
    osc.connect(comp);
    comp.connect(oac.destination);
    osc.start(0);
    const ab = await oac.startRendering();
    const ch = ab.getChannelData(0);
    let ah = 2166136261 >>> 0;
    for (let i = 500; i < 1200; i++) {{
      const bits = Math.round(ch[i] * 1000000);
      ah ^= (bits & 0xffff);
      ah = Math.imul(ah, 16777619) >>> 0;
    }}
    out.audio_hash = ah;
  }} catch (e) {{
    out.audio_err = String(e);
  }}

  // Font width probe (US vs JP font metrics difference)
  try {{
    const box = document.getElementById("fonts-box");
    const samples = ["Meiryo", "Yu Gothic UI", "Segoe UI Variable", "Consolas", "Arial", "MS Gothic"];
    const fw = {{}};
    for (const fam of samples) {{
      const sp = document.createElement("span");
      sp.style.fontFamily = "'" + fam + "', monospace";
      sp.textContent = "mmmmmmWWWW123456日本語テスト";
      box.appendChild(sp);
      fw[fam] = sp.offsetWidth;
    }}
    out.font_widths = fw;
  }} catch (e) {{}}

  // WebRTC ICE candidate collection
  out.webrtc_candidates = await new Promise((resolve) => {{
    const cands = [];
    try {{
      const pc = new RTCPeerConnection({{ iceServers: [] }});
      pc.createDataChannel("probe");
      pc.onicecandidate = (e) => {{
        if (e.candidate && e.candidate.candidate) cands.push(e.candidate.candidate);
      }};
      pc.createOffer().then(o => pc.setLocalDescription(o)).catch(() => resolve(cands));
      setTimeout(() => {{ try {{ pc.close(); }} catch(_){{}} resolve(cands); }}, 900);
    }} catch (_) {{ resolve(cands); }}
  }});

  await fetch("/probe-report?tag={tag}", {{ method: "POST", body: JSON.stringify(out) }});
}})();
</script></body></html>"##
        );
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
            html.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        return Ok(());
    }

    if method == "POST" && path == "/login-ok" {
        events.lock().expect("ev").push(serde_json::json!({
            "kind": "login_ok",
            "body": body,
        }));
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        return Ok(());
    }

    if path == "/login" || path.starts_with("/login?") {
        let html = r#"<!doctype html><html><body>Camoufox Login<script>
fetch("/login-ok", {method:"POST", body: document.cookie});
</script></body></html>"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nSet-Cookie: jjh_v2_cf_sess=camou_tok_7731; Path=/; Max-Age=86400\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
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
        }));
        let html = format!("<!doctype html><html><body>COOKIE={cookie_hdr}</body></html>");
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
            html.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        return Ok(());
    }

    let _ =
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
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

fn build_probe_xpi_bytes(ping_url: &str) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut zw = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
    let opts = zip::write::SimpleFileOptions::default();
    let manifest = br#"{
  "manifest_version": 2,
  "name": "JJH V2 Offline Extension",
  "version": "2.0.0",
  "browser_specific_settings": {"gecko": {"id": "jjh-v2-ext@jjh.local"}},
  "permissions": ["http://*/"],
  "background": {"scripts": ["bg.js"]},
  "content_scripts": [{
    "matches": ["http://*/*"],
    "js": ["cs.js"],
    "run_at": "document_start"
  }]
}"#;
    let bg_js = format!(
        "fetch({}).catch(()=>{{}});",
        serde_json::to_string(ping_url).unwrap()
    );
    let cs_js = b"document.documentElement.dataset.jjhV2Ext = 'xpi_injected_ok';";

    zw.start_file("manifest.json", opts).unwrap();
    zw.write_all(manifest).unwrap();
    zw.start_file("bg.js", opts).unwrap();
    zw.write_all(bg_js.as_bytes()).unwrap();
    zw.start_file("cs.js", opts).unwrap();
    zw.write_all(cs_js).unwrap();
    zw.finish().unwrap();
    buf
}

fn is_unsafe_real_lan_candidate(cand: &str, allowed_ipv4: &str, allowed_local: &str) -> bool {
    let parts: Vec<&str> = cand.split_whitespace().collect();
    if parts.len() < 5 {
        return false;
    }
    let ip = parts[4];
    if ip.ends_with(".local")
        || ip == "127.0.0.1"
        || ip == "::1"
        || ip == allowed_ipv4
        || ip == allowed_local
    {
        return false;
    }
    // RFC1918 private LAN or public non-documentation IPv4 would mean unmasked leak!
    ip.parse::<std::net::Ipv4Addr>().is_ok()
}

fn same_fp_scalars(a: &serde_json::Value, b: &serde_json::Value) -> bool {
    let keys = [
        "tz",
        "tz_offset",
        "ua",
        "webdriver",
        "hardware_concurrency",
        "language",
        "screen_w",
        "screen_h",
        "dpr",
        "canvas_hash",
        "webgl_vendor",
        "webgl_renderer",
        "audio_sample_rate",
        "audio_max_channels",
        "audio_hash",
    ];
    keys.iter().all(|k| a.get(*k) == b.get(*k))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let work_dir = args.windows(2).find(|w| w[0] == "--work-dir").map_or_else(
        || PathBuf::from(r"D:\Codex\Workspace\jjh-browser-v1-m1\docs\v2\evidence\_v2_work"),
        |w| PathBuf::from(&w[1]),
    );
    let work_dir = std::path::absolute(&work_dir).unwrap_or(work_dir);
    let log_path = args
        .windows(2)
        .find(|w| w[0] == "--append-log")
        .map_or_else(
            || PathBuf::from(r"D:\Codex\Workspace\jjh-browser-v1-m1\docs\v2\evidence\v2-real-acceptance.json"),
            |w| PathBuf::from(&w[1]),
        );

    let camou_adapter = CamoufoxAdapter::new(None);
    let camou_status = camou_adapter.inspect_status();
    if !camou_status.trust_verified {
        let blocked = serde_json::json!({
            "suite": "v2.0-camoufox",
            "classification": if camou_status.installed { "FAILED" } else { "BLOCKED_NETWORK" },
            "ok": false,
            "camoufox_status": camou_status,
        });
        append_log(&log_path, &blocked);
        println!("{blocked}");
        std::process::exit(3);
    }

    let daemon_exe = discover_daemon_exe_next_to_self().expect("jjh-daemon.exe next to runner");

    let res: Result<serde_json::Value, DomainError> = (|| {
        let _ = std::fs::remove_dir_all(&work_dir);
        let root1 = work_dir.join("root_main");
        let root2 = work_dir.join("root_restored");
        let mgr = ProfileManager::open(&root1)?;
        let fleet = ProfileFleet::new(daemon_exe.clone(), true);

        // 1) Tamper verification check (copy tiny stub dir & flip xul.dll -> must refuse with KernelTrustFailed)
        let tamper_dir = work_dir.join("tamper_test");
        std::fs::create_dir_all(&tamper_dir).unwrap();
        std::fs::write(tamper_dir.join("camoufox.exe"), b"MZ-stub").unwrap();
        std::fs::write(tamper_dir.join("xul.dll"), b"MZ-xul-orig").unwrap();
        generate_camoufox_trust_lock(
            &tamper_dir,
            "142.0.1-fork.26",
            "unit",
            "https://example.invalid",
            "0",
        )?;
        let trust_before = verify_camoufox_trust_dir(&tamper_dir).is_ok();
        std::fs::write(tamper_dir.join("xul.dll"), b"MZ-xul-TAMPER").unwrap();
        let tamper_err = verify_camoufox_trust_dir(&tamper_dir).unwrap_err();
        let tamper_blocked_ok = trust_before && tamper_err.code == ErrorCode::KernelTrustFailed;

        // 2) Install real offline .xpi extension into root1/addons/
        let srv = V2ProbeServer::start();
        let xpi_bytes = build_probe_xpi_bytes(&format!(
            "http://jp.jjh.test:{}/addon-ping?tag=JP",
            srv.port()
        ));
        let addon_info = install_addon_xpi_bytes(&root1, "jjh-v2-ext.xpi", &xpi_bytes, false)?;

        // Start two upstream proxies for US (New York) and JP (Tokyo)
        let up_us = TestHttpAuthUpstream::start("u_us", "pw_us_2026", "via-v2-us", srv.addr);
        let up_jp = TestHttpAuthUpstream::start("u_jp", "pw_jp_2026", "via-v2-jp", srv.addr);

        let mut fp_us = FingerprintProfile::from_hardware_template(20261, Some(0));
        fp_us.locale = "en-US".into();
        fp_us.accept_languages = "en-US,en;q=0.9".into();
        fp_us.timezone_id = "America/New_York".into();
        fp_us.geolocation = Some(GeoCoords {
            latitude: 40.7128,
            longitude: -74.0060,
        });

        // Pick a template with a distinct GPU vendor/renderer & screen for JP!
        // JP template: distinct GPU vendor AND a different screen/DPR from the US template (idx 0),
        // so the screen/dpr differentiation probe is meaningful.
        let templates = jjh_fingerprint::hardware_templates();
        let us_tpl = &templates[0];
        let jp_idx = templates
            .iter()
            .position(|t| {
                (t.gpu_vendor_tag == "AMD" || t.gpu_vendor_tag == "Intel")
                    && (t.screen_width != us_tpl.screen_width
                        || t.device_scale_factor != us_tpl.device_scale_factor)
            })
            .unwrap_or(5);
        let mut fp_jp = FingerprintProfile::from_hardware_template(20262, Some(jp_idx));
        fp_jp.locale = "ja-JP".into();
        fp_jp.accept_languages = "ja-JP,ja;q=0.9,en-US;q=0.8".into();
        fp_jp.timezone_id = "Asia/Tokyo".into();
        fp_jp.geolocation = Some(GeoCoords {
            latitude: 35.694,
            longitude: 139.754,
        });
        fp_jp.fonts_hint = vec!["Meiryo".into(), "Yu Gothic UI".into(), "Consolas".into()];
        fp_us.fonts_hint = vec!["Segoe UI".into(), "Arial".into(), "Consolas".into()];

        mgr.create_profile(CreateProfileRequest {
            profile_id: Some("cf-us".into()),
            name: "Camoufox US NewYork".into(),
            group_name: Some("V2-US".into()),
            startup_urls: Some(vec![format!(
                "http://us.jjh.test:{}/probe?tag=US1",
                srv.port()
            )]),
            proxy: Some(UpstreamProxyConfig {
                scheme: ProxyScheme::Http,
                host: "127.0.0.1".into(),
                port: up_us.port(),
                username: Some("u_us".into()),
                password: Some("pw_us_2026".into()),
                fail_closed: true,
                remote_dns: true,
                probe_url: Some(format!("http://pf-us.jjh.test:{}/echo", srv.port())),
            }),
            fingerprint: Some(fp_us.clone()),
            kernel_choice: KernelChoice::CamoufoxV2,
            ..Default::default()
        })?;

        mgr.create_profile(CreateProfileRequest {
            profile_id: Some("cf-jp".into()),
            name: "Camoufox JP Tokyo".into(),
            group_name: Some("V2-JP".into()),
            startup_urls: Some(vec![format!(
                "http://jp.jjh.test:{}/probe?tag=JP1",
                srv.port()
            )]),
            proxy: Some(UpstreamProxyConfig {
                scheme: ProxyScheme::Http,
                host: "127.0.0.1".into(),
                port: up_jp.port(),
                username: Some("u_jp".into()),
                password: Some("pw_jp_2026".into()),
                fail_closed: true,
                remote_dns: true,
                probe_url: Some(format!("http://pf-jp.jjh.test:{}/echo", srv.port())),
            }),
            fingerprint: Some(fp_jp.clone()),
            kernel_choice: KernelChoice::CamoufoxV2,
            addon_ids: vec![addon_info.addon_id.clone()],
            ..Default::default()
        })?;

        // 3) Launch BOTH Camoufox US & JP concurrently via Proxy Bridge!
        let rep_us1 = fleet.start_profile(&mgr, "cf-us", None, true, 2200)?;
        let rep_jp1 = fleet.start_profile(&mgr, "cf-jp", None, true, 2200)?;
        let us_probe_1 = srv.wait_kind_tag("v2_fp_probe", Some("US1"), 18000);
        let jp_probe_1 = srv.wait_kind_tag("v2_fp_probe", Some("JP1"), 18000);
        let jp_addon_ping = srv.wait_kind_tag("addon_ping", Some("JP"), 6000);

        let dual_concurrent_ok = rep_us1.browser_pid != rep_jp1.browser_pid
            && rep_us1.proxy_local_port != rep_jp1.proxy_local_port
            && rep_us1.outer_job_present
            && rep_jp1.outer_job_present;

        // Close US1 via WM_CLOSE and relaunch as US2 to prove restart determinism!
        let (us_wm_sent, us_rem, us_lock_rel) = fleet.stop_profile(&mgr, "cf-us", 15000)?;
        fleet.stop_profile(&mgr, "cf-jp", 15000)?;

        srv.clear();
        let us2_url = format!("http://us.jjh.test:{}/probe?tag=US2", srv.port());
        let _rep_us2 = fleet.start_profile(&mgr, "cf-us", Some(&us2_url), true, 2200)?;
        let us_probe_2 = srv.wait_kind_tag("v2_fp_probe", Some("US2"), 18000);
        fleet.stop_profile(&mgr, "cf-us", 15000)?;

        let us1 = us_probe_1
            .as_ref()
            .ok_or_else(|| DomainError::new(ErrorCode::Timeout, "US1 probe timeout"))?;
        let us2 = us_probe_2
            .as_ref()
            .ok_or_else(|| DomainError::new(ErrorCode::Timeout, "US2 probe timeout"))?;
        let jp1 = jp_probe_1
            .as_ref()
            .ok_or_else(|| DomainError::new(ErrorCode::Timeout, "JP1 probe timeout"))?;

        let tz_diff_ok = us1["tz"] == "America/New_York"
            && jp1["tz"] == "Asia/Tokyo"
            && us1["tz_offset"] != jp1["tz_offset"];
        let hw_diff_ok = us1["canvas_hash"] != jp1["canvas_hash"]
            && us1["webgl_renderer"] != jp1["webgl_renderer"]
            && (us1["audio_hash"] != jp1["audio_hash"]
                || us1["audio_sample_rate"] != jp1["audio_sample_rate"]
                || us1["audio_output_latency"] != jp1["audio_output_latency"])
            && us1["language"] != jp1["language"]
            && (us1["screen_w"] != jp1["screen_w"] || us1["dpr"] != jp1["dpr"]);
        let webdriver_hidden_ok = (us1["webdriver"].is_null()
            || us1["webdriver"] == serde_json::json!(false))
            && (jp1["webdriver"].is_null() || jp1["webdriver"] == serde_json::json!(false));
        let restart_identical_ok = same_fp_scalars(us1, us2);
        let webrtc_safe_ok = !us1["webrtc_candidates"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str())
            .any(|c| is_unsafe_real_lan_candidate(c, "198.51.100", "10."))
            && !jp1["webrtc_candidates"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str())
                .any(|c| is_unsafe_real_lan_candidate(c, "198.51.100", "10."));

        // 4) Fail-closed proxy test + Daemon Force-Kill <5s cleanup + Self-Healing + Relauch
        mgr.create_profile(CreateProfileRequest {
            profile_id: Some("cf-badproxy".into()),
            name: "Camoufox Bad Proxy".into(),
            proxy: Some(UpstreamProxyConfig {
                scheme: ProxyScheme::Http,
                host: "127.0.0.1".into(),
                port: up_us.port(),
                username: Some("u_us".into()),
                password: Some("WRONG_PASSWORD".into()),
                fail_closed: true,
                remote_dns: true,
                probe_url: Some(format!("http://pf-bad.jjh.test:{}/echo", srv.port())),
            }),
            kernel_choice: KernelChoice::CamoufoxV2,
            ..Default::default()
        })?;
        let fail_closed_err = fleet
            .start_profile(&mgr, "cf-badproxy", None, true, 1500)
            .unwrap_err();
        let fail_closed_ok = fail_closed_err.code == ErrorCode::ProxyPreflightFailed;

        // Force-kill verification
        let rep_kill = fleet.start_profile(&mgr, "cf-us", None, true, 2200)?;
        let kill_t0 = Instant::now();
        let (_killed_daemon_pid, kill_snap) = fleet.force_kill_daemon(&mgr, "cf-us")?;
        // Real verification: every process of the killed tree (browser + children) must be gone.
        let tree_pids: Vec<u32> = kill_snap.processes.iter().map(|p| p.pid).collect();
        let mut remaining_after_kill = u32::MAX;
        while kill_t0.elapsed() < Duration::from_millis(5000) {
            remaining_after_kill = tree_pids
                .iter()
                .filter(|&&pid| {
                    jjh_platform_win::open_process_limited(pid, true)
                        .ok()
                        .is_some_and(|h| {
                            !jjh_platform_win::wait_for_process_exit(&h, 0).unwrap_or(true)
                        })
                })
                .count() as u32;
            if remaining_after_kill == 0 {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        let kill_cleanup_ms = kill_t0.elapsed().as_millis();
        let kill_locks = inspect_profile_locks(&mgr.get_profile("cf-us")?.user_data_dir);
        let rec = mgr.reconcile_startup_state()?;
        let force_kill_ok = kill_cleanup_ms <= 5000
            && remaining_after_kill == 0
            && !kill_locks.jjh_lock_held
            && rep_kill.browser_pid > 0;
        let _ = rec;

        // 5) Camoufox native cookies.sqlite export -> Blank Camoufox B import -> Auto-Login + .jjhbak cross-root migration
        srv.clear();
        mgr.create_profile(CreateProfileRequest {
            profile_id: Some("cf-ck-a".into()),
            name: "Camoufox Cookie Source A".into(),
            startup_urls: Some(vec![format!("http://cfck.jjh.test:{}/login", srv.port())]),
            proxy: Some(UpstreamProxyConfig {
                scheme: ProxyScheme::Http,
                host: "127.0.0.1".into(),
                port: up_jp.port(),
                username: Some("u_jp".into()),
                password: Some("pw_jp_2026".into()),
                fail_closed: true,
                remote_dns: true,
                probe_url: Some(format!("http://pf-ck.jjh.test:{}/echo", srv.port())),
            }),
            fingerprint: Some(fp_jp.clone()),
            kernel_choice: KernelChoice::CamoufoxV2,
            ..Default::default()
        })?;
        fleet.start_profile(&mgr, "cf-ck-a", None, true, 2200)?;
        let login_ok = srv.wait_kind_tag("login_ok", None, 15000);
        thread::sleep(Duration::from_millis(800));
        fleet.stop_profile(&mgr, "cf-ck-a", 15000)?;
        let (exported_ck, exported_json, probe_a) = mgr.export_cookies_text("cf-ck-a", "json")?;

        mgr.create_profile(CreateProfileRequest {
            profile_id: Some("cf-ck-b".into()),
            name: "Camoufox Cookie Blank Target B".into(),
            startup_urls: Some(vec![format!("http://cfck.jjh.test:{}/check", srv.port())]),
            proxy: Some(UpstreamProxyConfig {
                scheme: ProxyScheme::Http,
                host: "127.0.0.1".into(),
                port: up_jp.port(),
                username: Some("u_jp".into()),
                password: Some("pw_jp_2026".into()),
                fail_closed: true,
                remote_dns: true,
                probe_url: Some(format!("http://pf-ck.jjh.test:{}/echo", srv.port())),
            }),
            fingerprint: Some(fp_jp),
            kernel_choice: KernelChoice::CamoufoxV2,
            ..Default::default()
        })?;
        let (b_imported, probe_b) = mgr.import_cookies_text("cf-ck-b", "json", &exported_json)?;
        srv.clear();
        fleet.start_profile(&mgr, "cf-ck-b", None, true, 2200)?;
        let b_autologin = srv.wait_kind_tag("autologin_check", None, 15000);
        fleet.stop_profile(&mgr, "cf-ck-b", 15000)?;

        let bak_path = work_dir.join("camoufox_portable.jjhbak");
        let bak_exp =
            export_encrypted_backup(&mgr, &["cf-ck-b".into()], "CamouBak#2026", true, &bak_path)?;
        let mgr2 = ProfileManager::open(&root2)?;
        let _bak_imp = import_encrypted_backup(&mgr2, &bak_path, "CamouBak#2026", true)?;
        let fleet2 = ProfileFleet::new(daemon_exe, true);
        srv.clear();
        fleet2.start_profile(&mgr2, "cf-ck-b", None, true, 2200)?;
        let restored_autologin = srv.wait_kind_tag("autologin_check", None, 15000);
        fleet2.stop_all(&mgr2);

        let cookie_ok = login_ok.is_some()
            && !exported_ck.is_empty()
            && b_imported >= 1
            && b_autologin
                .as_ref()
                .and_then(|v| v.get("http_cookie"))
                .and_then(|x| x.as_str())
                .is_some_and(|s| s.contains("jjh_v2_cf_sess=camou_tok_7731"))
            && restored_autologin
                .as_ref()
                .and_then(|v| v.get("http_cookie"))
                .and_then(|x| x.as_str())
                .is_some_and(|s| s.contains("jjh_v2_cf_sess=camou_tok_7731"));

        let addon_ok = jp_addon_ping.is_some() || jp1["addon_dom_tag"] == "xpi_injected_ok";

        let all_ok = tamper_blocked_ok
            && dual_concurrent_ok
            && tz_diff_ok
            && hw_diff_ok
            && webdriver_hidden_ok
            && restart_identical_ok
            && webrtc_safe_ok
            && fail_closed_ok
            && force_kill_ok
            && cookie_ok
            && addon_ok;

        let out = serde_json::json!({
            "suite": "v2.0-camoufox",
            "classification": if all_ok { EvidenceClassification::Real } else { EvidenceClassification::Failed },
            "ok": all_ok,
            "camoufox_trust": camou_status,
            "tamper_blocked_ok": tamper_blocked_ok,
            "dual_concurrent_ok": dual_concurrent_ok,
            "us_wm_close": { "sent": us_wm_sent, "remaining": us_rem, "lock_released": us_lock_rel },
            "force_kill": { "ok": force_kill_ok, "cleanup_ms": kill_cleanup_ms, "remaining": remaining_after_kill },
            "fail_closed_ok": fail_closed_ok,
            "fingerprint_checks": {
                "tz_diff_ok": tz_diff_ok,
                "hw_diff_ok": hw_diff_ok,
                "webdriver_hidden_ok": webdriver_hidden_ok,
                "restart_identical_ok": restart_identical_ok,
                "webrtc_safe_ok": webrtc_safe_ok,
            },
            "us_sandbox_evidences": rep_us1.sandbox_evidences,
            "jp_sandbox_evidences": rep_jp1.sandbox_evidences,
            "probe_us_run1": us1,
            "probe_us_run2": us2,
            "probe_jp_run1": jp1,
            "addon_xpi": {
                "ok": addon_ok,
                "addon_info": addon_info,
                "jp_bg_ping": jp_addon_ping,
                "jp_dom_tag": jp1["addon_dom_tag"],
            },
            "cookies_sqlite_and_backup": {
                "ok": cookie_ok,
                "probe_a": probe_a,
                "probe_b": probe_b,
                "exported_count": exported_ck.len(),
                "b_autologin_seen_by_server": b_autologin,
                "backup_export": bak_exp,
                "restored_autologin_seen_by_server": restored_autologin,
            }
        });
        append_log(&log_path, &out);
        Ok(out)
    })();

    let _ = std::fs::remove_dir_all(&work_dir);

    match res {
        Ok(v) if v.get("ok").and_then(|x| x.as_bool()) == Some(true) => println!("{v}"),
        Ok(v) => {
            println!("{v}");
            std::process::exit(1);
        }
        Err(e) => {
            println!(
                "{}",
                serde_json::json!({ "suite": "v2.0-camoufox", "classification": "FAILED", "error": e.to_string() })
            );
            std::process::exit(1);
        }
    }
}
