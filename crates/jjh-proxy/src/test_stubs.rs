use crate::socks5::base64_encode;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

#[derive(Debug, Default)]
pub struct UpstreamAuditStats {
    pub authed_count: AtomicUsize,
    pub rejected_count: AtomicUsize,
    pub seen_targets: Mutex<Vec<String>>,
}

/// Echo & WebRTC probe server listening only on 127.0.0.1:0.
pub struct TestEchoServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    reports: Arc<Mutex<Vec<serde_json::Value>>>,
    thread: Option<JoinHandle<()>>,
}

impl TestEchoServer {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind echo server");
        listener.set_nonblocking(true).expect("nonblocking echo");
        let addr = listener.local_addr().expect("echo addr");
        let stop = Arc::new(AtomicBool::new(false));
        let reports = Arc::new(Mutex::new(Vec::new()));

        let s_clone = stop.clone();
        let r_clone = reports.clone();
        let thread = thread::spawn(move || {
            while !s_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, peer)) => {
                        let rep = r_clone.clone();
                        thread::spawn(move || {
                            let _ = serve_echo(&mut stream, peer, &rep);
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

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    pub fn reports(&self) -> Vec<serde_json::Value> {
        self.reports.lock().expect("reports lock").clone()
    }
}

impl Drop for TestEchoServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

fn serve_echo(
    stream: &mut TcpStream,
    peer: SocketAddr,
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
    let mut content_len: usize = 0;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim().to_string();
            if kl == "content-length" {
                content_len = vt.parse().unwrap_or(0);
            }
            headers.insert(kl, vt);
        }
    }

    while buf.len() < head_end + content_len {
        let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = String::from_utf8_lossy(&buf[head_end..(head_end + content_len).min(buf.len())])
        .to_string();

    if method == "POST" && path == "/report" {
        if let Ok(mut parsed) = serde_json::from_str::<serde_json::Value>(&body) {
            if let Some(obj) = parsed.as_object_mut() {
                obj.insert("server_saw_headers".into(), serde_json::json!(headers));
                obj.insert(
                    "server_saw_host".into(),
                    serde_json::json!(headers.get("host")),
                );
            }
            reports.lock().expect("rep lock").push(parsed);
        }
        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\nok";
        let _ = stream.write_all(resp);
        return Ok(());
    }

    if path.starts_with("/fp") {
        let html = r##"<!doctype html><html><head><meta charset="utf-8"><title>JJH M3 Fingerprint Probe</title></head><body>
<pre id="out">running</pre>
<script>
(async () => {
  const q = new URLSearchParams(location.search);
  let canvasHash = 0;
  try {
    const c = document.createElement("canvas");
    c.width = 240; c.height = 60;
    const ctx = c.getContext("2d");
    ctx.fillStyle = "#1a73e8"; ctx.fillRect(10, 10, 100, 30);
    ctx.fillStyle = "#111"; ctx.font = "14px Arial"; ctx.fillText("JJH-M3-Probe", 14, 30);
    const data = c.toDataURL();
    for (let i = 0; i < data.length; i++) {
      canvasHash = ((canvasHash << 5) - canvasHash + data.charCodeAt(i)) | 0;
    }
  } catch (_) {}
  let webglRenderer = "";
  try {
    const gl = document.createElement("canvas").getContext("webgl");
    if (gl) {
      const dbg = gl.getExtension("WEBGL_debug_renderer_info");
      webglRenderer = dbg ? String(gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL)) : String(gl.getParameter(gl.RENDERER));
    }
  } catch (_) {}
  const payload = {
    kind: "m3_fp_probe",
    tag: q.get("tag") || "default",
    ua: navigator.userAgent,
    language: navigator.language,
    languages: navigator.languages,
    dpr: window.devicePixelRatio,
    screen_w: screen.width,
    screen_h: screen.height,
    outer_w: window.outerWidth,
    outer_h: window.outerHeight,
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    hardware_concurrency: navigator.hardwareConcurrency,
    device_memory: navigator.deviceMemory || null,
    canvas_hash: canvasHash,
    webgl_renderer: webglRenderer
  };
  document.getElementById("out").textContent = JSON.stringify(payload);
  await fetch("/report", {method: "POST", body: JSON.stringify(payload)});
})();
</script></body></html>"##;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            html.len(),
            html
        );
        let _ = stream.write_all(resp.as_bytes());
        return Ok(());
    }

    if path.starts_with("/webrtc") {
        let html = r#"<!doctype html><html><head><meta charset="utf-8"><title>JJH M2 Probe</title></head><body>
<pre id="out">running</pre>
<script>
(async () => {
  const candidates = [];
  let webrtcError = null;
  try {
    const pc = new RTCPeerConnection({iceServers: [{urls: "stun:127.0.0.1:3478"}]});
    pc.createDataChannel("jjh");
    pc.onicecandidate = e => {
      if (e.candidate && e.candidate.candidate) candidates.push(e.candidate.candidate);
    };
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    await new Promise(r => setTimeout(r, 900));
    pc.close();
  } catch (err) {
    webrtcError = String(err);
  }
  const payload = {
    kind: "m2_webrtc_echo",
    href: location.href,
    host: location.host,
    candidates,
    webrtcError
  };
  document.getElementById("out").textContent = JSON.stringify(payload);
  await fetch("/report", {method: "POST", body: JSON.stringify(payload)});
})();
</script></body></html>"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            html.len(),
            html
        );
        let _ = stream.write_all(resp.as_bytes());
        return Ok(());
    }

    let override_ip = path.split_once('?').and_then(|(_, q)| {
        q.split('&').find_map(|pair| {
            pair.split_once('=')
                .filter(|(k, _)| *k == "ip")
                .map(|(_, v)| v.to_string())
        })
    });
    let payload = serde_json::json!({
        "ip": override_ip.unwrap_or_else(|| peer.ip().to_string()),
        "method": method,
        "path": path,
        "host": headers.get("host"),
        "via_upstream": headers.get("x-via-upstream"),
        "headers": headers,
    })
    .to_string();
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        payload.len(),
        payload
    );
    let _ = stream.write_all(resp.as_bytes());
    Ok(())
}

/// Authenticated HTTP upstream proxy stub verifying Proxy-Authorization and resolving *.jjh.test internally.
pub struct TestHttpAuthUpstream {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    pub stats: Arc<UpstreamAuditStats>,
    thread: Option<JoinHandle<()>>,
}

impl TestHttpAuthUpstream {
    pub fn start(
        expected_user: &str,
        expected_pass: &str,
        via_label: &str,
        echo_addr: SocketAddr,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind http upstream");
        listener
            .set_nonblocking(true)
            .expect("nonblocking upstream");
        let addr = listener.local_addr().expect("upstream addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(UpstreamAuditStats::default());
        let expected_auth = format!(
            "Basic {}",
            base64_encode(format!("{expected_user}:{expected_pass}").as_bytes())
        );

        let s_clone = stop.clone();
        let st_clone = stats.clone();
        let lbl = via_label.to_string();
        let thread = thread::spawn(move || {
            while !s_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let exp = expected_auth.clone();
                        let st = st_clone.clone();
                        let lb = lbl.clone();
                        let sc = s_clone.clone();
                        thread::spawn(move || {
                            let _ =
                                handle_http_upstream_conn(stream, &exp, &lb, echo_addr, &st, &sc);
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
            stats,
            thread: Some(thread),
        }
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }
}

impl Drop for TestHttpAuthUpstream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

fn handle_http_upstream_conn(
    mut client: TcpStream,
    expected_auth: &str,
    via_label: &str,
    echo_addr: SocketAddr,
    stats: &UpstreamAuditStats,
    stop: &Arc<AtomicBool>,
) -> Result<(), String> {
    let _ = client.set_nonblocking(false);
    let _ = client.set_read_timeout(Some(Duration::from_millis(10000)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end;
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            head_end = pos + 4;
            break;
        }
        let n = client.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
    }

    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let target = parts.next().unwrap_or("/");
    let version = parts.next().unwrap_or("HTTP/1.1");

    let mut auth_ok = false;
    let mut fwd_headers = Vec::new();
    for l in lines {
        if l.is_empty() {
            continue;
        }
        if let Some((k, v)) = l.split_once(':') {
            if k.eq_ignore_ascii_case("proxy-authorization") {
                if v.trim() == expected_auth {
                    auth_ok = true;
                }
                continue;
            }
            if k.eq_ignore_ascii_case("proxy-connection") {
                continue;
            }
        }
        fwd_headers.push(l.to_string());
    }

    if !auth_ok {
        stats.rejected_count.fetch_add(1, Ordering::Relaxed);
        let _ = client.write_all(
            b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"JJH\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        return Ok(());
    }

    stats.authed_count.fetch_add(1, Ordering::Relaxed);
    stats
        .seen_targets
        .lock()
        .expect("seen lock")
        .push(target.to_string());

    let mut upstream = TcpStream::connect(echo_addr).map_err(|e| e.to_string())?;
    let _ = upstream.set_read_timeout(Some(Duration::from_millis(10000)));
    if method == "CONNECT" {
        let _ = client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
        let _ = upstream.write_all(&buf[head_end..]);
    } else {
        let origin_path = target
            .strip_prefix("http://")
            .and_then(|r| r.find('/').map(|i| &r[i..]))
            .unwrap_or("/");
        fwd_headers.push(format!("X-Via-Upstream: {via_label}"));
        let mut req = format!("{method} {origin_path} {version}\r\n");
        for h in fwd_headers {
            req.push_str(&h);
            req.push_str("\r\n");
        }
        req.push_str("\r\n");
        upstream
            .write_all(req.as_bytes())
            .map_err(|e| e.to_string())?;
        upstream
            .write_all(&buf[head_end..])
            .map_err(|e| e.to_string())?;
    }

    let Ok(mut c_r) = client.try_clone() else {
        return Ok(());
    };
    let Ok(mut u_w) = upstream.try_clone() else {
        return Ok(());
    };
    let sc = stop.clone();
    let t = thread::spawn(move || {
        let mut b = [0u8; 8192];
        while !sc.load(Ordering::Relaxed) {
            match c_r.read(&mut b) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if u_w.write_all(&b[..n]).is_err() {
                        break;
                    }
                }
            }
        }
        let _ = u_w.shutdown(Shutdown::Write);
    });
    let mut b = [0u8; 8192];
    while !stop.load(Ordering::Relaxed) {
        match upstream.read(&mut b) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if client.write_all(&b[..n]).is_err() {
                    break;
                }
            }
        }
    }
    let _ = client.shutdown(Shutdown::Write);
    let _ = t.join();
    Ok(())
}

/// Authenticated RFC 1928 + RFC 1929 SOCKS5 upstream stub verifying remote ATYP=0x03 domain requests.
pub struct TestSocks5AuthUpstream {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    pub stats: Arc<UpstreamAuditStats>,
    thread: Option<JoinHandle<()>>,
}

impl TestSocks5AuthUpstream {
    pub fn start(expected_user: &str, expected_pass: &str, echo_addr: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind socks5 upstream");
        listener.set_nonblocking(true).expect("nonblocking socks5");
        let addr = listener.local_addr().expect("socks5 addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(UpstreamAuditStats::default());

        let s_clone = stop.clone();
        let st_clone = stats.clone();
        let eu = expected_user.to_string();
        let ep = expected_pass.to_string();
        let thread = thread::spawn(move || {
            while !s_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let u = eu.clone();
                        let p = ep.clone();
                        let st = st_clone.clone();
                        let sc = s_clone.clone();
                        thread::spawn(move || {
                            let _ =
                                handle_socks5_upstream_conn(stream, &u, &p, echo_addr, &st, &sc);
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
            stats,
            thread: Some(thread),
        }
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }
}

impl Drop for TestSocks5AuthUpstream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

fn handle_socks5_upstream_conn(
    mut client: TcpStream,
    expected_user: &str,
    expected_pass: &str,
    echo_addr: SocketAddr,
    stats: &UpstreamAuditStats,
    stop: &Arc<AtomicBool>,
) -> Result<(), String> {
    let _ = client.set_nonblocking(false);
    let _ = client.set_read_timeout(Some(Duration::from_millis(10000)));
    let mut hdr = [0u8; 2];
    client.read_exact(&mut hdr).map_err(|e| e.to_string())?;
    let mut methods = vec![0u8; hdr[1] as usize];
    client.read_exact(&mut methods).map_err(|e| e.to_string())?;
    if !methods.contains(&0x02) {
        let _ = client.write_all(&[0x05, 0xFF]);
        return Ok(());
    }
    client.write_all(&[0x05, 0x02]).map_err(|e| e.to_string())?;

    let mut ver_ulen = [0u8; 2];
    client
        .read_exact(&mut ver_ulen)
        .map_err(|e| e.to_string())?;
    let mut ubuf = vec![0u8; ver_ulen[1] as usize];
    client.read_exact(&mut ubuf).map_err(|e| e.to_string())?;
    let mut plen = [0u8; 1];
    client.read_exact(&mut plen).map_err(|e| e.to_string())?;
    let mut pbuf = vec![0u8; plen[0] as usize];
    client.read_exact(&mut pbuf).map_err(|e| e.to_string())?;
    if String::from_utf8_lossy(&ubuf) != expected_user
        || String::from_utf8_lossy(&pbuf) != expected_pass
    {
        stats.rejected_count.fetch_add(1, Ordering::Relaxed);
        let _ = client.write_all(&[0x01, 0x01]);
        return Ok(());
    }
    client.write_all(&[0x01, 0x00]).map_err(|e| e.to_string())?;

    let mut req = [0u8; 4];
    client.read_exact(&mut req).map_err(|e| e.to_string())?;
    let target = match req[3] {
        0x03 => {
            let mut l = [0u8; 1];
            client.read_exact(&mut l).map_err(|e| e.to_string())?;
            let mut dom = vec![0u8; l[0] as usize];
            client.read_exact(&mut dom).map_err(|e| e.to_string())?;
            String::from_utf8_lossy(&dom).to_string()
        }
        0x01 => {
            let mut ip = [0u8; 4];
            client.read_exact(&mut ip).map_err(|e| e.to_string())?;
            format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
        }
        0x04 => {
            let mut ip = [0u8; 16];
            client.read_exact(&mut ip).map_err(|e| e.to_string())?;
            "ipv6".into()
        }
        _ => return Ok(()),
    };
    let mut port_b = [0u8; 2];
    client.read_exact(&mut port_b).map_err(|e| e.to_string())?;
    let target_port = u16::from_be_bytes(port_b);

    if target.ends_with(".invalid") {
        let _ = client.write_all(&[0x05, 0x04, 0x00, 0x01, 127, 0, 0, 1, 0, 0]);
        return Ok(());
    }

    stats.authed_count.fetch_add(1, Ordering::Relaxed);
    stats
        .seen_targets
        .lock()
        .expect("seen")
        .push(format!("{target}:{target_port}"));

    let mut upstream = TcpStream::connect(echo_addr).map_err(|e| e.to_string())?;
    let _ = upstream.set_read_timeout(Some(Duration::from_millis(10000)));
    let _ = client.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]);

    let Ok(mut c_r) = client.try_clone() else {
        return Ok(());
    };
    let Ok(mut u_w) = upstream.try_clone() else {
        return Ok(());
    };
    let sc = stop.clone();
    let t = thread::spawn(move || {
        let mut b = [0u8; 8192];
        while !sc.load(Ordering::Relaxed) {
            match c_r.read(&mut b) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if u_w.write_all(&b[..n]).is_err() {
                        break;
                    }
                }
            }
        }
        let _ = u_w.shutdown(Shutdown::Write);
    });
    let mut b = [0u8; 8192];
    while !stop.load(Ordering::Relaxed) {
        match upstream.read(&mut b) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if client.write_all(&b[..n]).is_err() {
                    break;
                }
            }
        }
    }
    let _ = client.shutdown(Shutdown::Write);
    let _ = t.join();
    Ok(())
}
