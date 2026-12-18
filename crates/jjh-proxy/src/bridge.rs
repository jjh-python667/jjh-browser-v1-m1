use crate::config::{HeaderRewriteRules, ProxyScheme, UpstreamProxyConfig};
use crate::socks5::{basic_proxy_auth_header, connect_tcp_with_timeout, socks5_connect_remote_dns};
use jjh_domain::{DomainError, ErrorCode};
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

pub struct ProxyBridge {
    local_addr: SocketAddr,
    stop_flag: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

impl ProxyBridge {
    pub fn start(
        upstream: UpstreamProxyConfig,
        headers: HeaderRewriteRules,
    ) -> Result<Self, DomainError> {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| {
            DomainError::new(
                ErrorCode::IpcError,
                format!("failed to bind local proxy bridge 127.0.0.1:0: {e}"),
            )
        })?;
        listener.set_nonblocking(true).map_err(|e| {
            DomainError::new(ErrorCode::IpcError, format!("set_nonblocking failed: {e}"))
        })?;
        let local_addr = listener.local_addr().map_err(|e| {
            DomainError::new(ErrorCode::IpcError, format!("local_addr failed: {e}"))
        })?;
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_clone = stop_flag.clone();
        let cfg = Arc::new(upstream);
        let rules = Arc::new(headers);

        let handle = thread::spawn(move || {
            while !stop_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _peer)) => {
                        let c = cfg.clone();
                        let r = rules.clone();
                        let s = stop_clone.clone();
                        thread::spawn(move || {
                            let _ = handle_client(stream, &c, &r, &s);
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            local_addr,
            stop_flag,
            accept_thread: Some(handle),
        })
    }

    pub fn local_port(&self) -> u16 {
        self.local_addr.port()
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn chromium_proxy_flag(&self) -> String {
        format!("--proxy-server=http://127.0.0.1:{}", self.local_port())
    }
}

impl Drop for ProxyBridge {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        if let Some(h) = self.accept_thread.take() {
            let _ = h.join();
        }
    }
}

fn read_http_head(stream: &mut TcpStream) -> Result<(Vec<u8>, Vec<u8>), String> {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(15000)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(15000)));
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = buf[..pos + 4].to_vec();
            let rest = buf[pos + 4..].to_vec();
            return Ok((head, rest));
        }
        let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("EOF before HTTP headers".into());
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > 65536 {
            return Err("HTTP header too large".into());
        }
    }
}

fn parse_host_port(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let trimmed = authority.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (ip, after) = rest.split_once(']')?;
        let port = after
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(default_port);
        return Some((ip.to_string(), port));
    }
    if let Some((h, p)) = trimmed.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return Some((h.to_string(), port));
        }
    }
    Some((trimmed.to_string(), default_port))
}

fn relay_bidirectional(
    mut client: TcpStream,
    mut upstream: TcpStream,
    initial_to_upstream: &[u8],
    stop: &Arc<AtomicBool>,
) {
    if !initial_to_upstream.is_empty() && upstream.write_all(initial_to_upstream).is_err() {
        return;
    }
    let Ok(mut c_read) = client.try_clone() else {
        return;
    };
    let Ok(mut u_write) = upstream.try_clone() else {
        return;
    };
    let stop_c = stop.clone();
    let t1 = thread::spawn(move || {
        let mut buf = [0u8; 16384];
        while !stop_c.load(Ordering::Relaxed) {
            match c_read.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if u_write.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
                Err(ref e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    break
                }
                Err(_) => break,
            }
        }
        let _ = u_write.shutdown(Shutdown::Write);
    });

    let mut buf = [0u8; 16384];
    while !stop.load(Ordering::Relaxed) {
        match upstream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if client.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            Err(ref e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                break
            }
            Err(_) => break,
        }
    }
    let _ = client.shutdown(Shutdown::Write);
    let _ = t1.join();
}

fn rewrite_http_request(
    head: &[u8],
    rules: &HeaderRewriteRules,
    extra_upstream_auth: Option<&str>,
    convert_to_origin_form: bool,
) -> (Vec<u8>, String, u16) {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let target = parts.next().unwrap_or("/");
    let version = parts.next().unwrap_or("HTTP/1.1");

    let mut target_host = String::new();
    let mut target_port: u16 = 80;
    let mut origin_target = target.to_string();

    if let Some(after_scheme) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
    {
        let (auth, path) = match after_scheme.find('/') {
            Some(i) => (&after_scheme[..i], &after_scheme[i..]),
            None => (after_scheme, "/"),
        };
        if let Some((h, p)) = parse_host_port(
            auth,
            if target.starts_with("https://") {
                443
            } else {
                80
            },
        ) {
            target_host = h;
            target_port = p;
        }
        if convert_to_origin_form {
            origin_target = path.to_string();
        }
    }

    let mut out_headers = Vec::new();
    let mut has_host = false;
    for l in lines {
        if l.is_empty() {
            continue;
        }
        let lower = l.to_ascii_lowercase();
        if lower.starts_with("proxy-authorization:")
            || lower.starts_with("proxy-connection:")
            || lower.starts_with("connection:")
        {
            continue;
        }
        if let Some(hp) = l
            .split_once(':')
            .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
        {
            has_host = true;
            if target_host.is_empty() {
                if let Some((h, p)) = parse_host_port(hp.1, 80) {
                    target_host = h;
                    target_port = p;
                }
            }
        }
        if rules.user_agent.is_some() && lower.starts_with("user-agent:") {
            continue;
        }
        if rules.accept_language.is_some() && lower.starts_with("accept-language:") {
            continue;
        }
        if rules.sec_ch_ua.is_some() && lower.starts_with("sec-ch-ua:") {
            continue;
        }
        if rules.sec_ch_ua_platform.is_some() && lower.starts_with("sec-ch-ua-platform:") {
            continue;
        }
        if rules.sec_ch_ua_mobile.is_some() && lower.starts_with("sec-ch-ua-mobile:") {
            continue;
        }
        out_headers.push(l.to_string());
    }

    if !has_host && !target_host.is_empty() {
        out_headers.push(format!("Host: {target_host}:{target_port}"));
    }
    if let Some(ua) = &rules.user_agent {
        out_headers.push(format!("User-Agent: {ua}"));
    }
    if let Some(al) = &rules.accept_language {
        out_headers.push(format!("Accept-Language: {al}"));
    }
    if let Some(ch) = &rules.sec_ch_ua {
        out_headers.push(format!("Sec-CH-UA: {ch}"));
    }
    if let Some(pl) = &rules.sec_ch_ua_platform {
        out_headers.push(format!("Sec-CH-UA-Platform: {pl}"));
    }
    if let Some(mob) = &rules.sec_ch_ua_mobile {
        out_headers.push(format!("Sec-CH-UA-Mobile: {mob}"));
    }
    if let Some(auth) = extra_upstream_auth {
        out_headers.push(format!("Proxy-Authorization: {auth}"));
    }
    // Force per-request socket boundary on plain HTTP proxy requests so follow-up keep-alive requests also get header rewrites.
    out_headers.push("Connection: close".to_string());

    let final_req_line = format!("{method} {origin_target} {version}");
    let mut rebuilt = String::new();
    rebuilt.push_str(&final_req_line);
    rebuilt.push_str("\r\n");
    for h in out_headers {
        rebuilt.push_str(&h);
        rebuilt.push_str("\r\n");
    }
    rebuilt.push_str("\r\n");
    (rebuilt.into_bytes(), target_host, target_port)
}

fn handle_client(
    mut client: TcpStream,
    cfg: &UpstreamProxyConfig,
    rules: &HeaderRewriteRules,
    stop: &Arc<AtomicBool>,
) -> Result<(), String> {
    let (head, rest) = read_http_head(&mut client)?;
    let first_line = String::from_utf8_lossy(&head)
        .lines()
        .next()
        .unwrap_or("")
        .to_string();

    if let Some(connect_rest) = first_line.strip_prefix("CONNECT ") {
        let authority = connect_rest.split_whitespace().next().unwrap_or("");
        let (host, port) =
            parse_host_port(authority, 443).ok_or_else(|| "bad CONNECT target".to_string())?;
        let upstream = open_tunnel_stream(cfg, &host, port).map_err(|e| {
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
            e.message
        })?;
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .map_err(|e| e.to_string())?;
        relay_bidirectional(client, upstream, &rest, stop);
        return Ok(());
    }

    match cfg.scheme {
        ProxyScheme::Http | ProxyScheme::Https => {
            let auth = basic_proxy_auth_header(cfg);
            let (rebuilt, _h, _p) = rewrite_http_request(&head, rules, auth.as_deref(), false);
            let mut full = rebuilt;
            full.extend_from_slice(&rest);
            let upstream =
                connect_tcp_with_timeout(&cfg.host, cfg.port, 10000).map_err(|e| e.message)?;
            relay_bidirectional(client, upstream, &full, stop);
        }
        ProxyScheme::Socks5 | ProxyScheme::Direct => {
            let (rebuilt, host, port) = rewrite_http_request(&head, rules, None, true);
            if host.is_empty() {
                let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
                return Err("missing host in HTTP request".into());
            }
            let upstream = open_tunnel_stream(cfg, &host, port).map_err(|e| {
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
                e.message
            })?;
            let mut full = rebuilt;
            full.extend_from_slice(&rest);
            relay_bidirectional(client, upstream, &full, stop);
        }
    }
    Ok(())
}

fn open_tunnel_stream(
    cfg: &UpstreamProxyConfig,
    host: &str,
    port: u16,
) -> Result<TcpStream, DomainError> {
    match cfg.scheme {
        ProxyScheme::Direct => connect_tcp_with_timeout(host, port, 10000),
        ProxyScheme::Socks5 => socks5_connect_remote_dns(cfg, host, port, 10000),
        ProxyScheme::Http | ProxyScheme::Https => {
            let mut upstream = connect_tcp_with_timeout(&cfg.host, cfg.port, 10000)?;
            let auth = basic_proxy_auth_header(cfg)
                .map_or_else(String::new, |v| format!("Proxy-Authorization: {v}\r\n"));
            let req =
                format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n{auth}\r\n");
            upstream
                .write_all(req.as_bytes())
                .map_err(|e| DomainError::new(ErrorCode::IpcError, e.to_string()))?;
            let (resp_head, _extra) = read_http_head(&mut upstream)
                .map_err(|e| DomainError::new(ErrorCode::IpcError, e))?;
            let status_line = String::from_utf8_lossy(&resp_head)
                .lines()
                .next()
                .unwrap_or("")
                .to_string();
            if !status_line.contains(" 200 ") {
                return Err(DomainError::new(
                    ErrorCode::IpcError,
                    format!("upstream HTTP CONNECT failed: {status_line}"),
                ));
            }
            Ok(upstream)
        }
    }
}
