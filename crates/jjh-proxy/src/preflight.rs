use crate::config::{PreflightReport, ProxyScheme, UpstreamProxyConfig};
use crate::socks5::{basic_proxy_auth_header, connect_tcp_with_timeout, socks5_connect_remote_dns};
use jjh_domain::{DomainError, ErrorCode};
use std::io::{Read, Write};
use std::time::Instant;

fn parse_http_url(url: &str) -> Option<(String, u16, String)> {
    let rest = url.strip_prefix("http://")?;
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = if let Some((h, p)) = host_port.rsplit_once(':') {
        (h.to_string(), p.parse::<u16>().ok()?)
    } else {
        (host_port.to_string(), 80)
    };
    Some((host, port, path.to_string()))
}

fn extract_ip_hint(body: &str) -> Option<String> {
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(body) {
        for key in ["egress_ip", "ip", "origin", "client_ip"] {
            if let Some(s) = val.get(key).and_then(|v| v.as_str()) {
                return Some(s.to_string());
            }
        }
    }
    None
}

/// Runs pre-launch upstream proxy check with hard timeout. When `fail_closed` is set and upstream fails,
/// returns Err so caller refuses browser launch.
pub fn preflight_proxy(
    cfg: &UpstreamProxyConfig,
    timeout_ms: u64,
) -> Result<PreflightReport, DomainError> {
    let t0 = Instant::now();
    if cfg.scheme == ProxyScheme::Direct {
        return Ok(PreflightReport {
            ok: true,
            scheme: ProxyScheme::Direct,
            latency_ms: 0,
            egress_ip: Some("direct-local".into()),
            upstream_banner: None,
            detail: "DIRECT mode (no upstream proxy)".into(),
        });
    }

    if cfg.host.trim().is_empty() || cfg.port == 0 {
        return Err(DomainError::new(
            ErrorCode::IpcError,
            "proxy preflight failed: upstream host/port is empty",
        ));
    }

    match cfg.scheme {
        ProxyScheme::Direct => unreachable!(),
        ProxyScheme::Socks5 => {
            if let Some(probe) = cfg.probe_url.as_deref().and_then(parse_http_url) {
                let mut stream = socks5_connect_remote_dns(cfg, &probe.0, probe.1, timeout_ms)?;
                let req = format!(
                    "GET {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\n\r\n",
                    probe.2, probe.0, probe.1
                );
                stream
                    .write_all(req.as_bytes())
                    .map_err(|e| DomainError::new(ErrorCode::IpcError, e.to_string()))?;
                let mut raw = String::new();
                let _ = stream.read_to_string(&mut raw);
                let body = raw.split("\r\n\r\n").nth(1).unwrap_or("");
                let status_ok = raw
                    .lines()
                    .next()
                    .is_some_and(|l| l.contains(" 200 ") || l.contains(" 204 "));
                if !status_ok {
                    return Err(DomainError::new(
                        ErrorCode::IpcError,
                        format!(
                            "SOCKS5 preflight probe returned non-200: {}",
                            raw.lines().next().unwrap_or("")
                        ),
                    ));
                }
                return Ok(PreflightReport {
                    ok: true,
                    scheme: cfg.scheme,
                    latency_ms: t0.elapsed().as_millis() as u64,
                    egress_ip: extract_ip_hint(body),
                    upstream_banner: Some("SOCKS5".into()),
                    detail: format!(
                        "SOCKS5 remote DNS + probe OK ({}ms)",
                        t0.elapsed().as_millis()
                    ),
                });
            }

            // Protocol auth check even without external probe URL: TCP + SOCKS5 hello/auth roundtrip
            let err_or_ok = socks5_connect_remote_dns(cfg, "preflight.jjh.invalid", 80, timeout_ms);
            match err_or_ok {
                Ok(_) => {}
                Err(e)
                    if e.message.contains("authentication rejected")
                        || e.message.contains("TCP connect")
                        || e.message.contains("hello")
                        || e.message.contains("method") =>
                {
                    return Err(e);
                }
                Err(_) => {
                    // Upstream reachable and auth accepted; target preflight.jjh.invalid rejected as expected
                }
            }
            let host_ip_fallback = cfg
                .host
                .parse::<std::net::IpAddr>()
                .ok()
                .filter(|ip| !ip.is_loopback())
                .map(|ip| ip.to_string());
            Ok(PreflightReport {
                ok: true,
                scheme: cfg.scheme,
                latency_ms: t0.elapsed().as_millis() as u64,
                egress_ip: host_ip_fallback,
                upstream_banner: Some("SOCKS5".into()),
                detail: format!("SOCKS5 handshake/auth OK ({}ms)", t0.elapsed().as_millis()),
            })
        }
        ProxyScheme::Http | ProxyScheme::Https => {
            let mut stream = connect_tcp_with_timeout(&cfg.host, cfg.port, timeout_ms)?;
            let auth_hdr = basic_proxy_auth_header(cfg)
                .map_or_else(String::new, |v| format!("Proxy-Authorization: {v}\r\n"));
            if let Some(probe_url) = cfg.probe_url.as_deref() {
                if let Some((h, p, _)) = parse_http_url(probe_url) {
                    let req = format!(
                        "GET {probe_url} HTTP/1.1\r\nHost: {h}:{p}\r\n{auth_hdr}Connection: close\r\n\r\n"
                    );
                    stream
                        .write_all(req.as_bytes())
                        .map_err(|e| DomainError::new(ErrorCode::IpcError, e.to_string()))?;
                    let mut raw = String::new();
                    let _ = stream.read_to_string(&mut raw);
                    let first = raw.lines().next().unwrap_or("");
                    if first.contains(" 407 ") {
                        return Err(DomainError::new(
                            ErrorCode::IpcError,
                            "HTTP proxy preflight rejected credentials (407)",
                        ));
                    }
                    if !(first.contains(" 200 ") || first.contains(" 204 ")) {
                        return Err(DomainError::new(
                            ErrorCode::IpcError,
                            format!("HTTP proxy preflight non-200 status: {first}"),
                        ));
                    }
                    let body = raw.split("\r\n\r\n").nth(1).unwrap_or("");
                    return Ok(PreflightReport {
                        ok: true,
                        scheme: cfg.scheme,
                        latency_ms: t0.elapsed().as_millis() as u64,
                        egress_ip: extract_ip_hint(body),
                        upstream_banner: Some("HTTP".into()),
                        detail: format!(
                            "HTTP proxy preflight + probe OK ({}ms)",
                            t0.elapsed().as_millis()
                        ),
                    });
                }
            }
            let host_ip_fallback = cfg
                .host
                .parse::<std::net::IpAddr>()
                .ok()
                .filter(|ip| !ip.is_loopback())
                .map(|ip| ip.to_string());
            Ok(PreflightReport {
                ok: true,
                scheme: cfg.scheme,
                latency_ms: t0.elapsed().as_millis() as u64,
                egress_ip: host_ip_fallback,
                upstream_banner: Some("HTTP".into()),
                detail: format!(
                    "HTTP upstream TCP reachable ({}ms)",
                    t0.elapsed().as_millis()
                ),
            })
        }
    }
}
