use crate::config::UpstreamProxyConfig;
use jjh_domain::{DomainError, ErrorCode};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0usize;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
        let n = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
        out.push(B64_TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64_TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(if i + 1 < input.len() {
            B64_TABLE[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if i + 2 < input.len() {
            B64_TABLE[(n & 0x3f) as usize] as char
        } else {
            '='
        });
        i += 3;
    }
    out
}

pub fn basic_proxy_auth_header(cfg: &UpstreamProxyConfig) -> Option<String> {
    let user = cfg.username.as_deref()?;
    let pass = cfg.password.as_deref().unwrap_or("");
    let raw = format!("{user}:{pass}");
    Some(format!("Basic {}", base64_encode(raw.as_bytes())))
}

pub fn connect_tcp_with_timeout(
    host: &str,
    port: u16,
    timeout_ms: u64,
) -> Result<TcpStream, DomainError> {
    let addr_str = format!("{host}:{port}");
    let addrs: Vec<SocketAddr> = addr_str
        .to_socket_addrs()
        .map_err(|e| {
            DomainError::new(
                ErrorCode::IpcError,
                format!("cannot resolve upstream address {addr_str}: {e}"),
            )
        })?
        .collect();
    let timeout = Duration::from_millis(timeout_ms.max(500));
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => {
                let _ = stream.set_read_timeout(Some(Duration::from_millis(15000)));
                let _ = stream.set_write_timeout(Some(Duration::from_millis(15000)));
                return Ok(stream);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(DomainError::new(
        ErrorCode::IpcError,
        format!(
            "TCP connect to {addr_str} failed: {}",
            last_err.map_or_else(|| "unknown error".into(), |e| e.to_string())
        ),
    ))
}

/// Opens a SOCKS5 upstream TCP tunnel carrying ATYP=0x03 domain name for remote DNS resolution.
pub fn socks5_connect_remote_dns(
    cfg: &UpstreamProxyConfig,
    target_host: &str,
    target_port: u16,
    timeout_ms: u64,
) -> Result<TcpStream, DomainError> {
    let mut stream = connect_tcp_with_timeout(&cfg.host, cfg.port, timeout_ms)?;
    let has_auth = cfg.username.as_deref().is_some_and(|u| !u.is_empty());

    // Greeting: version 5 + auth method list
    if has_auth {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).map_err(|e| {
            DomainError::new(ErrorCode::IpcError, format!("socks5 hello write: {e}"))
        })?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).map_err(|e| {
            DomainError::new(ErrorCode::IpcError, format!("socks5 hello write: {e}"))
        })?;
    }

    let mut method_resp = [0u8; 2];
    stream
        .read_exact(&mut method_resp)
        .map_err(|e| DomainError::new(ErrorCode::IpcError, format!("socks5 method read: {e}")))?;
    if method_resp[0] != 0x05 || method_resp[1] == 0xFF {
        return Err(DomainError::new(
            ErrorCode::IpcError,
            format!("socks5 upstream rejected auth methods: {:?}", method_resp),
        ));
    }

    if method_resp[1] == 0x02 {
        let user = cfg.username.as_deref().unwrap_or("").as_bytes();
        let pass = cfg.password.as_deref().unwrap_or("").as_bytes();
        if user.len() > 255 || pass.len() > 255 {
            return Err(DomainError::new(
                ErrorCode::IpcError,
                "socks5 username/password exceeds 255 bytes",
            ));
        }
        let mut auth_pkt = Vec::with_capacity(3 + user.len() + pass.len());
        auth_pkt.push(0x01);
        auth_pkt.push(user.len() as u8);
        auth_pkt.extend_from_slice(user);
        auth_pkt.push(pass.len() as u8);
        auth_pkt.extend_from_slice(pass);
        stream.write_all(&auth_pkt).map_err(|e| {
            DomainError::new(ErrorCode::IpcError, format!("socks5 auth write: {e}"))
        })?;
        let mut auth_resp = [0u8; 2];
        stream
            .read_exact(&mut auth_resp)
            .map_err(|e| DomainError::new(ErrorCode::IpcError, format!("socks5 auth read: {e}")))?;
        if auth_resp[1] != 0x00 {
            return Err(DomainError::new(
                ErrorCode::IpcError,
                format!(
                    "socks5 upstream authentication rejected (status={})",
                    auth_resp[1]
                ),
            ));
        }
    } else if method_resp[1] != 0x00 {
        return Err(DomainError::new(
            ErrorCode::IpcError,
            format!("unexpected socks5 method selected: {}", method_resp[1]),
        ));
    }

    // CONNECT request: force ATYP=0x03 for hostnames when remote_dns is enabled
    let mut req = Vec::with_capacity(7 + target_host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    if !cfg.remote_dns {
        if let Ok(ip) = target_host.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) => {
                    req.push(0x01);
                    req.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    req.push(0x04);
                    req.extend_from_slice(&v6.octets());
                }
            }
        } else {
            append_domain_atyp(&mut req, target_host)?;
        }
    } else if let Ok(v4) = target_host.parse::<Ipv4Addr>() {
        req.push(0x01);
        req.extend_from_slice(&v4.octets());
    } else if let Ok(v6) = target_host.parse::<Ipv6Addr>() {
        req.push(0x04);
        req.extend_from_slice(&v6.octets());
    } else {
        append_domain_atyp(&mut req, target_host)?;
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    stream
        .write_all(&req)
        .map_err(|e| DomainError::new(ErrorCode::IpcError, format!("socks5 connect write: {e}")))?;

    let mut hdr = [0u8; 4];
    stream
        .read_exact(&mut hdr)
        .map_err(|e| DomainError::new(ErrorCode::IpcError, format!("socks5 reply read: {e}")))?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(DomainError::new(
            ErrorCode::IpcError,
            format!("socks5 CONNECT failed with reply code {}", hdr[1]),
        ));
    }

    let addr_len = match hdr[3] {
        0x01 => 4usize,
        0x04 => 16usize,
        0x03 => {
            let mut l = [0u8; 1];
            stream
                .read_exact(&mut l)
                .map_err(|e| DomainError::new(ErrorCode::IpcError, e.to_string()))?;
            l[0] as usize
        }
        other => {
            return Err(DomainError::new(
                ErrorCode::IpcError,
                format!("unknown socks5 reply ATYP {other}"),
            ));
        }
    };
    let mut skip = vec![0u8; addr_len + 2];
    stream
        .read_exact(&mut skip)
        .map_err(|e| DomainError::new(ErrorCode::IpcError, format!("socks5 reply drain: {e}")))?;
    Ok(stream)
}

fn append_domain_atyp(req: &mut Vec<u8>, host: &str) -> Result<(), DomainError> {
    let b = host.as_bytes();
    if b.is_empty() || b.len() > 255 {
        return Err(DomainError::new(
            ErrorCode::IpcError,
            format!("invalid socks5 domain length: {host}"),
        ));
    }
    req.push(0x03);
    req.push(b.len() as u8);
    req.extend_from_slice(b);
    Ok(())
}
