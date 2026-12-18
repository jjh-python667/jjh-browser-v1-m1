use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyScheme {
    Direct,
    Http,
    Https,
    Socks5,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamProxyConfig {
    pub scheme: ProxyScheme,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub fail_closed: bool,
    pub remote_dns: bool,
    pub probe_url: Option<String>,
}

impl Default for UpstreamProxyConfig {
    fn default() -> Self {
        Self {
            scheme: ProxyScheme::Direct,
            host: String::new(),
            port: 0,
            username: None,
            password: None,
            fail_closed: true,
            remote_dns: true,
            probe_url: None,
        }
    }
}

impl fmt::Debug for UpstreamProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpstreamProxyConfig")
            .field("scheme", &self.scheme)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("fail_closed", &self.fail_closed)
            .field("remote_dns", &self.remote_dns)
            .field("probe_url", &self.probe_url)
            .finish()
    }
}

impl UpstreamProxyConfig {
    pub fn sanitized_summary(&self) -> String {
        match self.scheme {
            ProxyScheme::Direct => "DIRECT".to_string(),
            s => {
                let auth = self
                    .username
                    .as_deref()
                    .filter(|u| !u.is_empty())
                    .map_or_else(|| "noauth".to_string(), |u| format!("auth:{u}"));
                format!("{s:?} {}:{} ({auth})", self.host, self.port)
            }
        }
    }
}

/// Optional HTTP header alignment rules used by M3 Layer C.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderRewriteRules {
    pub user_agent: Option<String>,
    pub accept_language: Option<String>,
    pub sec_ch_ua: Option<String>,
    pub sec_ch_ua_platform: Option<String>,
    pub sec_ch_ua_mobile: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightReport {
    pub ok: bool,
    pub scheme: ProxyScheme,
    pub latency_ms: u64,
    pub egress_ip: Option<String>,
    pub upstream_banner: Option<String>,
    pub detail: String,
}

/// Parses a single-line proxy string in common formats:
/// - empty / `direct` / `直连` -> `ProxyScheme::Direct`
/// - `http://[user:pass@]host:port` / `https://...` / `socks5://...` / `socks5h://...`
/// - `user:pass@host:port` (defaults to HTTP)
/// - `host:port:user:pass` (defaults to HTTP)
/// - `host:port` (defaults to HTTP)
pub fn parse_proxy_line(raw: &str) -> Result<UpstreamProxyConfig, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("direct")
        || trimmed == "直连"
        || trimmed.eq_ignore_ascii_case("none")
    {
        return Ok(UpstreamProxyConfig::default());
    }

    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("http://") {
        (ProxyScheme::Http, r)
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        (ProxyScheme::Https, r)
    } else if let Some(r) = trimmed
        .strip_prefix("socks5h://")
        .or_else(|| trimmed.strip_prefix("socks5://"))
        .or_else(|| trimmed.strip_prefix("socks://"))
    {
        (ProxyScheme::Socks5, r)
    } else if trimmed.contains("://") {
        return Err("不支持的代理协议，仅支持 http://、https://、socks5:// 或直连".to_string());
    } else {
        (ProxyScheme::Http, trimmed)
    };

    let rest = rest.trim_end_matches('/');
    if let Some((auth_part, host_port)) = rest.rsplit_once('@') {
        let (host, port) = split_host_port(host_port)?;
        let (user, pass) = match auth_part.split_once(':') {
            Some((u, p)) => (
                (!u.is_empty()).then(|| u.to_string()),
                (!p.is_empty()).then(|| p.to_string()),
            ),
            None => ((!auth_part.is_empty()).then(|| auth_part.to_string()), None),
        };
        return Ok(UpstreamProxyConfig {
            scheme,
            host,
            port,
            username: user,
            password: pass,
            fail_closed: true,
            remote_dns: true,
            probe_url: None,
        });
    }

    // Check host:port:user:pass (4+ colon-separated parts without brackets)
    if !rest.starts_with('[') {
        let parts: Vec<&str> = rest.splitn(4, ':').collect();
        if parts.len() == 4 {
            let host = parts[0].trim();
            if host.is_empty() {
                return Err("代理主机名不能为空".to_string());
            }
            let port: u16 = parts[1]
                .trim()
                .parse()
                .map_err(|_| format!("代理端口无效: {}", parts[1]))?;
            if port == 0 {
                return Err("代理端口不能为 0".to_string());
            }
            return Ok(UpstreamProxyConfig {
                scheme,
                host: host.to_string(),
                port,
                username: (!parts[2].is_empty()).then(|| parts[2].to_string()),
                password: (!parts[3].is_empty()).then(|| parts[3].to_string()),
                fail_closed: true,
                remote_dns: true,
                probe_url: None,
            });
        }
    }

    let (host, port) = split_host_port(rest)?;
    Ok(UpstreamProxyConfig {
        scheme,
        host,
        port,
        username: None,
        password: None,
        fail_closed: true,
        remote_dns: true,
        probe_url: None,
    })
}

fn split_host_port(input: &str) -> Result<(String, u16), String> {
    let s = input.trim();
    if let Some(after_open) = s.strip_prefix('[') {
        let (host, port_part) = after_open
            .split_once("]:")
            .ok_or_else(|| "IPv6 代理格式应为 [host]:port".to_string())?;
        let port: u16 = port_part
            .trim()
            .parse()
            .map_err(|_| format!("代理端口无效: {port_part}"))?;
        if host.trim().is_empty() || port == 0 {
            return Err("代理主机或端口无效".to_string());
        }
        return Ok((host.trim().to_string(), port));
    }
    let (host, port_str) = s
        .rsplit_once(':')
        .ok_or_else(|| "代理格式缺少端口，例如 127.0.0.1:8080 或 ip:port:user:pass".to_string())?;
    if host.trim().is_empty() {
        return Err("代理主机名不能为空".to_string());
    }
    let port: u16 = port_str
        .trim()
        .parse()
        .map_err(|_| format!("代理端口无效: {port_str}"))?;
    if port == 0 {
        return Err("代理端口不能为 0".to_string());
    }
    Ok((host.trim().to_string(), port))
}

#[cfg(test)]
mod parse_tests {
    use super::*;

    #[test]
    fn parses_common_single_line_proxy_formats() {
        assert_eq!(
            parse_proxy_line("直连").unwrap().scheme,
            ProxyScheme::Direct
        );
        let a = parse_proxy_line("1.2.3.4:8080:user1:pass1").unwrap();
        assert_eq!(a.scheme, ProxyScheme::Http);
        assert_eq!(a.host, "1.2.3.4");
        assert_eq!(a.port, 8080);
        assert_eq!(a.username.as_deref(), Some("user1"));
        assert_eq!(a.password.as_deref(), Some("pass1"));

        let b = parse_proxy_line("socks5://u2:p2@5.6.7.8:1080").unwrap();
        assert_eq!(b.scheme, ProxyScheme::Socks5);
        assert_eq!(b.host, "5.6.7.8");
        assert_eq!(b.port, 1080);
        assert_eq!(b.username.as_deref(), Some("u2"));
        assert_eq!(b.password.as_deref(), Some("p2"));

        let c = parse_proxy_line("u3:p3@proxy.example:3128").unwrap();
        assert_eq!(c.scheme, ProxyScheme::Http);
        assert_eq!(c.host, "proxy.example");
        assert_eq!(c.port, 3128);

        assert!(parse_proxy_line("1.2.3.4:0").is_err());
    }
}
