pub mod bridge;
pub mod config;
pub mod geoip;
pub mod preflight;
pub mod socks5;
pub mod test_stubs;

pub use bridge::ProxyBridge;
pub use config::{
    parse_proxy_line, HeaderRewriteRules, PreflightReport, ProxyScheme, UpstreamProxyConfig,
};
pub use geoip::{
    ensure_geoip_db, geoip_db_path, lookup_ip_geo, GeoDbStatus, GeoIpSource, GeoLocationInfo,
};
pub use preflight::preflight_proxy;
pub use test_stubs::{TestEchoServer, TestHttpAuthUpstream, TestSocks5AuthUpstream};

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpStream;

    #[test]
    fn debug_redacts_proxy_password() {
        let cfg = UpstreamProxyConfig {
            scheme: ProxyScheme::Socks5,
            host: "127.0.0.1".into(),
            port: 1080,
            username: Some("alice".into()),
            password: Some("super_secret_pw_999".into()),
            fail_closed: true,
            remote_dns: true,
            probe_url: None,
        };
        let dbg = format!("{cfg:?}");
        let sum = cfg.sanitized_summary();
        assert!(!dbg.contains("super_secret_pw_999"));
        assert!(!sum.contains("super_secret_pw_999"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn http_and_socks5_auth_bridges_route_with_remote_dns_and_clean_preflight() {
        let echo = TestEchoServer::start();
        let http_up =
            TestHttpAuthUpstream::start("u_http", "p_http_secret", "upstream-http", echo.addr());
        let socks_up = TestSocks5AuthUpstream::start("u_s5", "p_s5_secret", echo.addr());

        // 1. Wrong creds fail preflight (fail-closed)
        let bad_http = UpstreamProxyConfig {
            scheme: ProxyScheme::Http,
            host: "127.0.0.1".into(),
            port: http_up.port(),
            username: Some("u_http".into()),
            password: Some("wrong_pass".into()),
            fail_closed: true,
            remote_dns: true,
            probe_url: Some(format!("http://profile-a.jjh.test:{}/echo", echo.port())),
        };
        assert!(preflight_proxy(&bad_http, 3000).is_err());

        // 2. HTTP Auth Bridge -> sends request via local 127.0.0.1:0 without caller creds
        let ok_http = UpstreamProxyConfig {
            password: Some("p_http_secret".into()),
            ..bad_http
        };
        let pf1 = preflight_proxy(&ok_http, 3000).expect("http preflight ok");
        assert!(pf1.ok);
        let br_http =
            ProxyBridge::start(ok_http, HeaderRewriteRules::default()).expect("http bridge");
        let mut c1 = TcpStream::connect(br_http.local_addr()).expect("conn bridge1");
        let req1 = format!(
            "GET http://profile-a.jjh.test:{}/echo HTTP/1.1\r\nHost: profile-a.jjh.test:{}\r\nConnection: close\r\n\r\n",
            echo.port(),
            echo.port()
        );
        c1.write_all(req1.as_bytes()).expect("w1");
        let mut resp1 = String::new();
        c1.read_to_string(&mut resp1).expect("r1");
        assert!(resp1.contains("upstream-http"));
        assert!(resp1.contains("profile-a.jjh.test"));

        // 3. SOCKS5 Auth Bridge -> remote DNS domain ATYP=0x03
        let ok_socks = UpstreamProxyConfig {
            scheme: ProxyScheme::Socks5,
            host: "127.0.0.1".into(),
            port: socks_up.port(),
            username: Some("u_s5".into()),
            password: Some("p_s5_secret".into()),
            fail_closed: true,
            remote_dns: true,
            probe_url: Some(format!("http://profile-b.jjh.test:{}/echo", echo.port())),
        };
        let pf2 = preflight_proxy(&ok_socks, 3000).expect("socks preflight ok");
        assert!(pf2.ok);
        let br_socks =
            ProxyBridge::start(ok_socks, HeaderRewriteRules::default()).expect("socks bridge");
        let mut c2 = TcpStream::connect(br_socks.local_addr()).expect("conn bridge2");
        let req2 = format!(
            "GET http://profile-b.jjh.test:{}/echo HTTP/1.1\r\nHost: profile-b.jjh.test:{}\r\nConnection: close\r\n\r\n",
            echo.port(),
            echo.port()
        );
        c2.write_all(req2.as_bytes()).expect("w2");
        let mut resp2 = String::new();
        c2.read_to_string(&mut resp2).expect("r2");
        assert!(resp2.contains("profile-b.jjh.test"));
        assert!(socks_up
            .stats
            .seen_targets
            .lock()
            .expect("seen")
            .iter()
            .any(|s| s.starts_with("profile-b.jjh.test:")));

        // 4. Bridge drop releases ephemeral port promptly
        let bound_addr = br_socks.local_addr();
        drop(br_socks);
        assert!(
            TcpStream::connect_timeout(&bound_addr, std::time::Duration::from_millis(300)).is_err()
        );
    }
}
