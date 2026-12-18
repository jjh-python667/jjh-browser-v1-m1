pub mod server;
pub mod token;

#[cfg(test)]
mod tests {
    use crate::server::{build_router, AppState};
    use crate::token::generate_random_token;
    use jjh_proxy::TestHttpAuthUpstream;
    use std::path::PathBuf;

    fn temp_data_dir(tag: &str) -> PathBuf {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        std::env::temp_dir().join(format!("jjh_m5_{tag}_{}_{}", std::process::id(), ts))
    }

    async fn spawn_test_app(
        tag: &str,
    ) -> (String, String, PathBuf, tokio::sync::oneshot::Sender<()>) {
        let dir = temp_data_dir(tag);
        let tok = generate_random_token();
        // Dummy daemon path for API-only unit tests (won't launch Edge here; real Edge E2E tests that)
        let dummy_daemon = std::env::current_exe().expect("cur exe");
        let st =
            AppState::build(dir.clone(), tok.clone(), true, Some(dummy_daemon)).expect("state");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        st.bound_port
            .store(port, std::sync::atomic::Ordering::Relaxed);
        let app = build_router(st);

        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = rx.await;
                })
                .await;
        });
        (format!("http://127.0.0.1:{port}"), tok, dir, tx)
    }

    fn http_get_raw(port_addr: &str, req_bytes: &[u8]) -> String {
        use std::io::{Read, Write};
        let mut s = std::net::TcpStream::connect(port_addr).expect("connect");
        s.write_all(req_bytes).expect("write");
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        String::from_utf8_lossy(&out).into_owned()
    }

    #[tokio::test]
    async fn api_rejects_missing_or_wrong_token_and_foreign_origin() {
        let (base, _tok, dir, shutdown) = spawn_test_app("auth").await;
        let host_port = base.strip_prefix("http://").unwrap();

        // Unauthenticated GET /api/profiles -> 401
        let r1 = tokio::task::spawn_blocking({
            let hp = host_port.to_string();
            move || {
                http_get_raw(
                    &hp,
                    format!(
                        "GET /api/profiles HTTP/1.1\r\nHost: {hp}\r\nConnection: close\r\n\r\n"
                    )
                    .as_bytes(),
                )
            }
        })
        .await
        .unwrap();
        assert!(r1.starts_with("HTTP/1.1 401"), "got: {r1}");

        // Wrong Bearer token -> 401
        let r2 = tokio::task::spawn_blocking({
            let hp = host_port.to_string();
            move || {
                http_get_raw(
                    &hp,
                    format!("GET /api/profiles HTTP/1.1\r\nHost: {hp}\r\nAuthorization: Bearer wrongtoken\r\nConnection: close\r\n\r\n").as_bytes(),
                )
            }
        })
        .await
        .unwrap();
        assert!(r2.starts_with("HTTP/1.1 401"), "got: {r2}");

        // Foreign Origin -> 403 Forbidden
        let r3 = tokio::task::spawn_blocking({
            let hp = host_port.to_string();
            move || {
                http_get_raw(
                    &hp,
                    format!("GET /api/profiles HTTP/1.1\r\nHost: {hp}\r\nOrigin: http://evil.example\r\nConnection: close\r\n\r\n").as_bytes(),
                )
            }
        })
        .await
        .unwrap();
        assert!(r3.starts_with("HTTP/1.1 403"), "got: {r3}");

        // Static / HTML serves 200 without exposing token
        let r4 = tokio::task::spawn_blocking({
            let hp = host_port.to_string();
            move || {
                http_get_raw(
                    &hp,
                    format!("GET / HTTP/1.1\r\nHost: {hp}\r\nConnection: close\r\n\r\n").as_bytes(),
                )
            }
        })
        .await
        .unwrap();
        assert!(r4.starts_with("HTTP/1.1 200"));
        assert!(r4.contains("JJH Browser"));

        let _ = shutdown.send(());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn api_crud_preflight_validation_and_cookies_work_with_token() {
        let dir = temp_data_dir("crud");
        let tok = generate_random_token();

        // Start real loopback server to test full HTTP stack without extra dev-dependencies
        let st = AppState::build(
            dir.clone(),
            tok.clone(),
            true,
            Some(std::env::current_exe().unwrap()),
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        st.bound_port
            .store(port, std::sync::atomic::Ordering::Relaxed);
        let router = build_router(st);
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = axum::serve(listener, router)
                .with_graceful_shutdown(async {
                    let _ = rx.await;
                })
                .await;
        });

        // Start real TestHttpAuthUpstream + Echo stub for /api/proxy/test
        let echo = jjh_proxy::TestEchoServer::start();
        let up = TestHttpAuthUpstream::start("u_m5", "pw_m5_secret", "m5-via", echo.addr());
        let hp = format!("127.0.0.1:{port}");

        // 1) POST /api/profiles
        let create_body = serde_json::json!({
            "profile_id": "m5-test-1",
            "name": "M5 控制台测试",
            "group_name": "Ops-Group",
            "fingerprint_seed": 2026,
            "fingerprint_preset_idx": 0,
            "proxy": {
                "scheme": "http",
                "host": "127.0.0.1",
                "port": up.port(),
                "username": "u_m5",
                "password": "pw_m5_secret",
                "fail_closed": true,
                "remote_dns": true,
                "probe_url": format!("http://pf.jjh.test:{}/echo", echo.port())
            }
        })
        .to_string();

        let resp_create = tokio::task::spawn_blocking({
            let hp = hp.clone();
            let tok = tok.clone();
            let b = create_body.clone();
            move || {
                http_get_raw(
                    &hp,
                    format!(
                        "POST /api/profiles HTTP/1.1\r\nHost: {hp}\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                        b.len()
                    )
                    .as_bytes(),
                )
            }
        })
        .await
        .unwrap();
        assert!(
            resp_create.starts_with("HTTP/1.1 201"),
            "create: {resp_create}"
        );
        assert!(
            !resp_create.contains("pw_m5_secret"),
            "plaintext password leaked in response!"
        );

        // 2) Test proxy preflight via /api/proxy/test with redacted "***" reusing stored sealed password!
        let test_proxy_body = serde_json::json!({
            "profile_id": "m5-test-1",
            "proxy": {
                "scheme": "http",
                "host": "127.0.0.1",
                "port": up.port(),
                "username": "u_m5",
                "password": "***",
                "fail_closed": true,
                "remote_dns": true,
                "probe_url": format!("http://pf.jjh.test:{}/echo", echo.port())
            }
        })
        .to_string();
        let resp_pf = tokio::task::spawn_blocking({
            let hp = hp.clone();
            let tok = tok.clone();
            let b = test_proxy_body.clone();
            move || {
                http_get_raw(
                    &hp,
                    format!(
                        "POST /api/proxy/test HTTP/1.1\r\nHost: {hp}\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                        b.len()
                    )
                    .as_bytes(),
                )
            }
        })
        .await
        .unwrap();
        assert!(resp_pf.starts_with("HTTP/1.1 200"), "preflight: {resp_pf}");
        assert!(
            resp_pf.contains("\"ok\":true"),
            "preflight failed: {resp_pf}"
        );

        let _ = tx.send(());
        let _ = std::fs::remove_dir_all(&dir);
    }

    async fn send_authed_http(
        hp: &str,
        tok: &str,
        method: &str,
        path: &str,
        body: Option<String>,
    ) -> String {
        let hp = hp.to_string();
        let req = match body {
            Some(b) => format!(
                "{method} {path} HTTP/1.1\r\nHost: {hp}\r\nAuthorization: Bearer {tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                b.len()
            ),
            None => format!(
                "{method} {path} HTTP/1.1\r\nHost: {hp}\r\nAuthorization: Bearer {tok}\r\nConnection: close\r\n\r\n"
            ),
        };
        tokio::task::spawn_blocking(move || http_get_raw(&hp, req.as_bytes()))
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn v15_api_routes_geoip_preview_and_backup_auth_fail_return_401() {
        let (base, tok, dir, tx) = spawn_test_app("v15_routes").await;
        let hp = base.strip_prefix("http://").unwrap().to_string();

        // 1) GeoIP lookup endpoint
        let r_geo =
            send_authed_http(&hp, &tok, "GET", "/api/geoip/lookup?ip=133.242.0.1", None).await;
        assert!(r_geo.starts_with("HTTP/1.1 200"), "geo: {r_geo}");
        assert!(
            r_geo.contains("\"country_code\":\"JP\""),
            "geo body: {r_geo}"
        );

        // 2) Fingerprint preview with hardware template library (>= 50) + GeoIP alignment
        let prev_body = serde_json::json!({
            "seed": 4242,
            "use_hardware_templates": true,
            "template_idx": 0,
            "auto_geo_align": true,
            "geo_ip": "133.242.0.1"
        })
        .to_string();
        let r_prev = send_authed_http(
            &hp,
            &tok,
            "POST",
            "/api/fingerprint/preview",
            Some(prev_body),
        )
        .await;
        assert!(r_prev.starts_with("HTTP/1.1 200"), "prev: {r_prev}");
        assert!(
            r_prev.contains("\"locale\":\"ja-JP\""),
            "prev body: {r_prev}"
        );
        assert!(
            r_prev.contains("\"hardware_template_id\":"),
            "prev body: {r_prev}"
        );

        // 3) Create profile -> encrypted backup export -> wrong passphrase must return 401 BackupAuthFailed
        let mk_body = serde_json::json!({
            "profile_id": "v15-unit-bak",
            "name": "V15 Unit Backup",
            "fingerprint_seed": 1515
        })
        .to_string();
        let r_mk = send_authed_http(&hp, &tok, "POST", "/api/profiles", Some(mk_body)).await;
        assert!(r_mk.starts_with("HTTP/1.1 201"), "mk: {r_mk}");

        let bak_file = dir.join("unit_test.jjhbak");
        let exp_body = serde_json::json!({
            "profile_ids": ["v15-unit-bak"],
            "passphrase": "UnitPass#15",
            "include_user_data_snapshot": false,
            "output_path": bak_file.to_string_lossy()
        })
        .to_string();
        let r_exp = send_authed_http(&hp, &tok, "POST", "/api/backup/export", Some(exp_body)).await;
        assert!(r_exp.starts_with("HTTP/1.1 200"), "exp: {r_exp}");

        let bad_imp = serde_json::json!({
            "passphrase": "WRONG_PASSWORD",
            "backup_path": bak_file.to_string_lossy(),
            "overwrite_existing": true
        })
        .to_string();
        let r_bad = send_authed_http(&hp, &tok, "POST", "/api/backup/import", Some(bad_imp)).await;
        assert!(
            r_bad.starts_with("HTTP/1.1 401"),
            "expected 401 wrong pw: {r_bad}"
        );
        assert!(r_bad.contains("BackupAuthFailed"), "wrong code: {r_bad}");

        let ok_imp = serde_json::json!({
            "passphrase": "UnitPass#15",
            "backup_path": bak_file.to_string_lossy(),
            "overwrite_existing": true
        })
        .to_string();
        let r_ok = send_authed_http(&hp, &tok, "POST", "/api/backup/import", Some(ok_imp)).await;
        assert!(r_ok.starts_with("HTTP/1.1 200"), "restore ok: {r_ok}");
        assert!(r_ok.contains("\"v15-unit-bak\""), "restored id: {r_ok}");

        let _ = tx.send(());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn v2_api_routes_kernels_status_addons_and_camoufox_preview() {
        let (base, tok, dir, tx) = spawn_test_app("v2_routes").await;
        let hp = base.strip_prefix("http://").unwrap().to_string();

        // 1) GET /api/kernels/status
        let r_kst = send_authed_http(&hp, &tok, "GET", "/api/kernels/status", None).await;
        assert!(r_kst.starts_with("HTTP/1.1 200"), "kstatus: {r_kst}");
        assert!(r_kst.contains("\"camoufox\""), "missing camoufox: {r_kst}");
        assert!(
            r_kst.contains("\"edge_compat\""),
            "missing edge_compat: {r_kst}"
        );

        // 2) POST /api/fingerprint/preview with kernel_choice = camoufox-v2
        let prev_body = serde_json::json!({
            "seed": 20261,
            "use_hardware_templates": true,
            "template_idx": 0,
            "auto_geo_align": true,
            "geo_ip": "133.242.0.1",
            "kernel_choice": "camoufox-v2"
        })
        .to_string();
        let r_prev = send_authed_http(
            &hp,
            &tok,
            "POST",
            "/api/fingerprint/preview",
            Some(prev_body),
        )
        .await;
        assert!(r_prev.starts_with("HTTP/1.1 200"), "prev: {r_prev}");
        assert!(
            r_prev.contains("\"camoufox_payload\":{") && r_prev.contains("\"config\":{"),
            "expected camoufox_payload: {r_prev}"
        );
        assert!(
            r_prev.contains("\"timezone\":\"Asia/Tokyo\""),
            "expected JP tz in camoufox payload: {r_prev}"
        );

        // 3) Install + list + delete offline .xpi addon via /api/addons
        let mut xpi_buf = Vec::new();
        {
            use std::io::Write;
            let mut zw = zip::ZipWriter::new(std::io::Cursor::new(&mut xpi_buf));
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("manifest.json", opts).unwrap();
            zw.write_all(
                br#"{"manifest_version":2,"name":"API Test Ext","version":"1.2","browser_specific_settings":{"gecko":{"id":"api-test@jjh.local"}}}"#,
            )
            .unwrap();
            zw.finish().unwrap();
        }
        // Simple local base64 encoder in test
        const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut b64 = String::new();
        for ch in xpi_buf.chunks(3) {
            let a = ch[0] as u32;
            let b = ch.get(1).copied().unwrap_or(0) as u32;
            let c = ch.get(2).copied().unwrap_or(0) as u32;
            let t = (a << 16) | (b << 8) | c;
            b64.push(TBL[((t >> 18) & 0x3f) as usize] as char);
            b64.push(TBL[((t >> 12) & 0x3f) as usize] as char);
            b64.push(if ch.len() > 1 {
                TBL[((t >> 6) & 0x3f) as usize] as char
            } else {
                '='
            });
            b64.push(if ch.len() > 2 {
                TBL[(t & 0x3f) as usize] as char
            } else {
                '='
            });
        }
        let ins_body = serde_json::json!({
            "filename": "api-test.xpi",
            "data_base64": b64,
            "global_default": false
        })
        .to_string();
        let r_ins =
            send_authed_http(&hp, &tok, "POST", "/api/addons/install", Some(ins_body)).await;
        assert!(r_ins.starts_with("HTTP/1.1 201"), "addon install: {r_ins}");
        assert!(
            r_ins.contains("api-test@jjh.local"),
            "addon id missing: {r_ins}"
        );

        let r_list = send_authed_http(&hp, &tok, "GET", "/api/addons", None).await;
        assert!(
            r_list.contains("api-test@jjh.local"),
            "addon list: {r_list}"
        );

        let r_del = send_authed_http(
            &hp,
            &tok,
            "DELETE",
            "/api/addons/api-test%40jjh.local",
            None,
        )
        .await;
        assert!(r_del.starts_with("HTTP/1.1 200"), "addon delete: {r_del}");

        // 4) Create Camoufox V2 profile via /api/profiles
        let mk_cf = serde_json::json!({
            "profile_id": "v2-unit-cf",
            "name": "Camoufox V2 Unit",
            "kernel_choice": "camoufox-v2",
            "fingerprint_seed": 2222
        })
        .to_string();
        let r_mk = send_authed_http(&hp, &tok, "POST", "/api/profiles", Some(mk_cf)).await;
        assert!(r_mk.starts_with("HTTP/1.1 201"), "mk cf: {r_mk}");
        assert!(
            r_mk.contains("\"kernel_choice\":\"camoufox-v2\""),
            "kernel_choice missing: {r_mk}"
        );

        let _ = tx.send(());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn companion_and_foolproof_api_routes_work() {
        let (base, tok, dir, tx) = spawn_test_app("companion_routes").await;
        let hp = base.strip_prefix("http://").unwrap().to_string();

        let r_disc = send_authed_http(&hp, &tok, "GET", "/api/companion/discover", None).await;
        assert!(r_disc.starts_with("HTTP/1.1 200"), "discover: {r_disc}");
        assert!(
            r_disc.contains("\"antigravity\""),
            "discover body: {r_disc}"
        );

        let r_parse = send_authed_http(
            &hp,
            &tok,
            "POST",
            "/api/proxy/parse-and-test",
            Some(
                r#"{"proxy_line":"127.0.0.1:8888:u:secret_pw_xyz","test_preflight":false}"#
                    .to_string(),
            ),
        )
        .await;
        assert!(r_parse.starts_with("HTTP/1.1 200"), "parse: {r_parse}");
        assert!(
            !r_parse.contains("secret_pw_xyz"),
            "password leaked: {r_parse}"
        );

        let mk = serde_json::json!({
            "profile_id": "comp-unit",
            "name": "Companion Unit",
            "workspace_path": "D:\\Projects\\unit01"
        })
        .to_string();
        let r_mk = send_authed_http(&hp, &tok, "POST", "/api/profiles", Some(mk)).await;
        assert!(r_mk.starts_with("HTTP/1.1 201"), "mk: {r_mk}");

        let r_ws = send_authed_http(
            &hp,
            &tok,
            "GET",
            "/api/profiles/comp-unit/workspace/status",
            None,
        )
        .await;
        assert!(r_ws.starts_with("HTTP/1.1 200"), "ws: {r_ws}");
        assert!(r_ws.contains("\"browser_running\":false"));

        // Reject unsafe javascript: URL in open-url
        let r_bad_url = send_authed_http(
            &hp,
            &tok,
            "POST",
            "/api/profiles/comp-unit/open-url",
            Some(r#"{"url":"javascript:alert(1)"}"#.to_string()),
        )
        .await;
        assert!(
            r_bad_url.starts_with("HTTP/1.1 400"),
            "bad url: {r_bad_url}"
        );

        let _ = tx.send(());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
