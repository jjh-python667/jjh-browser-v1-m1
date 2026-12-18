use jjh_app::server::{build_router, AppState};
use jjh_app::token::generate_random_token;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::Ordering;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version") {
        println!("jjh-app 2.0.0");
        return;
    }

    let mut data_dir = PathBuf::from(".jjh_browser_data");
    let mut port: u16 = 0;
    let mut allow_edge_compat = true;
    let mut no_open = false;
    let mut ready_file: Option<PathBuf> = None;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--data-dir" if i + 1 < args.len() => {
                i += 1;
                data_dir = PathBuf::from(&args[i]);
            }
            "--port" if i + 1 < args.len() => {
                i += 1;
                port = args[i].parse().unwrap_or(0);
            }
            "--browser" if i + 1 < args.len() => {
                i += 1;
                allow_edge_compat = args[i] != "official-only";
            }
            "--no-open" => no_open = true,
            "--ready-file" if i + 1 < args.len() => {
                i += 1;
                ready_file = Some(PathBuf::from(&args[i]));
            }
            _ => {}
        }
        i += 1;
    }

    let token = generate_random_token();
    let state = match AppState::build(data_dir.clone(), token.clone(), allow_edge_compat, None) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("启动 JJH Browser 失败: {e}");
            std::process::exit(1);
        }
    };

    // Strict loopback binding ONLY (never 0.0.0.0)
    let bind_addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = match tokio::net::TcpListener::bind(bind_addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("绑定本地端口 {bind_addr} 失败: {e}");
            std::process::exit(1);
        }
    };
    let actual_port = listener.local_addr().map_or(port, |a| a.port());
    state.bound_port.store(actual_port, Ordering::Relaxed);

    let url = format!("http://127.0.0.1:{actual_port}/#token={token}");
    let ready_json = serde_json::json!({
        "ok": true,
        "bind_host": "127.0.0.1",
        "port": actual_port,
        "base_url": format!("http://127.0.0.1:{actual_port}"),
        "auth_url": url,
        "token": token,
        "data_dir": data_dir,
        "allow_edge_compat": allow_edge_compat,
    });
    if let Some(rf) = &ready_file {
        if let Some(p) = rf.parent() {
            let _ = std::fs::create_dir_all(p);
        }
        let _ = std::fs::write(rf, ready_json.to_string());
    }
    println!("{ready_json}");

    if !no_open {
        let _ = Command::new("cmd").args(["/C", "start", "", &url]).spawn();
    }

    let fleet_shutdown = state.fleet.clone();
    let mgr_shutdown = state.mgr.clone();
    let sync_shutdown = state.sync.clone();
    let geo_dir = state.data_dir.clone();
    let geo_status_ref = state.geo_db_status.clone();
    tokio::task::spawn_blocking(move || {
        let st = jjh_proxy::ensure_geoip_db(&geo_dir, true);
        *geo_status_ref.lock().expect("geo status lock") = st;
    });
    let app = build_router(state);

    let _ = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = tokio::signal::ctrl_c().await;
            eprintln!(
                "收到退出信号，正在解除 Win32 群控钩子并安全关闭全部托管浏览器与本地代理桥..."
            );
            let _ = sync_shutdown.stop_sync("app_ctrl_c_shutdown");
            fleet_shutdown.stop_all(&mgr_shutdown);
        })
        .await;
}
