use jjh_daemon::{run_test_daemon_on_pipe, LaunchConfig};
use std::path::PathBuf;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version") {
        println!("jjh-daemon 0.1.0");
        return;
    }

    let mut test_mode = false;
    let mut pipe_name = String::new();
    let mut profile_id = String::from("m1-default");
    let mut user_data_dir = PathBuf::new();
    let mut db_path = PathBuf::new();
    let mut launch_cfg_path: Option<PathBuf> = None;
    let mut allow_edge_compat = false;
    let mut stabilize_ms: u64 = 2000;
    let mut tree_timeout_ms: u64 = 15000;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--test-mode" => test_mode = true,
            "--allow-edge-compat" => allow_edge_compat = true,
            "--pipe" if i + 1 < args.len() => {
                i += 1;
                pipe_name = args[i].clone();
            }
            "--profile-id" if i + 1 < args.len() => {
                i += 1;
                profile_id = args[i].clone();
            }
            "--user-data-dir" if i + 1 < args.len() => {
                i += 1;
                user_data_dir = PathBuf::from(&args[i]);
            }
            "--db" if i + 1 < args.len() => {
                i += 1;
                db_path = PathBuf::from(&args[i]);
            }
            "--launch-config" if i + 1 < args.len() => {
                i += 1;
                launch_cfg_path = Some(PathBuf::from(&args[i]));
            }
            "--stabilize-ms" if i + 1 < args.len() => {
                i += 1;
                stabilize_ms = args[i].parse().unwrap_or(2000);
            }
            "--tree-timeout-ms" if i + 1 < args.len() => {
                i += 1;
                tree_timeout_ms = args[i].parse().unwrap_or(15000);
            }
            _ => {}
        }
        i += 1;
    }

    if !test_mode || pipe_name.is_empty() || user_data_dir.as_os_str().is_empty() {
        eprintln!(
            "usage: jjh-daemon --test-mode --pipe <pipe> --profile-id <id> --user-data-dir <dir> --db <sqlite> [--launch-config <json>] [--allow-edge-compat] [--stabilize-ms 2000]"
        );
        std::process::exit(2);
    }

    if db_path.as_os_str().is_empty() {
        db_path = user_data_dir.join("jjh-m1.sqlite3");
    }

    let launch_cfg: Option<LaunchConfig> = launch_cfg_path.as_ref().and_then(|p| {
        std::fs::read_to_string(p)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
    });

    if let Err(err) = run_test_daemon_on_pipe(
        &pipe_name,
        &profile_id,
        &user_data_dir,
        &db_path,
        allow_edge_compat,
        stabilize_ms,
        tree_timeout_ms,
        launch_cfg.as_ref(),
    ) {
        eprintln!("DAEMON_ERROR: {err}");
        std::process::exit(1);
    }
}
