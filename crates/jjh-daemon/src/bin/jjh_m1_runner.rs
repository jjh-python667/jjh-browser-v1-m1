use jjh_daemon::{epoch_ms_now, LaunchConfig};
use jjh_domain::{
    DomainError, ErrorCode, EvidenceClassification, IpcRequest, IpcResponse, ProcessRole,
    TreeSnapshotReport,
};
use jjh_fingerprint::{FingerprintProfile, KernelCapability};
use jjh_kernel::{KernelAdapter, OfficialChromiumAdapter};
use jjh_platform_win::{
    client_roundtrip, connect_named_pipe_client, inspect_process_job_handle_leaks,
    inspect_profile_locks, open_nul_stdio_handles, open_process_limited,
    query_process_command_line, query_process_creation_time_100ns, spawn_suspended_and_bind_job,
    terminate_process_force, toolhelp_process_snapshot, wait_for_process_exit,
    ExclusiveProfileLock, JobObject, StdHandlesWhitelist,
};
use jjh_proxy::{
    HeaderRewriteRules, ProxyScheme, TestEchoServer, TestHttpAuthUpstream, TestSocks5AuthUpstream,
    UpstreamProxyConfig,
};
use serde::Serialize;
use std::collections::HashSet;
use std::fs::{create_dir_all, OpenOptions};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Serialize)]
struct SuiteSummary {
    suite: String,
    classification: EvidenceClassification,
    browser_kind: String,
    browser_version: String,
    start_index: usize,
    requested: usize,
    passed: usize,
    failed: usize,
    blocked_reason: Option<String>,
}

fn append_log_line(path: &Path, line: &str) {
    if let Some(p) = path.parent() {
        let _ = create_dir_all(p);
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{line}");
    }
}

fn find_daemon_exe() -> Result<PathBuf, DomainError> {
    let cur = std::env::current_exe()
        .map_err(|e| DomainError::new(ErrorCode::Win32Error, format!("current_exe failed: {e}")))?;
    let dir = cur
        .parent()
        .ok_or_else(|| DomainError::new(ErrorCode::Win32Error, "missing exe parent dir"))?;
    let cand = dir.join("jjh-daemon.exe");
    if cand.is_file() {
        Ok(cand)
    } else {
        Err(DomainError::new(
            ErrorCode::BrowserNotInstalled,
            format!(
                "jjh-daemon.exe not found next to runner at {}",
                cand.display()
            ),
        ))
    }
}

fn make_pipe_name(suite: &str, idx: usize) -> String {
    format!(
        r"\\.\pipe\jjh-m1-{suite}-{idx}-{}-{}",
        std::process::id(),
        epoch_ms_now()
    )
}

struct DaemonSessionClient {
    child: std::process::Child,
    pipe: std::fs::File,
    report: TreeSnapshotReport,
}

#[allow(clippy::too_many_arguments)]
fn spawn_daemon_session(
    daemon_exe: &Path,
    pipe_name: &str,
    profile_id: &str,
    user_data_dir: &Path,
    db_path: &Path,
    allow_edge_compat: bool,
    stabilize_ms: u64,
) -> Result<DaemonSessionClient, DomainError> {
    spawn_daemon_session_with_config(
        daemon_exe,
        pipe_name,
        profile_id,
        user_data_dir,
        db_path,
        allow_edge_compat,
        stabilize_ms,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn spawn_daemon_session_with_config(
    daemon_exe: &Path,
    pipe_name: &str,
    profile_id: &str,
    user_data_dir: &Path,
    db_path: &Path,
    allow_edge_compat: bool,
    stabilize_ms: u64,
    launch_cfg: Option<&LaunchConfig>,
) -> Result<DaemonSessionClient, DomainError> {
    let mut cfg_file_guard: Option<PathBuf> = None;
    let mut cmd = Command::new(daemon_exe);
    cmd.arg("--test-mode")
        .arg("--pipe")
        .arg(pipe_name)
        .arg("--profile-id")
        .arg(profile_id)
        .arg("--user-data-dir")
        .arg(user_data_dir)
        .arg("--db")
        .arg(db_path)
        .arg("--stabilize-ms")
        .arg(stabilize_ms.to_string())
        .arg("--tree-timeout-ms")
        .arg("15000")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    if allow_edge_compat {
        cmd.arg("--allow-edge-compat");
    }
    if let Some(cfg) = launch_cfg {
        let _ = create_dir_all(user_data_dir);
        let cfg_path = user_data_dir.join(".jjh-launch-cfg.json");
        let raw = serde_json::to_string(cfg).map_err(|e| {
            DomainError::new(
                ErrorCode::StorageError,
                format!("serialize launch cfg: {e}"),
            )
        })?;
        std::fs::write(&cfg_path, raw).map_err(|e| {
            DomainError::new(ErrorCode::StorageError, format!("write launch cfg: {e}"))
        })?;
        cmd.arg("--launch-config").arg(&cfg_path);
        cfg_file_guard = Some(cfg_path);
    }

    let mut child = cmd.spawn().map_err(|e| {
        DomainError::new(
            ErrorCode::IpcError,
            format!("failed spawning jjh-daemon: {e}"),
        )
    })?;

    // Hard timeout 20s waiting for Daemon IPC Ready (includes browser launch + 2s stabilization)
    let pipe = match connect_named_pipe_client(pipe_name, 20000) {
        Ok(p) => p,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
    };

    let mut client_pipe = pipe;
    let mut buf = Vec::new();
    let mut b = [0u8; 1];
    loop {
        match client_pipe.read(&mut b) {
            Ok(0) => break,
            Ok(_) if b[0] == b'\n' => break,
            Ok(_) => buf.push(b[0]),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(DomainError::new(
                    ErrorCode::IpcError,
                    format!("reading Daemon Ready line failed: {e}"),
                ));
            }
        }
    }
    let ready_line = String::from_utf8_lossy(&buf)
        .trim_end_matches('\r')
        .to_string();
    if let Some(cp) = cfg_file_guard {
        let _ = std::fs::remove_file(cp);
    }
    let resp: IpcResponse = serde_json::from_str(&ready_line).map_err(|e| {
        DomainError::new(
            ErrorCode::IpcError,
            format!("invalid Ready JSON `{ready_line}`: {e}"),
        )
    })?;
    match resp {
        IpcResponse::Ready { report } => Ok(DaemonSessionClient {
            child,
            pipe: client_pipe,
            report: *report,
        }),
        IpcResponse::Error {
            code,
            message,
            win32_error,
        } => {
            let _ = child.kill();
            let _ = child.wait();
            Err(DomainError {
                code,
                message,
                win32_error,
            })
        }
        other => {
            let _ = child.kill();
            let _ = child.wait();
            Err(DomainError::new(
                ErrorCode::IpcError,
                format!("unexpected Daemon response: {other:?}"),
            ))
        }
    }
}

fn ipc_normal_close(
    sess: &mut DaemonSessionClient,
    timeout_ms: u32,
) -> Result<(usize, usize, bool), DomainError> {
    let req = serde_json::to_string(&IpcRequest::NormalClose { timeout_ms }).unwrap_or_default();
    let line = client_roundtrip(&mut sess.pipe, &req)?;
    let resp: IpcResponse = serde_json::from_str(&line).map_err(|e| {
        DomainError::new(
            ErrorCode::IpcError,
            format!("bad NormalClose response `{line}`: {e}"),
        )
    })?;
    match resp {
        IpcResponse::Closed {
            wm_close_sent_count,
            remaining_job_pids,
            jjh_lock_released,
        } => {
            let start = Instant::now();
            loop {
                if let Ok(Some(_)) = sess.child.try_wait() {
                    break;
                }
                if start.elapsed() > Duration::from_millis(5000) {
                    let _ = sess.child.kill();
                    let _ = sess.child.wait();
                    return Err(DomainError::new(
                        ErrorCode::Timeout,
                        "daemon process did not exit within 5s after NormalClose",
                    ));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Ok((wm_close_sent_count, remaining_job_pids, jjh_lock_released))
        }
        IpcResponse::Error {
            code,
            message,
            win32_error,
        } => Err(DomainError {
            code,
            message,
            win32_error,
        }),
        other => Err(DomainError::new(
            ErrorCode::IpcError,
            format!("unexpected NormalClose response: {other:?}"),
        )),
    }
}

/// Executes one Daemon TerminateProcess forced-kill cycle WITHOUT holding any Job handle in runner.
fn external_forced_kill_and_verify(
    mut sess: DaemonSessionClient,
) -> Result<Vec<(u32, String)>, DomainError> {
    let hold_req = serde_json::to_string(&IpcRequest::HoldForExternalKill).unwrap_or_default();
    let hold_ack = client_roundtrip(&mut sess.pipe, &hold_req)?;
    if !hold_ack.contains("pong") {
        return Err(DomainError::new(
            ErrorCode::IpcError,
            format!("unexpected HoldForExternalKill ack: {hold_ack}"),
        ));
    }

    // Verify lock IS held while running before killing
    let udir = PathBuf::from(&sess.report.user_data_dir);
    if ExclusiveProfileLock::acquire(&udir).is_ok() {
        return Err(DomainError::new(
            ErrorCode::ProfileLockNotReleased,
            "jjh.profile.lock was unexpectedly free while Daemon held running browser",
        ));
    }

    // Acquire sync handles to EVERY recorded process in Daemon's tree BEFORE killing Daemon
    let daemon_pid = sess.report.daemon_pid;
    let daemon_ctime = sess.report.daemon_creation_time_100ns;
    let mut watched: Vec<(u32, u64, String, jjh_platform_win::OwnedHandle)> = Vec::new();
    for p in &sess.report.processes {
        if let Ok(h) = open_process_limited(p.pid, true) {
            let actual_ctime =
                query_process_creation_time_100ns(&h).unwrap_or(p.creation_time_100ns);
            if actual_ctime == p.creation_time_100ns || p.creation_time_100ns == 0 {
                watched.push((p.pid, actual_ctime, format!("{:?}", p.role), h));
            }
        }
    }
    if watched.is_empty() {
        return Err(DomainError::new(
            ErrorCode::ProcessTreeTimeout,
            "zero process handles acquired before TerminateProcess",
        ));
    }

    // Drop pipe handle on runner side, then call TerminateProcess directly on Daemon!
    drop(sess.pipe);
    let daemon_raw_h = sess.child.as_raw_handle() as isize;
    terminate_process_force(daemon_raw_h, 9)?;
    let _ = sess.child.wait();

    // Wait up to 5000ms for ALL recorded browser tree handles to signal exit via Job KILL_ON_JOB_CLOSE
    let deadline = Instant::now() + Duration::from_millis(5000);
    let mut survivors = Vec::new();
    for (pid, _ctime, role, h) in &watched {
        let rem = deadline
            .checked_duration_since(Instant::now())
            .map_or(0, |d| d.as_millis() as u32);
        let exited = wait_for_process_exit(h, rem)?;
        if !exited {
            survivors.push((*pid, role.clone()));
        }
    }

    // Cross-check OS Toolhelp snapshot using (PID, creation_time_100ns)
    let snap = toolhelp_process_snapshot()?;
    for sp in &snap {
        if sp.pid == daemon_pid && sp.creation_time_100ns == Some(daemon_ctime) {
            survivors.push((sp.pid, "Daemon".into()));
        }
        for (wpid, wctime, wrole, _) in &watched {
            if sp.pid == *wpid
                && (sp.creation_time_100ns == Some(*wctime) || *wctime == 0)
                && !survivors.iter().any(|(p, _)| *p == *wpid)
            {
                survivors.push((*wpid, wrole.clone()));
            }
        }
    }

    if !survivors.is_empty() {
        return Err(DomainError::new(
            ErrorCode::ResidualProcessDetected,
            format!("residual processes remained 5s after Daemon TerminateProcess: {survivors:?}"),
        ));
    }

    // Confirm JJH profile lock is released after Daemon crash/kill
    if ExclusiveProfileLock::acquire(&udir).is_err() {
        return Err(DomainError::new(
            ErrorCode::ProfileLockNotReleased,
            "jjh.profile.lock remained locked after Daemon TerminateProcess",
        ));
    }

    Ok(watched
        .into_iter()
        .map(|(pid, _, role, _)| (pid, role))
        .collect())
}

fn ensure_browser_or_blocked(
    allow_edge_compat: bool,
    suite: &str,
    log_path: &Path,
) -> Option<jjh_domain::KernelBinding> {
    let adapter = OfficialChromiumAdapter;
    match adapter.select_target(allow_edge_compat) {
        Ok(k) => Some(k),
        Err(e) => {
            append_log_line(
                log_path,
                &serde_json::json!({
                    "ts_ms": epoch_ms_now(),
                    "suite": suite,
                    "classification": "BLOCKED",
                    "error_code": format!("{:?}", e.code),
                    "detail": e.message
                })
                .to_string(),
            );
            None
        }
    }
}

fn run_handle_inheritance_suite(
    work_dir: &Path,
    log_path: &Path,
    allow_edge_compat: bool,
) -> Result<SuiteSummary, DomainError> {
    let exe = std::env::current_exe()
        .map_err(|e| DomainError::new(ErrorCode::Win32Error, e.to_string()))?;
    let job = JobObject::create_kill_on_close()?;
    let mut passed = 0usize;
    let mut failed = 0usize;

    // Test A: Child spawned with bInheritHandles=FALSE -> verify zero Job handles in child
    let child_a = spawn_suspended_and_bind_job(
        &job,
        &exe,
        &["--child-handle-probe".to_string(), "1500".to_string()],
        None,
        None,
    )?
    .verify_suspended_and_resume()?;
    std::thread::sleep(Duration::from_millis(250));
    let audit_a = inspect_process_job_handle_leaks(child_a.pid)?;
    let _ = wait_for_process_exit(&child_a.process_handle, 3000);
    let ok_a = audit_a.job_handles_count == 0 && audit_a.inheritable_handles_count == 0;
    if ok_a {
        passed += 1;
    } else {
        failed += 1;
    }
    append_log_line(
        log_path,
        &serde_json::json!({
            "ts_ms": epoch_ms_now(),
            "suite": "handle-inheritance",
            "case": "child_bInheritHandles_FALSE",
            "classification": "REAL",
            "ok": ok_a,
            "target_pid": audit_a.target_pid,
            "total_handles": audit_a.total_handles,
            "inspected_handles": audit_a.inspected_handles,
            "job_handles_count": audit_a.job_handles_count,
            "inheritable_handles_count": audit_a.inheritable_handles_count,
        })
        .to_string(),
    );

    // Test B: Child spawned with STARTUPINFOEXW + PROC_THREAD_ATTRIBUTE_HANDLE_LIST (NUL stdio only!)
    let (nul_r, nul_w_h) = open_nul_stdio_handles()?;
    let wl = StdHandlesWhitelist {
        stdin: nul_r.as_raw(),
        stdout: nul_w_h.as_raw(),
        stderr: nul_w_h.as_raw(),
    };
    let child_b = spawn_suspended_and_bind_job(
        &job,
        &exe,
        &["--child-handle-probe".to_string(), "1500".to_string()],
        None,
        Some(&wl),
    )?
    .verify_suspended_and_resume()?;
    std::thread::sleep(Duration::from_millis(250));
    let audit_b = inspect_process_job_handle_leaks(child_b.pid)?;
    let _ = wait_for_process_exit(&child_b.process_handle, 3000);
    let ok_b = audit_b.job_handles_count == 0 && !job.handle().is_inheritable()?;
    if ok_b {
        passed += 1;
    } else {
        failed += 1;
    }
    append_log_line(
        log_path,
        &serde_json::json!({
            "ts_ms": epoch_ms_now(),
            "suite": "handle-inheritance",
            "case": "child_STARTUPINFOEX_HANDLE_LIST_whitelist",
            "classification": "REAL",
            "ok": ok_b,
            "daemon_job_inheritable": job.handle().is_inheritable()?,
            "target_pid": audit_b.target_pid,
            "total_handles": audit_b.total_handles,
            "inspected_handles": audit_b.inspected_handles,
            "job_handles_count": audit_b.job_handles_count,
        })
        .to_string(),
    );

    // Drop Tests A/B Job handle completely BEFORE auditing runner & live browser handle tables!
    drop(job);
    drop(nul_r);
    drop(nul_w_h);

    // Test C: Self runner process has zero Job handles + Live Browser has zero leaked Daemon managing Job handle
    let runner_audit = inspect_process_job_handle_leaks(std::process::id())?;
    let daemon_exe = find_daemon_exe()?;
    let Some(kernel) = ensure_browser_or_blocked(allow_edge_compat, "handle-inheritance", log_path)
    else {
        return Ok(SuiteSummary {
            suite: "handle-inheritance".into(),
            classification: EvidenceClassification::Blocked,
            browser_kind: "GoogleChrome/UpstreamChromium".into(),
            browser_version: "NOT_INSTALLED".into(),
            start_index: 0,
            requested: 3,
            passed,
            failed,
            blocked_reason: Some("official Chrome/Chromium not installed".into()),
        });
    };
    let udir = work_dir.join("handle_inherit_browser");
    let db = work_dir.join("handle_inherit.sqlite3");
    let pipe = make_pipe_name("hi", 0);
    let mut sess = spawn_daemon_session(
        &daemon_exe,
        &pipe,
        "hi-0",
        &udir,
        &db,
        allow_edge_compat,
        2000,
    )?;
    let browser_pid = sess.report.browser_pid;
    let browser_audit = inspect_process_job_handle_leaks(browser_pid)?;
    let _ = ipc_normal_close(&mut sess, 12000)?;
    let ok_c =
        runner_audit.job_handles_count == 0 && browser_audit.self_managing_job_handles_count == 0;
    if ok_c {
        passed += 1;
    } else {
        failed += 1;
    }
    append_log_line(
        log_path,
        &serde_json::json!({
            "ts_ms": epoch_ms_now(),
            "suite": "handle-inheritance",
            "case": "live_browser_and_runner_audit",
            "classification": "REAL",
            "browser_kind": format!("{:?}", kernel.browser_kind),
            "browser_version": kernel.version,
            "ok": ok_c,
            "runner_pid": runner_audit.target_pid,
            "runner_job_handles_count": runner_audit.job_handles_count,
            "browser_pid": browser_pid,
            "browser_total_handles": browser_audit.total_handles,
            "browser_inheritable_handles_count": browser_audit.inheritable_handles_count,
            "browser_internal_sandbox_job_handles": browser_audit.job_handles_count,
            "browser_leaked_managing_job_handles": browser_audit.self_managing_job_handles_count,
            "note": "Chromium browser creates internal sandbox Job objects for its renderers and internal Mojo handles for child spawning; neither Runner (0 Job handles) nor Browser (0 managing Job handles matching Daemon Job) received Daemon Job handle."
        }).to_string(),
    );
    let _ = std::fs::remove_dir_all(&udir);

    Ok(SuiteSummary {
        suite: "handle-inheritance".into(),
        classification: if failed == 0 {
            EvidenceClassification::Real
        } else {
            EvidenceClassification::Failed
        },
        browser_kind: format!("{:?}", kernel.browser_kind),
        browser_version: kernel.version,
        start_index: 0,
        requested: 3,
        passed,
        failed,
        blocked_reason: None,
    })
}

fn run_job_pid_expansion_suite(
    work_dir: &Path,
    log_path: &Path,
    allow_edge_compat: bool,
) -> Result<SuiteSummary, DomainError> {
    let exe = std::env::current_exe()
        .map_err(|e| DomainError::new(ErrorCode::Win32Error, e.to_string()))?;
    let job = JobObject::create_kill_on_close()?;
    let mut children = Vec::new();
    for _ in 0..12 {
        let ch = spawn_suspended_and_bind_job(
            &job,
            &exe,
            &["--sleep-child".to_string(), "4000".to_string()],
            None,
            None,
        )?
        .verify_suspended_and_resume()?;
        children.push(ch);
    }
    let q = job.query_process_ids(2)?;
    let ok_multi =
        q.pids.len() == 12 && q.assigned_processes == 12 && !q.expansion_events.is_empty();
    let multi_expansions = q.expansion_events.clone();
    drop(job);
    for ch in &children {
        let _ = wait_for_process_exit(&ch.process_handle, 3000);
    }
    append_log_line(
        log_path,
        &serde_json::json!({
            "ts_ms": epoch_ms_now(),
            "suite": "job-pid-expansion",
            "case": "12_process_ERROR_MORE_DATA_dynamic_expansion",
            "classification": "REAL",
            "ok": ok_multi,
            "initial_capacity": 2,
            "returned_pids": q.pids.len(),
            "assigned_processes": q.assigned_processes,
            "expansion_events": multi_expansions
        })
        .to_string(),
    );

    let mut passed = usize::from(ok_multi);
    let mut failed = usize::from(!ok_multi);

    // Also test against live Browser process tree
    let daemon_exe = find_daemon_exe()?;
    let Some(kernel) = ensure_browser_or_blocked(allow_edge_compat, "job-pid-expansion", log_path)
    else {
        return Ok(SuiteSummary {
            suite: "job-pid-expansion".into(),
            classification: EvidenceClassification::Blocked,
            browser_kind: "GoogleChrome/UpstreamChromium".into(),
            browser_version: "NOT_INSTALLED".into(),
            start_index: 0,
            requested: 2,
            passed,
            failed,
            blocked_reason: Some("official Chrome/Chromium not installed".into()),
        });
    };
    let udir = work_dir.join("pid_expand_browser");
    let db = work_dir.join("pid_expand.sqlite3");
    let pipe = make_pipe_name("exp", 0);
    let mut sess = spawn_daemon_session(
        &daemon_exe,
        &pipe,
        "exp-0",
        &udir,
        &db,
        allow_edge_compat,
        2000,
    )?;
    let ok_browser =
        sess.report.processes.len() >= 3 && !sess.report.job_expansion_events.is_empty();
    append_log_line(
        log_path,
        &serde_json::json!({
            "ts_ms": epoch_ms_now(),
            "suite": "job-pid-expansion",
            "case": "live_browser_ERROR_MORE_DATA_expansion",
            "classification": "REAL",
            "ok": ok_browser,
            "browser_kind": format!("{:?}", kernel.browser_kind),
            "browser_version": kernel.version,
            "process_count": sess.report.processes.len(),
            "expansion_events": sess.report.job_expansion_events
        })
        .to_string(),
    );
    let _ = ipc_normal_close(&mut sess, 12000);
    let _ = std::fs::remove_dir_all(&udir);
    if ok_browser {
        passed += 1;
    } else {
        failed += 1;
    }

    Ok(SuiteSummary {
        suite: "job-pid-expansion".into(),
        classification: if failed == 0 {
            EvidenceClassification::Real
        } else {
            EvidenceClassification::Failed
        },
        browser_kind: format!("{:?}", kernel.browser_kind),
        browser_version: kernel.version,
        start_index: 0,
        requested: 2,
        passed,
        failed,
        blocked_reason: None,
    })
}

struct BatchRunConfig<'a> {
    suite: &'a str,
    batch: usize,
    start_index: usize,
    allow_edge_compat: bool,
    work_dir: &'a Path,
    log_path: &'a Path,
    job_membership_log: Option<&'a Path>,
    second_launch_log: Option<&'a Path>,
}

fn wait_port_released(port: u16, timeout_ms: u64) -> bool {
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    while Instant::now() < deadline {
        if TcpStream::connect_timeout(&addr, Duration::from_millis(80)).is_err() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

fn is_lan_ipv4_candidate(cand: &str) -> bool {
    for tok in cand.split_whitespace() {
        if let Ok(std::net::IpAddr::V4(v4)) = tok.parse::<std::net::IpAddr>() {
            let oct = v4.octets();
            if oct[0] == 10
                || (oct[0] == 192 && oct[1] == 168)
                || (oct[0] == 172 && (16..=31).contains(&oct[1]))
            {
                return true;
            }
        }
    }
    false
}

fn run_m2_proxy_suite(
    work_dir: &Path,
    log_path: &Path,
    allow_edge_compat: bool,
) -> Result<SuiteSummary, DomainError> {
    let Some(kernel) = ensure_browser_or_blocked(allow_edge_compat, "m2-proxy", log_path) else {
        return Ok(SuiteSummary {
            suite: "m2-proxy".into(),
            classification: EvidenceClassification::Blocked,
            browser_kind: "GoogleChrome/UpstreamChromium".into(),
            browser_version: "NOT_INSTALLED".into(),
            start_index: 0,
            requested: 4,
            passed: 0,
            failed: 0,
            blocked_reason: Some("official Chrome/Chromium not installed".into()),
        });
    };
    let daemon_exe = find_daemon_exe()?;
    let echo = TestEchoServer::start();
    let http_pw = "m2_http_secret_8812";
    let socks_pw = "m2_socks_secret_9943";
    let http_up =
        TestHttpAuthUpstream::start("u_http", http_pw, "upstream-http-egress", echo.addr());
    let socks_up = TestSocks5AuthUpstream::start("u_socks", socks_pw, echo.addr());
    let db_path = work_dir.join("m2-proxy.sqlite3");

    let mut passed = 0usize;
    let mut failed = 0usize;

    // Case 1: fail_closed refuses launch when upstream fails preflight (wrong password)
    let fail_dir = work_dir.join("m2_fail_closed");
    let fail_cfg = LaunchConfig {
        initial_url: format!("http://failclosed.jjh.test:{}/webrtc", echo.port()),
        proxy: Some(UpstreamProxyConfig {
            scheme: ProxyScheme::Http,
            host: "127.0.0.1".into(),
            port: http_up.port(),
            username: Some("u_http".into()),
            password: Some("WRONG_PASSWORD".into()),
            fail_closed: true,
            remote_dns: true,
            probe_url: Some(format!("http://preflight.jjh.test:{}/echo", echo.port())),
        }),
        ..LaunchConfig::default()
    };
    let fail_res = spawn_daemon_session_with_config(
        &daemon_exe,
        &make_pipe_name("m2f", 0),
        "m2-fail",
        &fail_dir,
        &db_path,
        allow_edge_compat,
        2000,
        Some(&fail_cfg),
    );
    let ok_fail_closed = matches!(
        fail_res,
        Err(ref e) if e.code == ErrorCode::ProxyPreflightFailed
    );
    if ok_fail_closed {
        passed += 1;
    } else {
        failed += 1;
    }
    append_log_line(
        log_path,
        &serde_json::json!({
            "ts_ms": epoch_ms_now(),
            "suite": "m2-proxy",
            "case": "1_fail_closed_preflight_blocks_launch",
            "classification": "REAL",
            "ok": ok_fail_closed,
            "error": fail_res.err().map(|e| e.to_string()),
        })
        .to_string(),
    );
    let _ = std::fs::remove_dir_all(&fail_dir);

    // Case 2 & 3: Launch real Profile 1 (HTTP Auth) & Profile 2 (SOCKS5 Auth) concurrently!
    let p1_dir = work_dir.join("m2_http_p1");
    let p2_dir = work_dir.join("m2_socks_p2");
    let p1_cfg = LaunchConfig {
        initial_url: format!("http://profile1.jjh.test:{}/webrtc", echo.port()),
        proxy: Some(UpstreamProxyConfig {
            scheme: ProxyScheme::Http,
            host: "127.0.0.1".into(),
            port: http_up.port(),
            username: Some("u_http".into()),
            password: Some(http_pw.into()),
            fail_closed: true,
            remote_dns: true,
            probe_url: Some(format!("http://preflight-p1.jjh.test:{}/echo", echo.port())),
        }),
        header_rules: HeaderRewriteRules::default(),
        ..LaunchConfig::default()
    };
    let p2_cfg = LaunchConfig {
        initial_url: format!("http://profile2.jjh.test:{}/webrtc", echo.port()),
        proxy: Some(UpstreamProxyConfig {
            scheme: ProxyScheme::Socks5,
            host: "127.0.0.1".into(),
            port: socks_up.port(),
            username: Some("u_socks".into()),
            password: Some(socks_pw.into()),
            fail_closed: true,
            remote_dns: true,
            probe_url: Some(format!("http://preflight-p2.jjh.test:{}/echo", echo.port())),
        }),
        header_rules: HeaderRewriteRules::default(),
        ..LaunchConfig::default()
    };

    let mut s1 = spawn_daemon_session_with_config(
        &daemon_exe,
        &make_pipe_name("m2p1", 1),
        "m2-p1",
        &p1_dir,
        &db_path,
        allow_edge_compat,
        2500,
        Some(&p1_cfg),
    )?;
    let s2 = spawn_daemon_session_with_config(
        &daemon_exe,
        &make_pipe_name("m2p2", 2),
        "m2-p2",
        &p2_dir,
        &db_path,
        allow_edge_compat,
        2500,
        Some(&p2_cfg),
    )?;

    // Wait up to 8s for both browsers to post /report from real DOM over isolated proxy bridges
    let deadline = Instant::now() + Duration::from_millis(8000);
    let mut reports = Vec::new();
    while Instant::now() < deadline {
        reports = echo.reports();
        let has1 = reports.iter().any(|r| {
            r.get("host")
                .and_then(|v| v.as_str())
                .is_some_and(|h| h.starts_with("profile1.jjh.test"))
        });
        let has2 = reports.iter().any(|r| {
            r.get("host")
                .and_then(|v| v.as_str())
                .is_some_and(|h| h.starts_with("profile2.jjh.test"))
        });
        if has1 && has2 {
            break;
        }
        std::thread::sleep(Duration::from_millis(120));
    }

    // Inspect running command line & Preferences for zero plaintext password exposure
    let cmd1 = open_process_limited(s1.report.browser_pid, false)
        .ok()
        .and_then(|h| query_process_command_line(&h).ok().flatten())
        .unwrap_or_default();
    let cmd2 = open_process_limited(s2.report.browser_pid, false)
        .ok()
        .and_then(|h| query_process_command_line(&h).ok().flatten())
        .unwrap_or_default();
    let prefs1 = std::fs::read_to_string(p1_dir.join("Default\\Preferences")).unwrap_or_default();
    let prefs2 = std::fs::read_to_string(p2_dir.join("Default\\Preferences")).unwrap_or_default();
    let secrets_absent = !cmd1.contains(http_pw)
        && !cmd2.contains(socks_pw)
        && !prefs1.contains(http_pw)
        && !prefs2.contains(socks_pw);

    let rep1 = reports
        .iter()
        .find(|r| {
            r.get("host")
                .and_then(|v| v.as_str())
                .is_some_and(|h| h.starts_with("profile1.jjh.test"))
        })
        .cloned();
    let rep2 = reports
        .iter()
        .find(|r| {
            r.get("host")
                .and_then(|v| v.as_str())
                .is_some_and(|h| h.starts_with("profile2.jjh.test"))
        })
        .cloned();

    let port1 = s1.report.proxy_local_port.unwrap_or(0);
    let port2 = s2.report.proxy_local_port.unwrap_or(0);
    let isolated_ports = port1 > 0 && port2 > 0 && port1 != port2;

    let via1_ok = rep1
        .as_ref()
        .and_then(|r| r.get("server_saw_headers"))
        .and_then(|h| h.get("x-via-upstream"))
        .and_then(|v| v.as_str())
        == Some("upstream-http-egress");
    let socks_saw_p2 = socks_up
        .stats
        .seen_targets
        .lock()
        .expect("seen")
        .iter()
        .any(|t| t.starts_with("profile2.jjh.test:"));

    let check_no_lan_webrtc = |rep: &Option<serde_json::Value>| -> bool {
        let Some(r) = rep else { return false };
        let empty: Vec<serde_json::Value> = Vec::new();
        let cands = r
            .get("candidates")
            .and_then(|v| v.as_array())
            .unwrap_or(&empty);
        !cands
            .iter()
            .any(|c| c.as_str().is_some_and(is_lan_ipv4_candidate))
    };
    let webrtc1_safe = check_no_lan_webrtc(&rep1);
    let webrtc2_safe = check_no_lan_webrtc(&rep2);

    let ok_concurrent_proxy = secrets_absent && isolated_ports && via1_ok && socks_saw_p2;
    if ok_concurrent_proxy {
        passed += 1;
    } else {
        failed += 1;
    }
    if webrtc1_safe && webrtc2_safe {
        passed += 1;
    } else {
        failed += 1;
    }
    append_log_line(
        log_path,
        &serde_json::json!({
            "ts_ms": epoch_ms_now(),
            "suite": "m2-proxy",
            "case": "2_concurrent_auth_bridges_no_secrets_remote_dns_webrtc",
            "classification": "REAL",
            "ok_proxy_routing": ok_concurrent_proxy,
            "ok_webrtc_leak_guard": webrtc1_safe && webrtc2_safe,
            "port1": port1,
            "port2": port2,
            "secrets_absent_in_cli_and_prefs": secrets_absent,
            "via1_upstream_header_ok": via1_ok,
            "socks5_remote_domain_seen": socks_saw_p2,
            "webrtc1_safe": webrtc1_safe,
            "webrtc2_safe": webrtc2_safe,
            "profile1_candidates": rep1.as_ref().and_then(|r| r.get("candidates")).cloned(),
            "profile2_candidates": rep2.as_ref().and_then(|r| r.get("candidates")).cloned(),
        })
        .to_string(),
    );

    // Case 4: Close Profile 1 via WM_CLOSE -> port1 frees, Profile 2 unaffected; Forced Kill Profile 2 -> port2 & tree free <=5s
    let (_sent, rem1, rel1) = ipc_normal_close(&mut s1, 12000)?;
    let port1_freed = wait_port_released(port1, 5000);
    let _killed2 = external_forced_kill_and_verify(s2)?;
    let port2_freed = wait_port_released(port2, 5000);
    let ok_cleanup = rem1 == 0 && rel1 && port1_freed && port2_freed;
    if ok_cleanup {
        passed += 1;
    } else {
        failed += 1;
    }
    append_log_line(
        log_path,
        &serde_json::json!({
            "ts_ms": epoch_ms_now(),
            "suite": "m2-proxy",
            "case": "3_wm_close_and_forced_kill_port_cleanup",
            "classification": "REAL",
            "ok": ok_cleanup,
            "port1_freed_within_5s": port1_freed,
            "port2_freed_within_5s": port2_freed,
        })
        .to_string(),
    );
    let _ = std::fs::remove_dir_all(&p1_dir);
    let _ = std::fs::remove_dir_all(&p2_dir);

    Ok(SuiteSummary {
        suite: "m2-proxy".into(),
        classification: if failed == 0 {
            EvidenceClassification::Real
        } else {
            EvidenceClassification::Failed
        },
        browser_kind: format!("{:?}", kernel.browser_kind),
        browser_version: kernel.version,
        start_index: 0,
        requested: 4,
        passed,
        failed,
        blocked_reason: None,
    })
}

fn wait_fp_report(echo: &TestEchoServer, tag: &str, timeout_ms: u64) -> Option<serde_json::Value> {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    while Instant::now() < deadline {
        if let Some(found) = echo
            .reports()
            .into_iter()
            .find(|r| r.get("tag").and_then(|v| v.as_str()) == Some(tag))
        {
            return Some(found);
        }
        std::thread::sleep(Duration::from_millis(120));
    }
    None
}

fn run_m3_fingerprint_suite(
    work_dir: &Path,
    log_path: &Path,
    allow_edge_compat: bool,
) -> Result<SuiteSummary, DomainError> {
    let Some(kernel) = ensure_browser_or_blocked(allow_edge_compat, "m3-fingerprint", log_path)
    else {
        return Ok(SuiteSummary {
            suite: "m3-fingerprint".into(),
            classification: EvidenceClassification::Blocked,
            browser_kind: "GoogleChrome/UpstreamChromium".into(),
            browser_version: "NOT_INSTALLED".into(),
            start_index: 0,
            requested: 3,
            passed: 0,
            failed: 0,
            blocked_reason: Some("official Chrome/Chromium not installed".into()),
        });
    };
    let daemon_exe = find_daemon_exe()?;
    let echo = TestEchoServer::start();
    let db_path = work_dir.join("m3-fp.sqlite3");
    let cap = KernelCapability::probe_for(kernel.browser_kind, &kernel.version);

    let mut passed = 0usize;
    let mut failed = 0usize;

    // Case 1: Strict consistency validator blocks impossible fingerprint before browser launch
    let bad_dir = work_dir.join("m3_bad_fp");
    let mut bad_fp = FingerprintProfile::from_seed_and_preset(999, Some(0));
    bad_fp.user_agent =
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/155.0.0.0"
            .into();
    let bad_cfg = LaunchConfig {
        initial_url: format!("http://127.0.0.1:{}/fp?tag=BAD", echo.port()),
        fingerprint: Some(bad_fp),
        ..LaunchConfig::default()
    };
    let bad_res = spawn_daemon_session_with_config(
        &daemon_exe,
        &make_pipe_name("m3b", 0),
        "m3-bad",
        &bad_dir,
        &db_path,
        allow_edge_compat,
        2000,
        Some(&bad_cfg),
    );
    let ok_bad = matches!(
        bad_res,
        Err(ref e) if e.code == ErrorCode::FingerprintConsistencyError
    );
    if ok_bad {
        passed += 1;
    } else {
        failed += 1;
    }
    append_log_line(
        log_path,
        &serde_json::json!({
            "ts_ms": epoch_ms_now(),
            "suite": "m3-fingerprint",
            "case": "1_consistency_validator_blocks_mismatch",
            "classification": "REAL",
            "ok": ok_bad,
            "error": bad_res.err().map(|e| e.to_string()),
        })
        .to_string(),
    );
    let _ = std::fs::remove_dir_all(&bad_dir);

    // Case 2: Single-profile restart determinism & stability
    let fp_a = FingerprintProfile::from_seed_and_preset(1001, Some(0));
    let fp_b = FingerprintProfile::from_seed_and_preset(2002, Some(1));
    let dir_a = work_dir.join("m3_profile_a");
    let dir_b = work_dir.join("m3_profile_b");

    let cfg_a1 = LaunchConfig {
        initial_url: format!("http://127.0.0.1:{}/fp?tag=A1", echo.port()),
        fingerprint: Some(fp_a.clone()),
        route_loopback_through_proxy: true,
        ..LaunchConfig::default()
    };
    let mut s_a1 = spawn_daemon_session_with_config(
        &daemon_exe,
        &make_pipe_name("m3a1", 1),
        "m3-a1",
        &dir_a,
        &db_path,
        allow_edge_compat,
        2200,
        Some(&cfg_a1),
    )?;
    let rep_a1 = wait_fp_report(&echo, "A1", 8000);
    let _ = ipc_normal_close(&mut s_a1, 12000)?;
    wait_native_profile_locks_or_sleep(&dir_a);

    let cfg_a2 = LaunchConfig {
        initial_url: format!("http://127.0.0.1:{}/fp?tag=A2", echo.port()),
        fingerprint: Some(fp_a.clone()),
        route_loopback_through_proxy: true,
        ..LaunchConfig::default()
    };
    let mut s_a2 = spawn_daemon_session_with_config(
        &daemon_exe,
        &make_pipe_name("m3a2", 2),
        "m3-a2",
        &dir_a,
        &db_path,
        allow_edge_compat,
        2200,
        Some(&cfg_a2),
    )?;
    let rep_a2 = wait_fp_report(&echo, "A2", 8000);
    let _ = ipc_normal_close(&mut s_a2, 12000)?;

    let restart_stable = match (&rep_a1, &rep_a2) {
        (Some(r1), Some(r2)) => {
            r1.get("ua") == r2.get("ua")
                && r1.get("language") == r2.get("language")
                && r1.get("dpr") == r2.get("dpr")
                && r1.get("canvas_hash") == r2.get("canvas_hash")
                && r1.get("webgl_renderer") == r2.get("webgl_renderer")
                && r1
                    .get("server_saw_headers")
                    .and_then(|h| h.get("user-agent"))
                    == r2
                        .get("server_saw_headers")
                        .and_then(|h| h.get("user-agent"))
                && r1
                    .get("server_saw_headers")
                    .and_then(|h| h.get("accept-language"))
                    == r2
                        .get("server_saw_headers")
                        .and_then(|h| h.get("accept-language"))
        }
        _ => false,
    };
    if restart_stable {
        passed += 1;
    } else {
        failed += 1;
    }
    append_log_line(
        log_path,
        &serde_json::json!({
            "ts_ms": epoch_ms_now(),
            "suite": "m3-fingerprint",
            "case": "2_single_profile_restart_stability",
            "classification": "REAL",
            "ok": restart_stable,
            "a1": rep_a1,
            "a2": rep_a2,
        })
        .to_string(),
    );

    // Case 3: Two profiles concurrent isolation + HTTP/JS layer consistency
    let cfg_ca = LaunchConfig {
        initial_url: format!("http://127.0.0.1:{}/fp?tag=CONC_A", echo.port()),
        fingerprint: Some(fp_a.clone()),
        route_loopback_through_proxy: true,
        ..LaunchConfig::default()
    };
    let cfg_cb = LaunchConfig {
        initial_url: format!("http://127.0.0.1:{}/fp?tag=CONC_B", echo.port()),
        fingerprint: Some(fp_b.clone()),
        route_loopback_through_proxy: true,
        ..LaunchConfig::default()
    };
    let mut s_ca = spawn_daemon_session_with_config(
        &daemon_exe,
        &make_pipe_name("m3ca", 3),
        "m3-ca",
        &dir_a,
        &db_path,
        allow_edge_compat,
        2200,
        Some(&cfg_ca),
    )?;
    let mut s_cb = spawn_daemon_session_with_config(
        &daemon_exe,
        &make_pipe_name("m3cb", 4),
        "m3-cb",
        &dir_b,
        &db_path,
        allow_edge_compat,
        2200,
        Some(&cfg_cb),
    )?;
    let rep_ca = wait_fp_report(&echo, "CONC_A", 8000);
    let rep_cb = wait_fp_report(&echo, "CONC_B", 8000);
    let _ = ipc_normal_close(&mut s_ca, 12000)?;
    let _ = ipc_normal_close(&mut s_cb, 12000)?;

    let isolated_and_aligned = match (&rep_ca, &rep_cb) {
        (Some(ra), Some(rb)) => {
            let ua_a = ra.get("ua").and_then(|v| v.as_str()).unwrap_or("");
            let ua_b = rb.get("ua").and_then(|v| v.as_str()).unwrap_or("");
            let http_ua_a = ra
                .get("server_saw_headers")
                .and_then(|h| h.get("user-agent"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let http_ua_b = rb
                .get("server_saw_headers")
                .and_then(|h| h.get("user-agent"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let lang_a = ra.get("language").and_then(|v| v.as_str()).unwrap_or("");
            let lang_b = rb.get("language").and_then(|v| v.as_str()).unwrap_or("");
            let http_al_a = ra
                .get("server_saw_headers")
                .and_then(|h| h.get("accept-language"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let http_al_b = rb
                .get("server_saw_headers")
                .and_then(|h| h.get("accept-language"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let dpr_a = ra.get("dpr").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let dpr_b = rb.get("dpr").and_then(|v| v.as_f64()).unwrap_or(0.0);

            ua_a == fp_a.user_agent
                && ua_b == fp_b.user_agent
                && ua_a != ua_b
                && http_ua_a == ua_a
                && http_ua_b == ua_b
                && lang_a != lang_b
                && lang_a.starts_with("en")
                && lang_b.starts_with("ja")
                && http_al_a.starts_with("en-US")
                && http_al_b.starts_with("ja-JP")
                && (dpr_a - 1.0).abs() < 0.01
                && (dpr_b - 1.5).abs() < 0.01
        }
        _ => false,
    };
    if isolated_and_aligned {
        passed += 1;
    } else {
        failed += 1;
    }
    append_log_line(
        log_path,
        &serde_json::json!({
            "ts_ms": epoch_ms_now(),
            "suite": "m3-fingerprint",
            "case": "3_two_profile_concurrent_isolation_and_alignment",
            "classification": "REAL",
            "ok": isolated_and_aligned,
            "capability_matrix": cap,
            "profile_a": rep_ca,
            "profile_b": rep_cb,
        })
        .to_string(),
    );

    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);

    Ok(SuiteSummary {
        suite: "m3-fingerprint".into(),
        classification: if failed == 0 {
            EvidenceClassification::Real
        } else {
            EvidenceClassification::Failed
        },
        browser_kind: format!("{:?}", kernel.browser_kind),
        browser_version: kernel.version,
        start_index: 0,
        requested: 3,
        passed,
        failed,
        blocked_reason: None,
    })
}

fn wait_native_profile_locks_or_sleep(dir: &Path) {
    let _ = jjh_platform_win::wait_native_profile_locks_released(dir, 3000);
}

fn run_batch_suite(cfg: &BatchRunConfig<'_>) -> SuiteSummary {
    let suite = cfg.suite;
    let batch = cfg.batch;
    let start_index = cfg.start_index;
    let allow_edge_compat = cfg.allow_edge_compat;
    let work_dir = cfg.work_dir;
    let log_path = cfg.log_path;
    let job_membership_log = cfg.job_membership_log;
    let second_launch_log = cfg.second_launch_log;
    let Some(kernel) = ensure_browser_or_blocked(allow_edge_compat, suite, log_path) else {
        return SuiteSummary {
            suite: suite.into(),
            classification: EvidenceClassification::Blocked,
            browser_kind: "GoogleChrome/UpstreamChromium".into(),
            browser_version: "NOT_INSTALLED".into(),
            start_index,
            requested: batch,
            passed: 0,
            failed: 0,
            blocked_reason: Some("official Chrome/Chromium not installed".into()),
        };
    };

    let daemon_exe = match find_daemon_exe() {
        Ok(p) => p,
        Err(e) => {
            return SuiteSummary {
                suite: suite.into(),
                classification: EvidenceClassification::Failed,
                browser_kind: format!("{:?}", kernel.browser_kind),
                browser_version: kernel.version,
                start_index,
                requested: batch,
                passed: 0,
                failed: batch,
                blocked_reason: Some(e.message),
            };
        }
    };

    let db_path = work_dir.join("jjh-m1-runner.sqlite3");
    let mut passed = 0usize;
    let mut failed = 0usize;

    for offset in 0..batch {
        let idx = start_index + offset;
        let prof_id = format!("{suite}-{idx:02}");
        let udir = work_dir.join("profiles").join(&prof_id);
        let pipe = make_pipe_name(suite, idx);
        let t0 = Instant::now();

        let res: Result<serde_json::Value, DomainError> = (|| {
            match suite {
                "launch" | "normal-close" => {
                    let mut sess = spawn_daemon_session(
                        &daemon_exe,
                        &pipe,
                        &prof_id,
                        &udir,
                        &db_path,
                        allow_edge_compat,
                        2000,
                    )?;
                    let roles: HashSet<ProcessRole> =
                        sess.report.processes.iter().map(|p| p.role).collect();
                    let all_in_job = sess.report.processes.iter().all(|p| p.in_job);
                    if !roles.contains(&ProcessRole::Browser)
                        || !roles.contains(&ProcessRole::Gpu)
                        || !all_in_job
                    {
                        let _ = ipc_normal_close(&mut sess, 12000);
                        return Err(DomainError::new(
                            ErrorCode::ProcessTreeTimeout,
                            format!("incomplete roles or job membership: in_job={all_in_job}"),
                        ));
                    }
                    let report_clone = sess.report.clone();
                    let (wm_sent, rem_pids, lock_rel) = ipc_normal_close(&mut sess, 12000)?;
                    let locks_after = inspect_profile_locks(&udir);
                    if wm_sent == 0 || rem_pids != 0 || !lock_rel || locks_after.jjh_lock_held {
                        return Err(DomainError::new(
                            ErrorCode::WindowCloseTimeout,
                            format!("wm_sent={wm_sent}, rem={rem_pids}, released={lock_rel}"),
                        ));
                    }
                    Ok(serde_json::json!({
                        "ts_ms": epoch_ms_now(),
                        "suite": suite,
                        "index": idx,
                        "classification": "REAL",
                        "ok": true,
                        "elapsed_ms": t0.elapsed().as_millis(),
                        "browser_kind": format!("{:?}", kernel.browser_kind),
                        "browser_version": kernel.version,
                        "daemon_pid": report_clone.daemon_pid,
                        "browser_pid": report_clone.browser_pid,
                        "outer_job_present": report_clone.outer_job_present,
                        "inner_job_active": report_clone.inner_job_active,
                        "wm_close_sent": wm_sent,
                        "remaining_job_pids": rem_pids,
                        "jjh_lock_released": lock_rel,
                        "process_count": report_clone.processes.len(),
                        "pids": report_clone.processes.iter().map(|p| format!("{}:{:?}", p.pid, p.role)).collect::<Vec<_>>(),
                    }))
                }
                "forced-kill" => {
                    let sess = spawn_daemon_session(
                        &daemon_exe,
                        &pipe,
                        &prof_id,
                        &udir,
                        &db_path,
                        allow_edge_compat,
                        2000,
                    )?;
                    let report_clone = sess.report.clone();
                    let all_in_job = report_clone.processes.iter().all(|p| p.in_job);
                    if !all_in_job || report_clone.processes.len() < 3 {
                        return Err(DomainError::new(
                            ErrorCode::NotInJobAfterAssign,
                            format!("job membership invalid before kill: count={}, all_in_job={all_in_job}", report_clone.processes.len()),
                        ));
                    }
                    let killed = external_forced_kill_and_verify(sess)?;
                    if let Some(jlog) = job_membership_log {
                        append_log_line(
                            jlog,
                            &serde_json::json!({
                                "ts_ms": epoch_ms_now(),
                                "suite": "job-membership",
                                "index": idx,
                                "classification": "REAL",
                                "ok": all_in_job,
                                "daemon_pid": report_clone.daemon_pid,
                                "browser_pid": report_clone.browser_pid,
                                "outer_job_present": report_clone.outer_job_present,
                                "inner_job_active": report_clone.inner_job_active,
                                "processes_in_job": report_clone.processes.len(),
                                "all_in_job": all_in_job,
                            })
                            .to_string(),
                        );
                    }
                    Ok(serde_json::json!({
                        "ts_ms": epoch_ms_now(),
                        "suite": "forced-kill",
                        "index": idx,
                        "classification": "REAL",
                        "ok": true,
                        "elapsed_ms": t0.elapsed().as_millis(),
                        "browser_kind": format!("{:?}", kernel.browser_kind),
                        "browser_version": kernel.version,
                        "daemon_pid": report_clone.daemon_pid,
                        "browser_pid": report_clone.browser_pid,
                        "verified_exited_within_5s": killed.into_iter().map(|(pid, r)| format!("{pid}:{r}")).collect::<Vec<_>>(),
                        "jjh_lock_released": true,
                    }))
                }
                "sandbox-token" => {
                    let mut sess = spawn_daemon_session(
                        &daemon_exe,
                        &pipe,
                        &prof_id,
                        &udir,
                        &db_path,
                        allow_edge_compat,
                        2000,
                    )?;
                    let evs = sess.report.sandbox_evidences.clone();
                    let _ = ipc_normal_close(&mut sess, 12000)?;
                    let verified: Vec<_> = evs.iter().filter(|e| e.sandbox_verified).collect();
                    if verified.is_empty() {
                        return Err(DomainError::new(
                            ErrorCode::SandboxEvidenceMissing,
                            format!(
                                "no Low/Untrusted/AppContainer child token found among {} probes",
                                evs.len()
                            ),
                        ));
                    }
                    Ok(serde_json::json!({
                        "ts_ms": epoch_ms_now(),
                        "suite": "sandbox-token",
                        "index": idx,
                        "classification": "REAL",
                        "ok": true,
                        "elapsed_ms": t0.elapsed().as_millis(),
                        "browser_kind": format!("{:?}", kernel.browser_kind),
                        "browser_version": kernel.version,
                        "evidences": evs,
                    }))
                }
                "profile-lock-second-launch" => {
                    // Alternate closure paths across 10 rounds: even -> WM_CLOSE, odd -> Daemon TerminateProcess
                    let mut sess1 = spawn_daemon_session(
                        &daemon_exe,
                        &pipe,
                        &prof_id,
                        &udir,
                        &db_path,
                        allow_edge_compat,
                        2000,
                    )?;
                    let pid1 = sess1.report.browser_pid;
                    let ctime1 = sess1.report.browser_creation_time_100ns;
                    let running_lock_denied = ExclusiveProfileLock::acquire(&udir).is_err();
                    let locks_during = inspect_profile_locks(&udir);
                    if !running_lock_denied {
                        let _ = ipc_normal_close(&mut sess1, 12000);
                        return Err(DomainError::new(
                            ErrorCode::ProfileLockNotReleased,
                            "second exclusive lock unexpectedly succeeded while running",
                        ));
                    }

                    let recovery_mode = if idx.is_multiple_of(2) {
                        let (_sent, rem, rel) = ipc_normal_close(&mut sess1, 12000)?;
                        if rem != 0 || !rel {
                            return Err(DomainError::new(
                                ErrorCode::WindowCloseTimeout,
                                "WM_CLOSE failed before second launch",
                            ));
                        }
                        "wm_close"
                    } else {
                        let _ = external_forced_kill_and_verify(sess1)?;
                        "daemon_forced_kill"
                    };

                    let locks_between = inspect_profile_locks(&udir);
                    if locks_between.jjh_lock_held || locks_between.chromium_native_active_lock {
                        return Err(DomainError::new(
                            ErrorCode::ProfileLockNotReleased,
                            format!(
                                "lock held between launches: jjh={} native={}",
                                locks_between.jjh_lock_held,
                                locks_between.chromium_native_active_lock
                            ),
                        ));
                    }

                    // Second launch on exact SAME user-data-dir!
                    let pipe2 = make_pipe_name("second", idx);
                    let mut sess2 = spawn_daemon_session(
                        &daemon_exe,
                        &pipe2,
                        &prof_id,
                        &udir,
                        &db_path,
                        allow_edge_compat,
                        2000,
                    )?;
                    let pid2 = sess2.report.browser_pid;
                    let ctime2 = sess2.report.browser_creation_time_100ns;
                    let distinct_new_proc = pid2 != pid1 || ctime2 != ctime1;
                    let count2 = sess2.report.processes.len();
                    let _ = ipc_normal_close(&mut sess2, 12000)?;
                    let locks_final = inspect_profile_locks(&udir);
                    if !distinct_new_proc || count2 < 3 || locks_final.jjh_lock_held {
                        return Err(DomainError::new(
                            ErrorCode::ProfileLocked,
                            format!("second launch check failed: pid1={pid1} pid2={pid2} distinct={distinct_new_proc}"),
                        ));
                    }

                    if let Some(slog) = second_launch_log {
                        append_log_line(
                            slog,
                            &serde_json::json!({
                                "ts_ms": epoch_ms_now(),
                                "suite": "second-launch",
                                "index": idx,
                                "classification": "REAL",
                                "ok": true,
                                "recovery_mode": recovery_mode,
                                "same_user_data_dir": udir,
                                "pid_1": pid1,
                                "pid_2": pid2,
                                "distinct_browser_process": distinct_new_proc,
                                "second_launch_tree_procs": count2,
                                "native_locks_between": locks_between.chromium_native_lock_files,
                            })
                            .to_string(),
                        );
                    }
                    Ok(serde_json::json!({
                        "ts_ms": epoch_ms_now(),
                        "suite": "profile-lock",
                        "index": idx,
                        "classification": "REAL",
                        "ok": true,
                        "elapsed_ms": t0.elapsed().as_millis(),
                        "recovery_mode": recovery_mode,
                        "running_second_open_rejected": running_lock_denied,
                        "native_locks_during": locks_during.chromium_native_lock_files,
                        "native_active_lock_during": locks_during.chromium_native_active_lock,
                        "jjh_lock_released_between": !locks_between.jjh_lock_held,
                        "jjh_lock_released_final": !locks_final.jjh_lock_held,
                        "pid_1": pid1,
                        "pid_2": pid2,
                    }))
                }
                other => Err(DomainError::new(
                    ErrorCode::Win32Error,
                    format!("unknown suite: {other}"),
                )),
            }
        })();

        // Best-effort cleanup of test profile dir between runs so disk stays clean
        let _ = std::fs::remove_dir_all(&udir);

        match res {
            Ok(v) => {
                passed += 1;
                append_log_line(log_path, &v.to_string());
            }
            Err(e) => {
                failed += 1;
                append_log_line(
                    log_path,
                    &serde_json::json!({
                        "ts_ms": epoch_ms_now(),
                        "suite": suite,
                        "index": idx,
                        "classification": "FAILED",
                        "ok": false,
                        "error_code": format!("{:?}", e.code),
                        "win32_error": e.win32_error,
                        "detail": e.message,
                    })
                    .to_string(),
                );
            }
        }
    }

    SuiteSummary {
        suite: suite.into(),
        classification: if failed == 0 {
            EvidenceClassification::Real
        } else {
            EvidenceClassification::Failed
        },
        browser_kind: format!("{:?}", kernel.browser_kind),
        browser_version: kernel.version,
        start_index,
        requested: batch,
        passed,
        failed,
        blocked_reason: None,
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();

    // Child auxiliary modes for special tests
    if args.get(1).map(String::as_str) == Some("--child-handle-probe") {
        let ms: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1000);
        println!("CHILD_PROBE_ALIVE pid={}", std::process::id());
        std::thread::sleep(Duration::from_millis(ms));
        return;
    }
    if args.get(1).map(String::as_str) == Some("--sleep-child") {
        let ms: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(2000);
        std::thread::sleep(Duration::from_millis(ms));
        return;
    }

    let mut suite = String::from("discover");
    let mut batch: usize = 1;
    let mut start_index: usize = 0;
    let mut allow_edge_compat = false;
    let mut work_dir =
        PathBuf::from(r"D:\Codex\Workspace\jjh-browser-v1-m1\docs\m1\evidence\_runner_tmp");
    let mut log_path =
        PathBuf::from(r"D:\Codex\Workspace\jjh-browser-v1-m1\docs\m1\evidence\runner.log");
    let mut job_membership_log: Option<PathBuf> = None;
    let mut second_launch_log: Option<PathBuf> = None;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--suite" if i + 1 < args.len() => {
                i += 1;
                suite = args[i].clone();
            }
            "--batch" if i + 1 < args.len() => {
                i += 1;
                batch = args[i].parse().unwrap_or(1);
            }
            "--start-index" if i + 1 < args.len() => {
                i += 1;
                start_index = args[i].parse().unwrap_or(0);
            }
            "--browser" if i + 1 < args.len() => {
                i += 1;
                if args[i] == "edge-compat" {
                    allow_edge_compat = true;
                }
            }
            "--work-dir" if i + 1 < args.len() => {
                i += 1;
                work_dir = PathBuf::from(&args[i]);
            }
            "--append-log" if i + 1 < args.len() => {
                i += 1;
                log_path = PathBuf::from(&args[i]);
            }
            "--job-membership-log" if i + 1 < args.len() => {
                i += 1;
                job_membership_log = Some(PathBuf::from(&args[i]));
            }
            "--second-launch-log" if i + 1 < args.len() => {
                i += 1;
                second_launch_log = Some(PathBuf::from(&args[i]));
            }
            _ => {}
        }
        i += 1;
    }

    if suite == "discover" {
        let adapter = OfficialChromiumAdapter;
        let all = adapter.discover_all();
        let official = adapter.select_target(false);
        let edge_compat = adapter.select_target(true);
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "discovered": all,
                "official_target_ok": official.is_ok(),
                "official_error": official.err().map(|e| e.to_string()),
                "edge_compat_target_ok": edge_compat.is_ok(),
            }))
            .unwrap_or_default()
        );
        return;
    }

    let work_dir = std::path::absolute(&work_dir).unwrap_or(work_dir);
    let _ = create_dir_all(&work_dir);
    let summary = match suite.as_str() {
        "handle-inheritance" => {
            match run_handle_inheritance_suite(&work_dir, &log_path, allow_edge_compat) {
                Ok(s) => s,
                Err(e) => SuiteSummary {
                    suite,
                    classification: EvidenceClassification::Failed,
                    browser_kind: "error".into(),
                    browser_version: "error".into(),
                    start_index,
                    requested: 3,
                    passed: 0,
                    failed: 3,
                    blocked_reason: Some(e.to_string()),
                },
            }
        }
        "job-pid-expansion" => {
            match run_job_pid_expansion_suite(&work_dir, &log_path, allow_edge_compat) {
                Ok(s) => s,
                Err(e) => SuiteSummary {
                    suite,
                    classification: EvidenceClassification::Failed,
                    browser_kind: "error".into(),
                    browser_version: "error".into(),
                    start_index,
                    requested: 2,
                    passed: 0,
                    failed: 2,
                    blocked_reason: Some(e.to_string()),
                },
            }
        }
        "m2-proxy" => match run_m2_proxy_suite(&work_dir, &log_path, allow_edge_compat) {
            Ok(s) => s,
            Err(e) => SuiteSummary {
                suite,
                classification: EvidenceClassification::Failed,
                browser_kind: "error".into(),
                browser_version: "error".into(),
                start_index,
                requested: 4,
                passed: 0,
                failed: 4,
                blocked_reason: Some(e.to_string()),
            },
        },
        "m3-fingerprint" => match run_m3_fingerprint_suite(&work_dir, &log_path, allow_edge_compat)
        {
            Ok(s) => s,
            Err(e) => SuiteSummary {
                suite,
                classification: EvidenceClassification::Failed,
                browser_kind: "error".into(),
                browser_version: "error".into(),
                start_index,
                requested: 3,
                passed: 0,
                failed: 3,
                blocked_reason: Some(e.to_string()),
            },
        },
        _ => run_batch_suite(&BatchRunConfig {
            suite: &suite,
            batch,
            start_index,
            allow_edge_compat,
            work_dir: &work_dir,
            log_path: &log_path,
            job_membership_log: job_membership_log.as_deref(),
            second_launch_log: second_launch_log.as_deref(),
        }),
    };

    println!("{}", serde_json::to_string(&summary).unwrap_or_default());
    match summary.classification {
        EvidenceClassification::Real => {}
        EvidenceClassification::Blocked => std::process::exit(3),
        _ => std::process::exit(1),
    }
}
