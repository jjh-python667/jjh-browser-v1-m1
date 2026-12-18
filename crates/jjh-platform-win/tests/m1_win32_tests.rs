use jjh_domain::ErrorCode;
use jjh_platform_win::{
    inspect_process_job_handle_leaks, open_nul_stdio_handles, query_process_image_name,
    spawn_suspended_and_bind_job, wait_for_process_exit, wait_native_profile_locks_released,
    ExclusiveProfileLock, JobObject, StdHandlesWhitelist,
};
use std::path::{Path, PathBuf};

#[test]
fn job_object_suspended_assign_verify_and_kill_on_close() {
    let ping = Path::new(r"C:\Windows\System32\ping.exe");
    let job = JobObject::create_kill_on_close().expect("create kill-on-close job");
    assert!(!job.handle().is_inheritable().expect("query inherit flag"));
    assert!(job.verify_kill_on_close_enabled().expect("verify limit"));

    let child = spawn_suspended_and_bind_job(
        &job,
        ping,
        &["127.0.0.1".into(), "-n".into(), "30".into()],
        None,
        None,
    )
    .expect("spawn suspended + assign job");
    assert!(child.was_in_job_before_resume);
    let child_pid = child.pid;

    let running = child
        .verify_suspended_and_resume()
        .expect("resume count == 1");
    assert_eq!(running.resume_prev_suspend_count, 1);
    assert!(job
        .is_process_in_job(&running.process_handle)
        .expect("in job"));

    let q = job.query_process_ids(1).expect("query pids");
    assert!(q.pids.contains(&child_pid));

    let img = query_process_image_name(&running.process_handle).expect("image name");
    assert!(img.to_ascii_lowercase().ends_with("ping.exe"));

    // Confirm zero Job handles leaked into child process
    let leaks = inspect_process_job_handle_leaks(child_pid).expect("inspect child handles");
    assert_eq!(leaks.job_handles_count, 0);
    assert_eq!(leaks.inheritable_handles_count, 0);

    // Drop JobObject -> KILL_ON_JOB_CLOSE must terminate child rapidly
    drop(job);
    let exited = wait_for_process_exit(&running.process_handle, 5000).expect("wait exit");
    assert!(exited, "child must terminate on Job drop");
}

#[test]
fn job_pid_list_expands_dynamically_on_error_more_data() {
    let ping = Path::new(r"C:\Windows\System32\ping.exe");
    let job = JobObject::create_kill_on_close().expect("create job");
    let mut children = Vec::new();
    for _ in 0..4 {
        let ch = spawn_suspended_and_bind_job(
            &job,
            ping,
            &["127.0.0.1".into(), "-n".into(), "20".into()],
            None,
            None,
        )
        .expect("spawn child")
        .verify_suspended_and_resume()
        .expect("resume child");
        children.push(ch);
    }

    // Force ERROR_MORE_DATA with tiny initial_capacity = 1
    let q = job.query_process_ids(1).expect("dynamic expansion query");
    assert_eq!(q.pids.len(), 4);
    assert_eq!(q.assigned_processes, 4);
    assert!(
        !q.expansion_events.is_empty(),
        "must record ERROR_MORE_DATA expansion"
    );

    drop(job);
    for ch in &children {
        assert!(wait_for_process_exit(&ch.process_handle, 5000).expect("wait"));
    }
}

#[test]
fn exclusive_profile_lock_blocks_second_open_until_dropped() {
    let tmp =
        PathBuf::from(r"D:\Codex\Workspace\jjh-browser-v1-m1\docs\m1\evidence\_unit_lock_tmp");
    let _ = std::fs::remove_dir_all(&tmp);
    let guard1 = ExclusiveProfileLock::acquire(&tmp).expect("first lock succeeds");
    let err = ExclusiveProfileLock::acquire(&tmp).expect_err("second open must fail");
    assert_eq!(err.code, ErrorCode::ProfileLocked);
    assert_eq!(err.win32_error, Some(32)); // ERROR_SHARING_VIOLATION
    drop(guard1);

    let guard2 = ExclusiveProfileLock::acquire(&tmp).expect("lock released after drop");
    drop(guard2);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn concurrent_spawn_with_whitelist_never_leaks_job_handle() {
    let ping = Path::new(r"C:\Windows\System32\ping.exe");
    let job = std::sync::Arc::new(JobObject::create_kill_on_close().expect("create job"));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let j = job.clone();
        handles.push(std::thread::spawn(move || {
            let (nul_r, nul_w) = open_nul_stdio_handles().expect("nul handles");
            let wl = StdHandlesWhitelist {
                stdin: nul_r.as_raw(),
                stdout: nul_w.as_raw(),
                stderr: nul_w.as_raw(),
            };
            let bound = spawn_suspended_and_bind_job(
                &j,
                ping,
                &["127.0.0.1".into(), "-n".into(), "8".into()],
                None,
                Some(&wl),
            )
            .expect("concurrent spawn")
            .verify_suspended_and_resume()
            .expect("resume");
            assert!(!nul_r.is_inheritable().expect("inherit flag cleared"));
            assert!(!nul_w.is_inheritable().expect("inherit flag cleared"));
            let leaks = inspect_process_job_handle_leaks(bound.pid).expect("audit");
            assert_eq!(leaks.job_handles_count, 0);
            bound
        }));
    }
    let children: Vec<_> = handles
        .into_iter()
        .map(|h| h.join().expect("join"))
        .collect();
    drop(job);
    for c in children {
        assert!(wait_for_process_exit(&c.process_handle, 5000).expect("exit"));
    }
}

#[test]
fn wait_native_lock_handles_post_kill_release_window() {
    let tmp = PathBuf::from(
        r"D:\Codex\Workspace\jjh-browser-v1-m1\docs\m1\evidence\_unit_native_race_tmp",
    );
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join("Default")).expect("dirs");
    let lock_path = tmp.join("Default").join("LOCK");
    let file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .expect("create LOCK");
    drop(file);

    // Wait via Exclusive lock on Windows using share_mode(0)
    use std::os::windows::fs::OpenOptionsExt;
    let locked = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        .open(&lock_path)
        .expect("exclusive native LOCK");

    // Tight 80ms timeout must fail cleanly with ProfileLocked
    let early = wait_native_profile_locks_released(&tmp, 80);
    assert_eq!(early.unwrap_err().code, ErrorCode::ProfileLocked);

    let dropper = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(180));
        drop(locked);
    });
    wait_native_profile_locks_released(&tmp, 2500).expect("drains transient lock race");
    dropper.join().expect("dropper");
    let _ = std::fs::remove_dir_all(&tmp);
}
