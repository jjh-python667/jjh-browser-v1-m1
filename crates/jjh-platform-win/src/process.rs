use crate::handle::{bool_ok, from_wide_nul, to_wide_null, to_wide_os, OwnedHandle};
use crate::job::JobObject;
use jjh_domain::{BrowserKind, DomainError, ErrorCode, ProcessRole};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use windows_sys::Win32::Foundation::{
    DuplicateHandle, GetLastError, DUPLICATE_SAME_ACCESS, FALSE, FILETIME, HANDLE,
    HANDLE_FLAG_INHERIT, STATUS_SUCCESS, STILL_ACTIVE, TRUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcess, GetExitCodeProcess,
    GetProcessTimes, InitializeProcThreadAttributeList, OpenProcess, QueryFullProcessImageNameW,
    ResumeThread, TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT,
    LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_DUP_HANDLE, PROCESS_INFORMATION,
    PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, STARTF_USESTDHANDLES, STARTUPINFOEXW, STARTUPINFOW,
};

#[link(name = "ntdll")]
extern "system" {
    fn NtQueryInformationProcess(
        process_handle: HANDLE,
        process_information_class: u32,
        process_information: *mut core::ffi::c_void,
        process_information_length: u32,
        return_length: *mut u32,
    ) -> i32;

    fn NtQueryObject(
        handle: HANDLE,
        object_information_class: u32,
        object_information: *mut core::ffi::c_void,
        object_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
const PROCESS_HANDLE_INFORMATION: u32 = 51;
const OBJECT_TYPE_INFORMATION_CLASS: u32 = 2;

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[repr(C)]
struct ProcessHandleSnapshotInformation {
    number_of_handles: usize,
    reserved: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ProcessHandleTableEntryInfo {
    handle_value: HANDLE,
    handle_count: usize,
    pointer_count: usize,
    granted_access: u32,
    object_type_index: u32,
    handle_attributes: u32,
    reserved: u32,
}

#[repr(C)]
struct PublicObjectTypeInformation {
    type_name: UnicodeString,
    _reserved: [u32; 22],
}

#[derive(Debug, Clone)]
pub struct SnapshotProc {
    pub pid: u32,
    pub parent_pid: u32,
    pub exe_name: String,
    pub creation_time_100ns: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct HandleAuditReport {
    pub target_pid: u32,
    pub total_handles: usize,
    pub job_handles_count: usize,
    pub self_managing_job_handles_count: usize,
    pub inheritable_handles_count: usize,
    pub inspected_handles: usize,
}

#[derive(Debug)]
pub struct SuspendedBoundChild {
    pub pid: u32,
    pub process_handle: OwnedHandle,
    pub thread_handle: OwnedHandle,
    pub creation_time_100ns: u64,
    pub was_in_job_before_resume: bool,
}

#[derive(Debug)]
pub struct BoundChild {
    pub pid: u32,
    pub process_handle: OwnedHandle,
    pub creation_time_100ns: u64,
    pub resume_prev_suspend_count: u32,
}

#[derive(Debug, Clone)]
pub struct StdHandlesWhitelist {
    pub stdin: HANDLE,
    pub stdout: HANDLE,
    pub stderr: HANDLE,
}

struct AttrListGuard {
    buf: Vec<u8>,
    initialized: bool,
}

impl AttrListGuard {
    fn new(handles: &mut [HANDLE]) -> Result<Self, DomainError> {
        let mut size: usize = 0;
        unsafe {
            InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut size);
        }
        if size == 0 {
            let err = unsafe { GetLastError() };
            return Err(DomainError::with_win32(
                ErrorCode::SuspendedSpawnFailed,
                "InitializeProcThreadAttributeList sizing failed",
                err,
            ));
        }
        let mut guard = Self {
            buf: vec![0u8; size],
            initialized: false,
        };
        let list_ptr = guard.as_ptr();
        let ok = unsafe { InitializeProcThreadAttributeList(list_ptr, 1, 0, &mut size) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(DomainError::with_win32(
                ErrorCode::SuspendedSpawnFailed,
                "InitializeProcThreadAttributeList failed",
                err,
            ));
        }
        guard.initialized = true;

        let ok_upd = unsafe {
            UpdateProcThreadAttribute(
                list_ptr,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                handles.as_mut_ptr().cast(),
                std::mem::size_of_val(handles),
                std::ptr::null_mut(),
                std::ptr::null(),
            )
        };
        if ok_upd == 0 {
            let err = unsafe { GetLastError() };
            return Err(DomainError::with_win32(
                ErrorCode::SuspendedSpawnFailed,
                "UpdateProcThreadAttribute(HANDLE_LIST) failed",
                err,
            ));
        }
        Ok(guard)
    }

    fn as_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.buf.as_mut_ptr().cast()
    }
}

impl Drop for AttrListGuard {
    fn drop(&mut self) {
        if self.initialized {
            unsafe { DeleteProcThreadAttributeList(self.as_ptr()) };
        }
    }
}

pub fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '\r', '"']) {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                out.push_str(&"\\".repeat(backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                if backslashes > 0 {
                    out.push_str(&"\\".repeat(backslashes));
                    backslashes = 0;
                }
                out.push(ch);
            }
        }
    }
    if backslashes > 0 {
        out.push_str(&"\\".repeat(backslashes * 2));
    }
    out.push('"');
    out
}

pub fn build_windows_command_line(exe: &Path, args: &[String]) -> Vec<u16> {
    let mut cmd = quote_windows_arg(&exe.to_string_lossy());
    for a in args {
        cmd.push(' ');
        cmd.push_str(&quote_windows_arg(a));
    }
    to_wide_null(&cmd)
}

static SPAWN_HANDLE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn build_unicode_env_block(
    overrides: Option<&[(String, String)]>,
    removals: &[&str],
) -> Option<Vec<u16>> {
    let ov = overrides.unwrap_or(&[]);
    if ov.is_empty() && removals.is_empty() {
        return None;
    }
    let mut map: BTreeMap<String, (String, String)> = BTreeMap::new();
    for (k, v) in std::env::vars() {
        map.insert(k.to_ascii_uppercase(), (k, v));
    }
    for rem in removals {
        map.remove(&rem.to_ascii_uppercase());
    }
    for (k, v) in ov {
        map.insert(k.to_ascii_uppercase(), (k.clone(), v.clone()));
    }
    let mut block: Vec<u16> = Vec::new();
    for (_, (k, v)) in map {
        let entry = format!("{k}={v}");
        block.extend(OsStr::new(&entry).encode_wide());
        block.push(0);
    }
    block.push(0);
    Some(block)
}

/// Strictly creates a child process CREATE_SUSPENDED and assigns it to `job` BEFORE ResumeThread.
pub fn spawn_suspended_and_bind_job(
    job: &JobObject,
    exe: &Path,
    args: &[String],
    working_dir: Option<&Path>,
    whitelist_stdio: Option<&StdHandlesWhitelist>,
) -> Result<SuspendedBoundChild, DomainError> {
    spawn_suspended_with_env(job, exe, args, working_dir, whitelist_stdio, None)
}

pub fn spawn_suspended_with_env(
    job: &JobObject,
    exe: &Path,
    args: &[String],
    working_dir: Option<&Path>,
    whitelist_stdio: Option<&StdHandlesWhitelist>,
    env_overrides: Option<&[(String, String)]>,
) -> Result<SuspendedBoundChild, DomainError> {
    spawn_suspended_with_env_and_removals(
        job,
        exe,
        args,
        working_dir,
        whitelist_stdio,
        env_overrides,
        &[],
    )
}

pub fn spawn_suspended_with_env_and_removals(
    job: &JobObject,
    exe: &Path,
    args: &[String],
    working_dir: Option<&Path>,
    whitelist_stdio: Option<&StdHandlesWhitelist>,
    env_overrides: Option<&[(String, String)]>,
    env_removals: &[&str],
) -> Result<SuspendedBoundChild, DomainError> {
    if job.handle().is_inheritable()? {
        return Err(DomainError::new(
            ErrorCode::HandleInheritanceLeak,
            "refusing to spawn process while Job handle has HANDLE_FLAG_INHERIT",
        ));
    }
    if !job.verify_kill_on_close_enabled()? {
        return Err(DomainError::new(
            ErrorCode::JobLimitConfigFailed,
            "Job Object does not have KILL_ON_JOB_CLOSE enabled",
        ));
    }

    let app_w = to_wide_os(exe.as_os_str());
    let mut cmd_w = build_windows_command_line(exe, args);
    let cwd_w = working_dir.map(|d| to_wide_os(d.as_os_str()));
    let cwd_ptr = cwd_w.as_ref().map_or(std::ptr::null(), |v| v.as_ptr());
    let env_block = build_unicode_env_block(env_overrides, env_removals);
    let env_ptr = env_block
        .as_ref()
        .map_or(std::ptr::null(), |b| b.as_ptr().cast());

    // Serialize CreateProcessW sections so transient stdio handle inherit flags never race across threads
    let _spawn_guard = SPAWN_HANDLE_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    let mut pi: PROCESS_INFORMATION = unsafe { zeroed() };
    let ok = if let Some(stdio) = whitelist_stdio {
        let mut handle_list = Vec::new();
        for &h in &[stdio.stdin, stdio.stdout, stdio.stderr] {
            if !h.is_null() && !handle_list.contains(&h) {
                unsafe {
                    windows_sys::Win32::Foundation::SetHandleInformation(
                        h,
                        HANDLE_FLAG_INHERIT,
                        HANDLE_FLAG_INHERIT,
                    );
                }
                handle_list.push(h);
            }
        }
        let mut attr_guard = if !handle_list.is_empty() {
            Some(AttrListGuard::new(&mut handle_list)?)
        } else {
            None
        };
        let mut si_ex: STARTUPINFOEXW = unsafe { zeroed() };
        si_ex.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        si_ex.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        si_ex.StartupInfo.hStdInput = stdio.stdin;
        si_ex.StartupInfo.hStdOutput = stdio.stdout;
        si_ex.StartupInfo.hStdError = stdio.stderr;
        si_ex.lpAttributeList = attr_guard
            .as_mut()
            .map_or(std::ptr::null_mut(), |g| g.as_ptr());

        let flags = CREATE_SUSPENDED
            | CREATE_UNICODE_ENVIRONMENT
            | if attr_guard.is_some() {
                EXTENDED_STARTUPINFO_PRESENT
            } else {
                0
            };
        let res = unsafe {
            CreateProcessW(
                app_w.as_ptr(),
                cmd_w.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                TRUE,
                flags,
                env_ptr,
                cwd_ptr,
                (&raw const si_ex.StartupInfo),
                &mut pi,
            )
        };
        // Immediately clear HANDLE_FLAG_INHERIT on whitelisted stdio handles while still holding SPAWN_HANDLE_LOCK
        for &h in &handle_list {
            unsafe {
                let _ =
                    windows_sys::Win32::Foundation::SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0);
            }
        }
        res
    } else {
        let mut si: STARTUPINFOW = unsafe { zeroed() };
        si.cb = size_of::<STARTUPINFOW>() as u32;
        unsafe {
            CreateProcessW(
                app_w.as_ptr(),
                cmd_w.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                FALSE,
                CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
                env_ptr,
                cwd_ptr,
                &si,
                &mut pi,
            )
        }
    };
    drop(_spawn_guard);

    if ok == 0 {
        let err = unsafe { GetLastError() };
        return Err(DomainError::with_win32(
            ErrorCode::SuspendedSpawnFailed,
            format!(
                "CreateProcessW(CREATE_SUSPENDED) failed for {}",
                exe.display()
            ),
            err,
        ));
    }

    let proc_handle = OwnedHandle::from_raw(pi.hProcess)?;
    let thread_handle = OwnedHandle::from_raw(pi.hThread)?;

    // Fail-closed cleanup helper if any post-spawn invariant fails prior to ResumeThread
    let fail_cleanup = |code: ErrorCode, msg: String, err: Option<u32>| -> DomainError {
        unsafe {
            let _ = TerminateProcess(proc_handle.as_raw(), 1);
        }
        match err {
            Some(e) => DomainError::with_win32(code, msg, e),
            None => DomainError::new(code, msg),
        }
    };

    if let Err(e) = job.assign_process(&proc_handle) {
        return Err(fail_cleanup(e.code, e.message, e.win32_error));
    }
    match job.is_process_in_job(&proc_handle) {
        Ok(true) => {}
        Ok(false) => {
            return Err(fail_cleanup(
                ErrorCode::NotInJobAfterAssign,
                "IsProcessInJob returned FALSE immediately after AssignProcessToJobObject".into(),
                None,
            ));
        }
        Err(e) => return Err(fail_cleanup(e.code, e.message, e.win32_error)),
    }

    let mut exit_code: u32 = 0;
    let ec_ok = unsafe { GetExitCodeProcess(proc_handle.as_raw(), &mut exit_code) };
    if ec_ok == 0 || exit_code != STILL_ACTIVE as u32 {
        let err = unsafe { GetLastError() };
        return Err(fail_cleanup(
            ErrorCode::SuspendedSpawnFailed,
            format!("process not STILL_ACTIVE before resume (exit_code={exit_code})"),
            Some(err),
        ));
    }

    let creation_time_100ns = match query_process_creation_time_100ns(&proc_handle) {
        Ok(t) => t,
        Err(e) => return Err(fail_cleanup(e.code, e.message, e.win32_error)),
    };

    Ok(SuspendedBoundChild {
        pid: pi.dwProcessId,
        process_handle: proc_handle,
        thread_handle,
        creation_time_100ns,
        was_in_job_before_resume: true,
    })
}

impl SuspendedBoundChild {
    /// Verifies suspended invariant via ResumeThread's previous suspend count == 1 and resumes execution.
    pub fn verify_suspended_and_resume(self) -> Result<BoundChild, DomainError> {
        let prev_suspend = unsafe { ResumeThread(self.thread_handle.as_raw()) };
        if prev_suspend == u32::MAX {
            let err = unsafe { GetLastError() };
            unsafe {
                let _ = TerminateProcess(self.process_handle.as_raw(), 1);
            }
            return Err(DomainError::with_win32(
                ErrorCode::ResumeFailed,
                "ResumeThread failed",
                err,
            ));
        }
        if prev_suspend != 1 {
            unsafe {
                let _ = TerminateProcess(self.process_handle.as_raw(), 1);
            }
            return Err(DomainError::new(
                ErrorCode::ResumeFailed,
                format!("expected initial thread suspend count == 1, got {prev_suspend}"),
            ));
        }
        drop(self.thread_handle);
        Ok(BoundChild {
            pid: self.pid,
            process_handle: self.process_handle,
            creation_time_100ns: self.creation_time_100ns,
            resume_prev_suspend_count: prev_suspend,
        })
    }
}

pub fn open_process_limited(pid: u32, sync: bool) -> Result<OwnedHandle, DomainError> {
    let access = PROCESS_QUERY_LIMITED_INFORMATION | if sync { PROCESS_SYNCHRONIZE } else { 0 };
    let h = unsafe { OpenProcess(access, FALSE, pid) };
    OwnedHandle::from_raw(h).map_err(|e| {
        DomainError::with_win32(
            ErrorCode::Win32Error,
            format!("OpenProcess({pid}) failed"),
            e.win32_error.unwrap_or(0),
        )
    })
}

pub fn query_process_creation_time_100ns(handle: &OwnedHandle) -> Result<u64, DomainError> {
    let mut create: FILETIME = unsafe { zeroed() };
    let mut exit: FILETIME = unsafe { zeroed() };
    let mut kernel: FILETIME = unsafe { zeroed() };
    let mut user: FILETIME = unsafe { zeroed() };
    let ok = unsafe {
        GetProcessTimes(
            handle.as_raw(),
            &mut create,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        return Err(DomainError::with_win32(
            ErrorCode::Win32Error,
            "GetProcessTimes failed",
            err,
        ));
    }
    Ok(((create.dwHighDateTime as u64) << 32) | (create.dwLowDateTime as u64))
}

pub fn wait_for_process_exit(handle: &OwnedHandle, timeout_ms: u32) -> Result<bool, DomainError> {
    let r = unsafe { WaitForSingleObject(handle.as_raw(), timeout_ms) };
    if r == WAIT_OBJECT_0 {
        Ok(true)
    } else if r == WAIT_TIMEOUT {
        Ok(false)
    } else {
        let err = unsafe { GetLastError() };
        Err(DomainError::with_win32(
            ErrorCode::Win32Error,
            format!("WaitForSingleObject returned 0x{r:x}"),
            err,
        ))
    }
}

pub fn terminate_process_force(raw_handle: isize, exit_code: u32) -> Result<(), DomainError> {
    let ok = unsafe { TerminateProcess(raw_handle as HANDLE, exit_code) };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        return Err(DomainError::with_win32(
            ErrorCode::Win32Error,
            "TerminateProcess failed",
            err,
        ));
    }
    Ok(())
}

pub fn query_process_image_name(handle: &OwnedHandle) -> Result<String, DomainError> {
    let mut buf = vec![0u16; 1024];
    let mut size = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(handle.as_raw(), 0, buf.as_mut_ptr(), &mut size) };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        return Err(DomainError::with_win32(
            ErrorCode::Win32Error,
            "QueryFullProcessImageNameW failed",
            err,
        ));
    }
    Ok(String::from_utf16_lossy(&buf[..size as usize]))
}

pub fn query_process_command_line(handle: &OwnedHandle) -> Result<Option<String>, DomainError> {
    let mut needed: u32 = 0;
    let status = unsafe {
        NtQueryInformationProcess(
            handle.as_raw(),
            PROCESS_COMMAND_LINE_INFORMATION,
            std::ptr::null_mut(),
            0,
            &mut needed,
        )
    };
    if needed == 0 {
        if status == STATUS_SUCCESS {
            return Ok(None);
        }
        return Ok(None);
    }
    let mut buf = vec![0u8; needed as usize + 64];
    let mut out_len: u32 = 0;
    let status2 = unsafe {
        NtQueryInformationProcess(
            handle.as_raw(),
            PROCESS_COMMAND_LINE_INFORMATION,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
            &mut out_len,
        )
    };
    if status2 != STATUS_SUCCESS {
        return Ok(None);
    }
    if (out_len as usize) < size_of::<UnicodeString>() {
        return Ok(None);
    }
    let us = unsafe { &*(buf.as_ptr().cast::<UnicodeString>()) };
    if us.length == 0 || us.buffer.is_null() {
        return Ok(Some(String::new()));
    }
    let char_len = (us.length as usize) / 2;
    let slice = unsafe { std::slice::from_raw_parts(us.buffer, char_len) };
    Ok(Some(String::from_utf16_lossy(slice)))
}

pub fn classify_browser_role(
    kind: BrowserKind,
    pid: u32,
    root_browser_pid: u32,
    cmd_line: Option<&str>,
) -> ProcessRole {
    if pid == root_browser_pid {
        return ProcessRole::Browser;
    }
    let cmd = cmd_line.unwrap_or("");
    if kind.is_gecko() {
        if !cmd.contains("-contentproc") {
            return ProcessRole::Browser;
        }
        let tail = cmd.split_whitespace().last().unwrap_or("");
        return match tail {
            "gpu" => ProcessRole::Gpu,
            "tab" => ProcessRole::Renderer,
            "socket" => ProcessRole::NetworkService,
            "rdd" | "utility" | "gmplugin" => ProcessRole::Utility,
            _ if cmd.contains(" tab") => ProcessRole::Renderer,
            _ if cmd.contains(" socket") => ProcessRole::NetworkService,
            _ => ProcessRole::OtherChild,
        };
    }
    if cmd.contains("--type=gpu-process") {
        ProcessRole::Gpu
    } else if cmd.contains("--type=renderer") {
        ProcessRole::Renderer
    } else if cmd.contains("--type=utility") {
        if cmd.contains("--utility-sub-type=network.mojom.NetworkService") {
            ProcessRole::NetworkService
        } else {
            ProcessRole::Utility
        }
    } else if cmd.contains("--type=crashpad-handler") {
        ProcessRole::Crashpad
    } else if !cmd.contains("--type=") && !cmd.is_empty() {
        ProcessRole::Browser
    } else {
        ProcessRole::OtherChild
    }
}

pub fn classify_chromium_role(
    pid: u32,
    root_browser_pid: u32,
    cmd_line: Option<&str>,
) -> ProcessRole {
    classify_browser_role(
        BrowserKind::UpstreamChromium,
        pid,
        root_browser_pid,
        cmd_line,
    )
}

pub fn toolhelp_process_snapshot() -> Result<Vec<SnapshotProc>, DomainError> {
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    let snap = OwnedHandle::from_raw(raw)?;
    let mut pe: PROCESSENTRY32W = unsafe { zeroed() };
    pe.dwSize = size_of::<PROCESSENTRY32W>() as u32;

    let mut out = Vec::new();
    let mut has_next = unsafe { Process32FirstW(snap.as_raw(), &mut pe) };
    while bool_ok(has_next) {
        let pid = pe.th32ProcessID;
        let ctime = open_process_limited(pid, false)
            .ok()
            .and_then(|h| query_process_creation_time_100ns(&h).ok());
        out.push(SnapshotProc {
            pid,
            parent_pid: pe.th32ParentProcessID,
            exe_name: from_wide_nul(&pe.szExeFile),
            creation_time_100ns: ctime,
        });
        has_next = unsafe { Process32NextW(snap.as_raw(), &mut pe) };
    }
    Ok(out)
}

/// Inspects kernel handles held by `target_pid` to prove zero Job Object handles leaked to child processes.
pub fn inspect_process_job_handle_leaks(target_pid: u32) -> Result<HandleAuditReport, DomainError> {
    let h_raw = unsafe {
        OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_DUP_HANDLE,
            FALSE,
            target_pid,
        )
    };
    let target_proc = OwnedHandle::from_raw(h_raw).map_err(|e| {
        DomainError::with_win32(
            ErrorCode::Win32Error,
            format!("OpenProcess(QUERY|DUP, {target_pid}) failed"),
            e.win32_error.unwrap_or(0),
        )
    })?;

    let mut cap = 64 * 1024usize;
    let mut buf = vec![0u8; cap];
    let mut ret_len: u32 = 0;
    loop {
        let status = unsafe {
            NtQueryInformationProcess(
                target_proc.as_raw(),
                PROCESS_HANDLE_INFORMATION,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &mut ret_len,
            )
        };
        if status == STATUS_SUCCESS {
            break;
        }
        // STATUS_INFO_LENGTH_MISMATCH = 0xC0000004u32 as i32
        if status == 0xC0000004u32 as i32 {
            cap = (ret_len as usize).max(cap * 2).saturating_add(4096);
            if cap > 16 * 1024 * 1024 {
                return Err(DomainError::new(
                    ErrorCode::Win32Error,
                    "ProcessHandleInformation exceeded 16MB",
                ));
            }
            buf.resize(cap, 0);
            continue;
        }
        return Err(DomainError::new(
            ErrorCode::Win32Error,
            format!("NtQueryInformationProcess(ProcessHandleInformation) status=0x{status:08x}"),
        ));
    }

    if buf.len() < size_of::<ProcessHandleSnapshotInformation>() {
        return Err(DomainError::new(
            ErrorCode::Win32Error,
            "short ProcessHandleSnapshotInformation buffer",
        ));
    }
    let header = unsafe { &*(buf.as_ptr().cast::<ProcessHandleSnapshotInformation>()) };
    let entry_offset = size_of::<ProcessHandleSnapshotInformation>();
    let entry_size = size_of::<ProcessHandleTableEntryInfo>();
    let max_entries = (buf.len() - entry_offset) / entry_size;
    let total_handles = header.number_of_handles.min(max_entries);

    let mut job_handles_count = 0usize;
    let mut self_managing_job_handles_count = 0usize;
    let mut inheritable_handles_count = 0usize;
    let mut inspected_handles = 0usize;
    let cur_proc = unsafe { GetCurrentProcess() };
    let mut obj_buf = vec![0u8; 4096];

    for i in 0..total_handles {
        let entry_ptr = unsafe { buf.as_ptr().add(entry_offset + i * entry_size) };
        let entry =
            unsafe { std::ptr::read_unaligned(entry_ptr.cast::<ProcessHandleTableEntryInfo>()) };
        if (entry.handle_attributes & HANDLE_FLAG_INHERIT) != 0 {
            inheritable_handles_count += 1;
        }
        let mut dup_raw: HANDLE = std::ptr::null_mut();
        let ok = unsafe {
            DuplicateHandle(
                target_proc.as_raw(),
                entry.handle_value,
                cur_proc,
                &mut dup_raw,
                0,
                FALSE,
                DUPLICATE_SAME_ACCESS,
            )
        };
        if ok == 0 || dup_raw.is_null() {
            continue;
        }
        let Ok(dup_h) = OwnedHandle::from_raw(dup_raw) else {
            continue;
        };
        inspected_handles += 1;
        let mut obj_len: u32 = 0;
        let q = unsafe {
            NtQueryObject(
                dup_h.as_raw(),
                OBJECT_TYPE_INFORMATION_CLASS,
                obj_buf.as_mut_ptr().cast(),
                obj_buf.len() as u32,
                &mut obj_len,
            )
        };
        if q == STATUS_SUCCESS && (obj_len as usize) >= size_of::<PublicObjectTypeInformation>() {
            let info = unsafe { &*(obj_buf.as_ptr().cast::<PublicObjectTypeInformation>()) };
            if !info.type_name.buffer.is_null() && info.type_name.length > 0 {
                let nchars = (info.type_name.length as usize) / 2;
                let s = unsafe { std::slice::from_raw_parts(info.type_name.buffer, nchars) };
                let type_str = String::from_utf16_lossy(s);
                if type_str.eq_ignore_ascii_case("Job") {
                    job_handles_count += 1;
                    // Query whether this Job handle manages target_pid itself (proof against outer Daemon Job leak)
                    let hdr = size_of::<
                        windows_sys::Win32::System::JobObjects::JOBOBJECT_BASIC_PROCESS_ID_LIST,
                    >();
                    let mut jbuf = vec![0u8; hdr + 256 * size_of::<usize>()];
                    let mut jlen: u32 = 0;
                    let jok = unsafe {
                        windows_sys::Win32::System::JobObjects::QueryInformationJobObject(
                            dup_h.as_raw(),
                            windows_sys::Win32::System::JobObjects::JobObjectBasicProcessIdList,
                            jbuf.as_mut_ptr().cast(),
                            jbuf.len() as u32,
                            &mut jlen,
                        )
                    };
                    if jok != 0 {
                        let jl = unsafe {
                            &*(jbuf.as_ptr().cast::<windows_sys::Win32::System::JobObjects::JOBOBJECT_BASIC_PROCESS_ID_LIST>())
                        };
                        let cnt = jl.NumberOfProcessIdsInList as usize;
                        let base = (&raw const jl.ProcessIdList).cast::<usize>();
                        for j in 0..cnt {
                            let pid_val = unsafe { std::ptr::read_unaligned(base.add(j)) } as u32;
                            if pid_val == target_pid {
                                self_managing_job_handles_count += 1;
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(HandleAuditReport {
        target_pid,
        total_handles,
        job_handles_count,
        self_managing_job_handles_count,
        inheritable_handles_count,
        inspected_handles,
    })
}
