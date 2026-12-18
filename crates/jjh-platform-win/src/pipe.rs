use crate::handle::{to_wide_null, OwnedHandle};
use jjh_domain::{DomainError, ErrorCode};
use std::io::{Read, Write};
use std::mem::size_of;
use std::os::windows::io::FromRawHandle;
use windows_sys::Win32::Foundation::{GetLastError, LocalFree, FALSE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, WaitNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};

struct LocalSecurityDesc(PSECURITY_DESCRIPTOR);

impl Drop for LocalSecurityDesc {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = LocalFree(self.0.cast());
            }
            self.0 = std::ptr::null_mut();
        }
    }
}

/// Creates a user-scoped Windows Named Pipe restricted to owner/current user and SYSTEM.
pub fn create_owner_named_pipe(pipe_name: &str) -> Result<OwnedHandle, DomainError> {
    let name_w = to_wide_null(pipe_name);
    // SDDL: SDDL_REVISION_1 = 1; Owner Rights + LocalSystem full access only.
    let sddl_w = to_wide_null("D:(A;;GA;;;OW)(A;;GA;;;SY)");
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let ok_sd = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok_sd == 0 || sd.is_null() {
        let err = unsafe { GetLastError() };
        return Err(DomainError::with_win32(
            ErrorCode::IpcError,
            "ConvertStringSecurityDescriptorToSecurityDescriptorW failed",
            err,
        ));
    }
    let _sd_guard = LocalSecurityDesc(sd);

    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: FALSE,
    };

    let raw = unsafe {
        CreateNamedPipeW(
            name_w.as_ptr(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            PIPE_UNLIMITED_INSTANCES,
            65536,
            65536,
            5000,
            &sa,
        )
    };
    if raw == INVALID_HANDLE_VALUE || raw.is_null() {
        let err = unsafe { GetLastError() };
        return Err(DomainError::with_win32(
            ErrorCode::IpcError,
            format!("CreateNamedPipeW({pipe_name}) failed"),
            err,
        ));
    }
    let h = OwnedHandle::from_raw(raw)?;
    let _ = h.set_inheritable(false);
    Ok(h)
}

pub fn accept_named_pipe_client(pipe_handle: &OwnedHandle) -> Result<(), DomainError> {
    let ok = unsafe { ConnectNamedPipe(pipe_handle.as_raw(), std::ptr::null_mut()) };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        // ERROR_PIPE_CONNECTED = 535
        if err != 535 {
            return Err(DomainError::with_win32(
                ErrorCode::IpcError,
                "ConnectNamedPipe failed",
                err,
            ));
        }
    }
    Ok(())
}

pub fn connect_named_pipe_client(
    pipe_name: &str,
    timeout_ms: u32,
) -> Result<std::fs::File, DomainError> {
    let name_w = to_wide_null(pipe_name);
    let start = std::time::Instant::now();
    loop {
        let raw = unsafe {
            CreateFileW(
                name_w.as_ptr(),
                FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        if raw != INVALID_HANDLE_VALUE && !raw.is_null() {
            let owned = OwnedHandle::from_raw(raw)?;
            let _ = owned.set_inheritable(false);
            let raw_owned = owned.into_raw();
            return Ok(unsafe { std::fs::File::from_raw_handle(raw_owned.cast()) });
        }
        let err = unsafe { GetLastError() };
        if start.elapsed().as_millis() as u32 >= timeout_ms {
            return Err(DomainError::with_win32(
                ErrorCode::Timeout,
                format!("timed out connecting to pipe {pipe_name}"),
                err,
            ));
        }
        unsafe {
            let _ = WaitNamedPipeW(name_w.as_ptr(), 150);
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

pub fn write_pipe_frame(handle: &OwnedHandle, line: &str) -> Result<(), DomainError> {
    let mut data = line.as_bytes().to_vec();
    if !data.ends_with(b"\n") {
        data.push(b'\n');
    }
    let mut written: u32 = 0;
    let ok = unsafe {
        WriteFile(
            handle.as_raw(),
            data.as_ptr(),
            data.len() as u32,
            &mut written,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || written as usize != data.len() {
        let err = unsafe { GetLastError() };
        return Err(DomainError::with_win32(
            ErrorCode::IpcError,
            "WriteFile(pipe) failed",
            err,
        ));
    }
    Ok(())
}

pub fn read_pipe_line(handle: &OwnedHandle) -> Result<String, DomainError> {
    let mut out = Vec::new();
    let mut ch = [0u8; 1];
    let mut read_bytes: u32 = 0;
    loop {
        let ok = unsafe {
            ReadFile(
                handle.as_raw(),
                ch.as_mut_ptr(),
                1,
                &mut read_bytes,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(DomainError::with_win32(
                ErrorCode::IpcError,
                "ReadFile(pipe) failed",
                err,
            ));
        }
        if read_bytes == 0 || ch[0] == b'\n' {
            break;
        }
        out.push(ch[0]);
        if out.len() > 2 * 1024 * 1024 {
            return Err(DomainError::new(
                ErrorCode::IpcError,
                "IPC line exceeded 2MB",
            ));
        }
    }
    Ok(String::from_utf8_lossy(&out)
        .trim_end_matches('\r')
        .to_string())
}

pub fn client_roundtrip(pipe: &mut std::fs::File, req_json: &str) -> Result<String, DomainError> {
    writeln!(handle_writer(pipe), "{req_json}")
        .map_err(|e| DomainError::new(ErrorCode::IpcError, format!("pipe write failed: {e}")))?;
    let mut out = Vec::new();
    let mut b = [0u8; 1];
    loop {
        let n = pipe
            .read(&mut b)
            .map_err(|e| DomainError::new(ErrorCode::IpcError, format!("pipe read failed: {e}")))?;
        if n == 0 || b[0] == b'\n' {
            break;
        }
        out.push(b[0]);
    }
    Ok(String::from_utf8_lossy(&out)
        .trim_end_matches('\r')
        .to_string())
}

fn handle_writer(f: &mut std::fs::File) -> &mut std::fs::File {
    f
}
