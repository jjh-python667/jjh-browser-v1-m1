use crate::handle::{to_wide_os, OwnedHandle};
use jjh_domain::{DomainError, ErrorCode, ProfileLockStatus};
use std::path::{Path, PathBuf};
use windows_sys::Win32::Foundation::{GetLastError, ERROR_SHARING_VIOLATION, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_GENERIC_WRITE, OPEN_ALWAYS,
};

#[derive(Debug)]
pub struct ExclusiveProfileLock {
    _handle: OwnedHandle,
    path: PathBuf,
}

impl ExclusiveProfileLock {
    pub fn acquire(user_data_dir: &Path) -> Result<Self, DomainError> {
        Self::acquire_named(user_data_dir, "jjh.profile.lock")
    }

    pub fn acquire_named(dir: &Path, file_name: &str) -> Result<Self, DomainError> {
        if let Err(e) = std::fs::create_dir_all(dir) {
            return Err(DomainError::new(
                ErrorCode::ProfileLocked,
                format!("failed to create lock dir {}: {e}", dir.display()),
            ));
        }
        let lock_path = dir.join(file_name);
        let w = to_wide_os(lock_path.as_os_str());
        // dwShareMode = 0 => strict exclusive Windows lock
        let raw = unsafe {
            CreateFileW(
                w.as_ptr(),
                FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE || raw.is_null() {
            let err = unsafe { GetLastError() };
            let code = if err == ERROR_SHARING_VIOLATION {
                ErrorCode::ProfileLocked
            } else {
                ErrorCode::Win32Error
            };
            return Err(DomainError::with_win32(
                code,
                format!("CreateFileW exclusive lock failed: {}", lock_path.display()),
                err,
            ));
        }
        let handle = OwnedHandle::from_raw(raw)?;
        let _ = handle.set_inheritable(false);
        Ok(Self {
            _handle: handle,
            path: lock_path,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Probes whether jjh.profile.lock is held and inspects Chromium native lock files without conflating them.
pub fn inspect_profile_locks(user_data_dir: &Path) -> ProfileLockStatus {
    let jjh_lock = user_data_dir.join("jjh.profile.lock");
    let jjh_lock_held = match ExclusiveProfileLock::acquire(user_data_dir) {
        Ok(guard) => {
            drop(guard);
            false
        }
        Err(_) => true,
    };

    let candidates = [
        "lockfile",
        "parent.lock",
        "SingletonLock",
        "SingletonCookie",
        "SingletonSocket",
        "DevToolsActivePort",
        "Default\\LOCK",
    ];
    let mut native_files = Vec::new();
    let mut native_active_lock = false;

    for rel in candidates {
        let p = user_data_dir.join(rel);
        if p.exists() {
            native_files.push(rel.to_string());
            if rel == "lockfile" || rel == "Default\\LOCK" || rel == "parent.lock" {
                let w = to_wide_os(p.as_os_str());
                let raw = unsafe {
                    CreateFileW(
                        w.as_ptr(),
                        FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                        0,
                        std::ptr::null(),
                        OPEN_ALWAYS,
                        FILE_ATTRIBUTE_NORMAL,
                        std::ptr::null_mut(),
                    )
                };
                if raw == INVALID_HANDLE_VALUE || raw.is_null() {
                    if unsafe { GetLastError() } == ERROR_SHARING_VIOLATION {
                        native_active_lock = true;
                    }
                } else {
                    let _ = OwnedHandle::from_raw(raw);
                }
            }
        }
    }

    ProfileLockStatus {
        jjh_lock_path: jjh_lock.to_string_lossy().into_owned(),
        jjh_lock_held,
        chromium_native_lock_files: native_files,
        chromium_native_active_lock: native_active_lock,
    }
}

/// Waits up to `timeout_ms` for Chromium native lock files (lockfile / Default\LOCK)
/// to be released after Daemon forced-kill or WM_CLOSE exit before re-launching same Profile.
pub fn wait_native_profile_locks_released(
    user_data_dir: &Path,
    timeout_ms: u64,
) -> Result<(), DomainError> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
    loop {
        let status = inspect_profile_locks(user_data_dir);
        if !status.chromium_native_active_lock {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(DomainError::new(
                ErrorCode::ProfileLocked,
                format!(
                    "Chromium native lock still held after {timeout_ms}ms under {}",
                    user_data_dir.display()
                ),
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
}

/// Opens non-inheritable NUL read/write handles for STARTUPINFOEXW stdio whitelist verification.
pub fn open_nul_stdio_handles() -> Result<(OwnedHandle, OwnedHandle), DomainError> {
    let nul_w = to_wide_os(std::ffi::OsStr::new("NUL"));
    let r = OwnedHandle::from_raw(unsafe {
        CreateFileW(
            nul_w.as_ptr(),
            FILE_GENERIC_READ,
            3,
            std::ptr::null(),
            OPEN_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    })?;
    let w = OwnedHandle::from_raw(unsafe {
        CreateFileW(
            nul_w.as_ptr(),
            FILE_GENERIC_WRITE,
            3,
            std::ptr::null(),
            OPEN_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    })?;
    Ok((r, w))
}
