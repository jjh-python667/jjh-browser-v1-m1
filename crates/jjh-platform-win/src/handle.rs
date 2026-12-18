use jjh_domain::{DomainError, ErrorCode};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetHandleInformation, GetLastError, SetHandleInformation, BOOL, HANDLE,
    HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, TRUE,
};

#[derive(Debug)]
pub struct OwnedHandle(HANDLE);

unsafe impl Send for OwnedHandle {}
unsafe impl Sync for OwnedHandle {}

impl OwnedHandle {
    pub fn from_raw(raw: HANDLE) -> Result<Self, DomainError> {
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            let err = unsafe { GetLastError() };
            return Err(DomainError::with_win32(
                ErrorCode::Win32Error,
                "null or invalid Win32 handle",
                err,
            ));
        }
        Ok(Self(raw))
    }

    pub fn as_raw(&self) -> HANDLE {
        self.0
    }

    pub fn set_inheritable(&self, inheritable: bool) -> Result<(), DomainError> {
        let flags = if inheritable { HANDLE_FLAG_INHERIT } else { 0 };
        let ok = unsafe { SetHandleInformation(self.0, HANDLE_FLAG_INHERIT, flags) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(DomainError::with_win32(
                ErrorCode::Win32Error,
                "SetHandleInformation failed",
                err,
            ));
        }
        Ok(())
    }

    pub fn is_inheritable(&self) -> Result<bool, DomainError> {
        let mut flags: u32 = 0;
        let ok = unsafe { GetHandleInformation(self.0, &mut flags) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(DomainError::with_win32(
                ErrorCode::Win32Error,
                "GetHandleInformation failed",
                err,
            ));
        }
        Ok((flags & HANDLE_FLAG_INHERIT) != 0)
    }

    pub fn into_raw(self) -> HANDLE {
        let h = self.0;
        std::mem::forget(self);
        h
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                let _: BOOL = CloseHandle(self.0);
            }
            self.0 = std::ptr::null_mut();
        }
    }
}

pub fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

pub fn to_wide_os(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(Some(0)).collect()
}

pub fn from_wide_nul(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

pub fn bool_ok(v: BOOL) -> bool {
    v == TRUE || v != 0
}
