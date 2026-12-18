use crate::handle::OwnedHandle;
use crate::process::open_process_limited;
use jjh_domain::{DomainError, ErrorCode, ProcessRole, SandboxTokenEvidence};
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::{GetLastError, LocalFree, ERROR_INSUFFICIENT_BUFFER, HANDLE};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TokenIntegrityLevel,
    TokenIsAppContainer, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
};
use windows_sys::Win32::System::Threading::OpenProcessToken;

struct LocalAllocString(*mut u16);

impl Drop for LocalAllocString {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = LocalFree(self.0.cast());
            }
            self.0 = null_mut();
        }
    }
}

pub fn integrity_label_from_rid(rid: u32) -> &'static str {
    if rid < 0x1000 {
        "Untrusted"
    } else if rid < 0x2000 {
        "Low"
    } else if rid < 0x3000 {
        "Medium"
    } else if rid < 0x4000 {
        "High"
    } else {
        "System"
    }
}

/// Collects real Windows TokenIntegrityLevel & TokenIsAppContainer evidence for a target process.
pub fn inspect_process_sandbox_token(
    pid: u32,
    role: ProcessRole,
    browser_version: &str,
    collected_at_epoch_ms: u64,
) -> Result<SandboxTokenEvidence, DomainError> {
    let proc_h = open_process_limited(pid, false)?;
    let mut tok_raw: HANDLE = null_mut();
    let ok_tok = unsafe { OpenProcessToken(proc_h.as_raw(), TOKEN_QUERY, &mut tok_raw) };
    if ok_tok == 0 {
        let err = unsafe { GetLastError() };
        return Err(DomainError::with_win32(
            ErrorCode::SandboxEvidenceMissing,
            format!("OpenProcessToken(pid={pid}) failed"),
            err,
        ));
    }
    let tok = OwnedHandle::from_raw(tok_raw)?;

    // 1. TokenIntegrityLevel
    let mut needed: u32 = 0;
    unsafe {
        GetTokenInformation(
            tok.as_raw(),
            TokenIntegrityLevel,
            null_mut(),
            0,
            &mut needed,
        );
    }
    let err0 = unsafe { GetLastError() };
    if needed == 0 || (err0 != ERROR_INSUFFICIENT_BUFFER && err0 != 0) {
        return Err(DomainError::with_win32(
            ErrorCode::SandboxEvidenceMissing,
            "GetTokenInformation(TokenIntegrityLevel) sizing failed",
            err0,
        ));
    }
    let mut buf = vec![0u8; needed as usize];
    let ok_il = unsafe {
        GetTokenInformation(
            tok.as_raw(),
            TokenIntegrityLevel,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    if ok_il == 0 {
        let err = unsafe { GetLastError() };
        return Err(DomainError::with_win32(
            ErrorCode::SandboxEvidenceMissing,
            "GetTokenInformation(TokenIntegrityLevel) failed",
            err,
        ));
    }
    let tml = unsafe { &*(buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()) };
    let sid = tml.Label.Sid;
    if sid.is_null() {
        return Err(DomainError::new(
            ErrorCode::SandboxEvidenceMissing,
            "TOKEN_MANDATORY_LABEL SID was null",
        ));
    }

    let mut sid_w: *mut u16 = null_mut();
    let ok_str = unsafe { ConvertSidToStringSidW(sid, &mut sid_w) };
    if ok_str == 0 || sid_w.is_null() {
        let err = unsafe { GetLastError() };
        return Err(DomainError::with_win32(
            ErrorCode::SandboxEvidenceMissing,
            "ConvertSidToStringSidW failed",
            err,
        ));
    }
    let _guard = LocalAllocString(sid_w);
    let mut len = 0usize;
    while unsafe { *sid_w.add(len) } != 0 {
        len += 1;
    }
    let integrity_sid = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(sid_w, len) });

    let count_ptr = unsafe { GetSidSubAuthorityCount(sid) };
    if count_ptr.is_null() || unsafe { *count_ptr } == 0 {
        return Err(DomainError::new(
            ErrorCode::SandboxEvidenceMissing,
            "empty SID sub-authorities",
        ));
    }
    let last_idx = (unsafe { *count_ptr } - 1) as u32;
    let rid_ptr = unsafe { GetSidSubAuthority(sid, last_idx) };
    let integrity_rid = unsafe { *rid_ptr };
    let integrity_label = integrity_label_from_rid(integrity_rid).to_string();

    // 2. TokenIsAppContainer
    let mut app_container: u32 = 0;
    let mut ac_len: u32 = 0;
    let ok_ac = unsafe {
        GetTokenInformation(
            tok.as_raw(),
            TokenIsAppContainer,
            (&raw mut app_container).cast(),
            std::mem::size_of::<u32>() as u32,
            &mut ac_len,
        )
    };
    let is_app_container = ok_ac != 0 && app_container != 0;
    let sandbox_verified = integrity_rid < 0x2000 || is_app_container;

    Ok(SandboxTokenEvidence {
        pid,
        role,
        integrity_sid,
        integrity_rid,
        integrity_label,
        is_app_container,
        browser_version: browser_version.to_string(),
        collected_at_epoch_ms,
        sandbox_verified,
    })
}
