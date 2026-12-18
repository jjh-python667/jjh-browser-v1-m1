use crate::handle::to_wide_os;
use jjh_domain::{DomainError, ErrorCode};
use std::mem::{size_of, zeroed};
use std::path::Path;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HWND};
use windows_sys::Win32::Security::Cryptography::{
    CertCloseStore, CertFindCertificateInStore, CertFreeCertificateContext, CertGetNameStringW,
    CryptMsgClose, CryptMsgGetParam, CryptQueryObject, CERT_CONTEXT, CERT_FIND_SUBJECT_CERT,
    CERT_INFO, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
    CERT_QUERY_FORMAT_FLAG_BINARY, CERT_QUERY_OBJECT_FILE, CMSG_SIGNER_INFO,
    CMSG_SIGNER_INFO_PARAM, HCERTSTORE, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
};
use windows_sys::Win32::Security::WinTrust::{
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
    WINTRUST_FILE_INFO, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW, VS_FIXEDFILEINFO,
};

#[derive(Debug, Clone)]
pub struct BinaryTrustInfo {
    pub file_version: String,
    pub product_name: String,
    pub company_name: String,
    pub signature_valid: bool,
    pub signer_subject: Option<String>,
    pub win_verify_trust_status: i32,
}

struct CertStoreGuard(HCERTSTORE);
impl Drop for CertStoreGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = CertCloseStore(self.0, 0);
            }
        }
    }
}

struct CryptMsgGuard(*mut core::ffi::c_void);
impl Drop for CryptMsgGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = CryptMsgClose(self.0);
            }
        }
    }
}

struct CertCtxGuard(*const CERT_CONTEXT);
impl Drop for CertCtxGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = CertFreeCertificateContext(self.0);
            }
        }
    }
}

fn extract_authenticode_signer(path_w: &[u16]) -> Option<String> {
    let mut enc: u32 = 0;
    let mut content: u32 = 0;
    let mut fmt: u32 = 0;
    let mut store: HCERTSTORE = std::ptr::null_mut();
    let mut msg: *mut core::ffi::c_void = std::ptr::null_mut();

    let ok = unsafe {
        CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            path_w.as_ptr().cast(),
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            &mut enc,
            &mut content,
            &mut fmt,
            &mut store,
            &mut msg,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || store.is_null() || msg.is_null() {
        return None;
    }
    let _store_guard = CertStoreGuard(store);
    let _msg_guard = CryptMsgGuard(msg);

    let mut signer_len: u32 = 0;
    let ok1 = unsafe {
        CryptMsgGetParam(
            msg,
            CMSG_SIGNER_INFO_PARAM,
            0,
            std::ptr::null_mut(),
            &mut signer_len,
        )
    };
    if ok1 == 0 || signer_len < size_of::<CMSG_SIGNER_INFO>() as u32 {
        return None;
    }
    let mut buf = vec![0u8; signer_len as usize];
    let ok2 = unsafe {
        CryptMsgGetParam(
            msg,
            CMSG_SIGNER_INFO_PARAM,
            0,
            buf.as_mut_ptr().cast(),
            &mut signer_len,
        )
    };
    if ok2 == 0 {
        return None;
    }
    let signer = unsafe { &*(buf.as_ptr().cast::<CMSG_SIGNER_INFO>()) };
    let mut cert_info: CERT_INFO = unsafe { zeroed() };
    cert_info.Issuer = signer.Issuer;
    cert_info.SerialNumber = signer.SerialNumber;

    let cert_ctx = unsafe {
        CertFindCertificateInStore(
            store,
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            0,
            CERT_FIND_SUBJECT_CERT,
            (&raw const cert_info).cast(),
            std::ptr::null(),
        )
    };
    if cert_ctx.is_null() {
        return None;
    }
    let _cert_guard = CertCtxGuard(cert_ctx);

    let name_chars = unsafe {
        CertGetNameStringW(
            cert_ctx,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            std::ptr::null(),
            std::ptr::null_mut(),
            0,
        )
    };
    if name_chars <= 1 {
        return None;
    }
    let mut name_buf = vec![0u16; name_chars as usize];
    let written = unsafe {
        CertGetNameStringW(
            cert_ctx,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            std::ptr::null(),
            name_buf.as_mut_ptr(),
            name_chars,
        )
    };
    if written <= 1 {
        return None;
    }
    let end = name_buf
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(name_buf.len());
    Some(String::from_utf16_lossy(&name_buf[..end]))
}

fn query_version_string(block: &[u8], lang: u16, cp: u16, key: &str) -> Option<String> {
    let sub = format!("\\StringFileInfo\\{lang:04x}{cp:04x}\\{key}");
    let sub_w: Vec<u16> = sub.encode_utf16().chain(Some(0)).collect();
    let mut ptr: *mut core::ffi::c_void = std::ptr::null_mut();
    let mut len: u32 = 0;
    let ok = unsafe { VerQueryValueW(block.as_ptr().cast(), sub_w.as_ptr(), &mut ptr, &mut len) };
    if ok != 0 && !ptr.is_null() && len > 0 {
        let slice = unsafe { std::slice::from_raw_parts(ptr.cast::<u16>(), len as usize) };
        let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        return Some(String::from_utf16_lossy(&slice[..end]));
    }
    None
}

pub fn inspect_binary_version_and_trust(path: &Path) -> Result<BinaryTrustInfo, DomainError> {
    let path_w = to_wide_os(path.as_os_str());
    let mut handle: u32 = 0;
    let sz = unsafe { GetFileVersionInfoSizeW(path_w.as_ptr(), &mut handle) };
    let mut file_version = String::from("0.0.0.0");
    let mut product_name = String::new();
    let mut company_name = String::new();

    if sz > 0 {
        let mut block = vec![0u8; sz as usize];
        let ok = unsafe { GetFileVersionInfoW(path_w.as_ptr(), 0, sz, block.as_mut_ptr().cast()) };
        if ok != 0 {
            let root_w: Vec<u16> = "\\\0".encode_utf16().collect();
            let mut ffi_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
            let mut ffi_len: u32 = 0;
            if unsafe {
                VerQueryValueW(
                    block.as_ptr().cast(),
                    root_w.as_ptr(),
                    &mut ffi_ptr,
                    &mut ffi_len,
                )
            } != 0
                && !ffi_ptr.is_null()
                && (ffi_len as usize) >= size_of::<VS_FIXEDFILEINFO>()
            {
                let ffi = unsafe { &*(ffi_ptr.cast::<VS_FIXEDFILEINFO>()) };
                let ms = ffi.dwFileVersionMS;
                let ls = ffi.dwFileVersionLS;
                file_version = format!(
                    "{}.{}.{}.{}",
                    (ms >> 16) & 0xffff,
                    ms & 0xffff,
                    (ls >> 16) & 0xffff,
                    ls & 0xffff
                );
            }

            let trans_w: Vec<u16> = "\\VarFileInfo\\Translation\0".encode_utf16().collect();
            let mut tr_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
            let mut tr_len: u32 = 0;
            let mut lang_cp = (0x0409u16, 0x04b0u16);
            if unsafe {
                VerQueryValueW(
                    block.as_ptr().cast(),
                    trans_w.as_ptr(),
                    &mut tr_ptr,
                    &mut tr_len,
                )
            } != 0
                && !tr_ptr.is_null()
                && tr_len >= 4
            {
                let pair = unsafe { std::slice::from_raw_parts(tr_ptr.cast::<u16>(), 2) };
                lang_cp = (pair[0], pair[1]);
            }
            product_name = query_version_string(&block, lang_cp.0, lang_cp.1, "ProductName")
                .or_else(|| query_version_string(&block, 0x0409, 0x04b0, "ProductName"))
                .unwrap_or_default();
            company_name = query_version_string(&block, lang_cp.0, lang_cp.1, "CompanyName")
                .or_else(|| query_version_string(&block, 0x0409, 0x04b0, "CompanyName"))
                .unwrap_or_default();
        }
    }

    let mut file_info: WINTRUST_FILE_INFO = unsafe { zeroed() };
    file_info.cbStruct = size_of::<WINTRUST_FILE_INFO>() as u32;
    file_info.pcwszFilePath = path_w.as_ptr();

    let mut trust_data: WINTRUST_DATA = unsafe { zeroed() };
    trust_data.cbStruct = size_of::<WINTRUST_DATA>() as u32;
    trust_data.dwUIChoice = WTD_UI_NONE;
    trust_data.fdwRevocationChecks = WTD_REVOKE_NONE;
    trust_data.dwUnionChoice = WTD_CHOICE_FILE;
    trust_data.Anonymous = WINTRUST_DATA_0 {
        pFile: &mut file_info,
    };
    trust_data.dwStateAction = WTD_STATEACTION_VERIFY;

    let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let verify_rc =
        unsafe { WinVerifyTrust((-1isize) as HWND, &mut action, (&raw mut trust_data).cast()) };
    trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        let _ = WinVerifyTrust((-1isize) as HWND, &mut action, (&raw mut trust_data).cast());
    }

    if file_version == "0.0.0.0" && !path.exists() {
        return Err(DomainError::new(
            ErrorCode::BrowserNotInstalled,
            format!("binary missing: {}", path.display()),
        ));
    }

    let signature_valid = verify_rc == ERROR_SUCCESS as i32;
    let signer_subject = if signature_valid {
        extract_authenticode_signer(&path_w)
    } else {
        None
    };

    Ok(BinaryTrustInfo {
        file_version,
        product_name,
        company_name,
        signature_valid,
        signer_subject,
        win_verify_trust_status: verify_rc,
    })
}
