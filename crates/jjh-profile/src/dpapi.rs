use jjh_domain::{DomainError, ErrorCode};
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{
    CryptAcquireContextW, CryptGenRandom, CryptProtectData, CryptReleaseContext,
    CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB, CRYPT_VERIFYCONTEXT,
    PROV_RSA_FULL,
};

const DPAPI_PREFIX: &str = "dpapi_hex_v1:";

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn hex_decode(s: &str) -> Result<Vec<u8>, DomainError> {
    if !s.len().is_multiple_of(2) {
        return Err(DomainError::new(
            ErrorCode::StorageError,
            "invalid hex length in sealed secret",
        ));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let byte = u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| {
            DomainError::new(ErrorCode::StorageError, format!("invalid hex byte: {e}"))
        })?;
        out.push(byte);
    }
    Ok(out)
}

pub fn dpapi_seal_bytes(bytes: &[u8]) -> Result<Vec<u8>, DomainError> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: bytes.len() as u32,
        pbData: bytes.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    let ok = unsafe {
        CryptProtectData(
            &input,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 || output.pbData.is_null() {
        return Err(DomainError::new(
            ErrorCode::StorageError,
            "Win32 CryptProtectData failed sealing bytes",
        ));
    }
    let slice =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }.to_vec();
    unsafe {
        let _ = LocalFree(output.pbData.cast());
    }
    Ok(slice)
}

pub fn generate_csprng_bytes(len: usize) -> Result<Vec<u8>, DomainError> {
    let mut buf = vec![0u8; len];
    let mut prov: usize = 0;
    let ok_ctx = unsafe {
        CryptAcquireContextW(
            &mut prov,
            null_mut(),
            null_mut(),
            PROV_RSA_FULL,
            CRYPT_VERIFYCONTEXT,
        )
    };
    if ok_ctx == 0 {
        return Err(DomainError::new(
            ErrorCode::Win32Error,
            "CryptAcquireContextW failed",
        ));
    }
    let ok_rand = unsafe { CryptGenRandom(prov, len as u32, buf.as_mut_ptr()) };
    unsafe {
        let _ = CryptReleaseContext(prov, 0);
    }
    if ok_rand == 0 {
        return Err(DomainError::new(
            ErrorCode::Win32Error,
            "CryptGenRandom failed",
        ));
    }
    Ok(buf)
}

/// Encrypts a sensitive string (such as upstream proxy password) using current Windows user DPAPI.
pub fn dpapi_seal_secret(plain: &str) -> Result<String, DomainError> {
    let slice = dpapi_seal_bytes(plain.as_bytes())?;
    Ok(format!("{DPAPI_PREFIX}{}", hex_encode(&slice)))
}

pub fn dpapi_unseal_bytes(cipher: &[u8]) -> Result<Vec<u8>, DomainError> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: cipher.len() as u32,
        pbData: cipher.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 || output.pbData.is_null() {
        return Err(DomainError::new(
            ErrorCode::StorageError,
            "Win32 CryptUnprotectData failed unsealing blob",
        ));
    }
    let plain =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }.to_vec();
    unsafe {
        let _ = LocalFree(output.pbData.cast());
    }
    Ok(plain)
}

pub fn dpapi_unseal_secret(stored: &str) -> Result<String, DomainError> {
    if let Some(hex_part) = stored.strip_prefix(DPAPI_PREFIX) {
        let raw = hex_decode(hex_part)?;
        let plain = dpapi_unseal_bytes(&raw)?;
        String::from_utf8(plain)
            .map_err(|e| DomainError::new(ErrorCode::StorageError, format!("non-utf8 secret: {e}")))
    } else {
        Ok(stored.to_string())
    }
}
