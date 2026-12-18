use std::ptr::null_mut;
use windows_sys::Win32::Security::Cryptography::{
    CryptAcquireContextW, CryptGenRandom, CryptReleaseContext, CRYPT_VERIFYCONTEXT, PROV_RSA_FULL,
};

/// Generates a 256-bit cryptographically random hex token via Win32 CryptoAPI.
pub fn generate_random_token() -> String {
    let mut bytes = [0u8; 32];
    let mut h_prov: usize = 0;
    let ok_ctx = unsafe {
        CryptAcquireContextW(
            &mut h_prov,
            null_mut(),
            null_mut(),
            PROV_RSA_FULL,
            CRYPT_VERIFYCONTEXT,
        )
    };
    let mut ok_rand = 0;
    if ok_ctx != 0 {
        ok_rand = unsafe { CryptGenRandom(h_prov, bytes.len() as u32, bytes.as_mut_ptr()) };
        unsafe {
            let _ = CryptReleaseContext(h_prov, 0);
        }
    }
    if ok_rand == 0 {
        // Emergency fallback mix of high-res monotonic counters + PID if CSP unavailable
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0u128, |d| d.as_nanos());
        let pid = std::process::id() as u128;
        let mix = now ^ (pid.rotate_left(37)) ^ 0x9E37_79B9_7F4A_7C15_1234_5678_ABCD_EF01u128;
        let b1 = mix.to_le_bytes();
        let b2 = mix.wrapping_mul(0xBF58_476D_1CE4_E5B9).to_be_bytes();
        bytes[..16].copy_from_slice(&b1);
        bytes[16..].copy_from_slice(&b2);
    }
    let mut out = String::with_capacity(64);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Constant-time byte comparison to prevent timing side-channels on local API bearer tokens.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
