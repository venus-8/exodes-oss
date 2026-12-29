//! Safe calls into native/jwt.c, and the JWT around the signature.
//!
//! The claims are those that GitHub asks of an App: issued a minute in the past, for a clock that
//! runs behind, and expiring nine minutes ahead, within the ten that are allowed.

use envelope::Secret;

unsafe extern "C" {
    fn exodes_jwt_check_key(pem: *const u8, len: usize) -> i32;
    fn exodes_jwt_sign(
        pem: *const u8,
        len: usize,
        data: *const u8,
        data_len: usize,
        signature: *mut u8,
        signature_len: *mut usize,
    ) -> i32;
}

const HEADER: &str = r#"{"alg":"RS256","typ":"JWT"}"#;
const ISSUED_BEFORE: u64 = 60;
const EXPIRES_AFTER: u64 = 540;
/// The signature of the longest key that native/jwt.c takes, 16384 bits.
const LONGEST_SIGNATURE: usize = 2048;

/// Why a key gives no JWT. Nothing of the key is part of it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KeyError {
    /// Not a PEM private key, or one with a password.
    Unreadable,
    NotRsa,
    /// An RSA key shorter than 2048 bits or longer than 16384.
    Size,
    /// The time is not one to sign for, or the cryptographic library failed.
    Failed,
}

/// Whether `sign_app_jwt` can use this key, asked when the key is imported.
pub fn check_app_key(private_key_pem: &[u8]) -> Result<(), KeyError> {
    // SAFETY: the function reads the slice within its length.
    verdict(unsafe { exodes_jwt_check_key(private_key_pem.as_ptr(), private_key_pem.len()) })
}

/// The JWT of the App `app_id` at the time `now_seconds`, seconds since 1970, signed with its
/// PEM private key (PKCS#1 or PKCS#8).
pub fn sign_app_jwt(private_key_pem: &[u8], app_id: u64, now_seconds: u64) -> Result<Secret, KeyError> {
    let issued = now_seconds.checked_sub(ISSUED_BEFORE).ok_or(KeyError::Failed)?;
    let expires = now_seconds.checked_add(EXPIRES_AFTER).ok_or(KeyError::Failed)?;
    let claims = format!(r#"{{"iat":{issued},"exp":{expires},"iss":"{app_id}"}}"#);
    let mut signed = vec![0; encoded_len(HEADER.len()) + 1 + encoded_len(claims.len())];
    let dot = encoded_len(HEADER.len());
    base64url(HEADER.as_bytes(), &mut signed[..dot]);
    signed[dot] = b'.';
    base64url(claims.as_bytes(), &mut signed[dot + 1..]);

    // What is signed can be guessed, so the signature alone is as good as the whole JWT: both go
    // into a `Secret` and nowhere else.
    let mut signature = Secret::zeroed(LONGEST_SIGNATURE);
    let mut length = LONGEST_SIGNATURE;
    // SAFETY: the key and the data are read within their lengths, and `length` is the room of
    // `signature`, which the function may write.
    verdict(unsafe {
        exodes_jwt_sign(
            private_key_pem.as_ptr(),
            private_key_pem.len(),
            signed.as_ptr(),
            signed.len(),
            signature.as_bytes_mut().as_mut_ptr(),
            &mut length,
        )
    })?;

    let mut jwt = Secret::zeroed(signed.len() + 1 + encoded_len(length));
    let (head, tail) = jwt.as_bytes_mut().split_at_mut(signed.len());
    head.copy_from_slice(&signed);
    tail[0] = b'.';
    base64url(&signature.as_bytes()[..length], &mut tail[1..]);
    Ok(jwt)
}

fn verdict(result: i32) -> Result<(), KeyError> {
    match result {
        0 => Ok(()),
        1 => Err(KeyError::Unreadable),
        2 => Err(KeyError::NotRsa),
        3 => Err(KeyError::Size),
        _ => Err(KeyError::Failed),
    }
}

/// The length of base64url without padding.
fn encoded_len(bytes: usize) -> usize {
    (bytes * 4).div_ceil(3)
}

/// Base64 of RFC 4648, section 5, without padding. `out` has `encoded_len` of the bytes.
fn base64url(bytes: &[u8], out: &mut [u8]) {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    for (chunk, encoded) in bytes.chunks(3).zip(out.chunks_mut(4)) {
        let mut group = [0u8; 3];
        group[..chunk.len()].copy_from_slice(chunk);
        let group = u32::from_be_bytes([0, group[0], group[1], group[2]]);
        // One byte gives two characters, two give three, three give four.
        for (at, character) in encoded.iter_mut().enumerate() {
            *character = ALPHABET[(group >> (18 - 6 * at)) as usize & 63];
        }
    }
}

#[cfg(test)]
mod tests;
