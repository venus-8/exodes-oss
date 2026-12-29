use std::ffi::{CString, c_char, c_int};
use std::ptr::null;

use super::*;

unsafe extern "C" {
    fn exodes_test_key(
        bits: c_int,
        traditional: c_int,
        password: *const c_char,
        private_out: *mut u8,
        private_room: usize,
        public_out: *mut u8,
        public_room: usize,
        public_len: *mut c_int,
    ) -> c_int;
    fn exodes_test_verify(
        public_pem: *const u8,
        public_len: usize,
        data: *const u8,
        data_len: usize,
        signature: *const u8,
        signature_len: usize,
    ) -> c_int;
    fn exodes_test_error_put();
    fn exodes_test_error_alone() -> c_int;
}

const EC: c_int = 0;
const PKCS8: c_int = 0;
const PKCS1: c_int = 1;
const NOW: u64 = 1_800_000_000;

struct Pair {
    private: Vec<u8>,
    public: Vec<u8>,
}

fn key(bits: c_int, form: c_int, password: Option<&str>) -> Pair {
    let password = password.map(|password| CString::new(password).unwrap());
    let mut private = vec![0u8; 8192];
    let mut public = vec![0u8; 2048];
    let mut public_len: c_int = 0;
    // SAFETY: the password is null or NUL-terminated, and each buffer is given with its length.
    let length = unsafe {
        exodes_test_key(
            bits,
            form,
            password.as_ref().map_or(null(), |password| password.as_ptr()),
            private.as_mut_ptr(),
            private.len(),
            public.as_mut_ptr(),
            public.len(),
            &mut public_len,
        )
    };
    assert!(length > 0, "cannot make a test key");
    private.truncate(length as usize);
    public.truncate(public_len as usize);
    Pair { private, public }
}

fn verifies(pair: &Pair, data: &[u8], signature: &[u8]) -> bool {
    // SAFETY: the three are read within their lengths.
    unsafe {
        exodes_test_verify(
            pair.public.as_ptr(),
            pair.public.len(),
            data.as_ptr(),
            data.len(),
            signature.as_ptr(),
            signature.len(),
        ) == 1
    }
}

fn decoded(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut bits, mut count) = (0u32, 0);
    for byte in text.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            other => panic!("not a character of base64url: {other}"),
        };
        bits = (bits << 6) | u32::from(value);
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    out
}

#[test]
fn the_jwt_has_the_claims_and_a_signature_of_the_key() {
    for (bits, form, start) in [
        (2048, PKCS1, "-----BEGIN RSA PRIVATE KEY-----"),
        (2048, PKCS8, "-----BEGIN PRIVATE KEY-----"),
        (3072, PKCS8, "-----BEGIN PRIVATE KEY-----"),
    ] {
        let pair = key(bits, form, None);
        assert!(pair.private.starts_with(start.as_bytes()), "{start}");
        assert_eq!(check_app_key(&pair.private), Ok(()));
        let jwt = sign_app_jwt(&pair.private, 123456, NOW).ok().unwrap();
        let text = std::str::from_utf8(jwt.as_bytes()).unwrap();
        let parts: Vec<&str> = text.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(decoded(parts[0]), br#"{"alg":"RS256","typ":"JWT"}"#.to_vec());
        assert_eq!(
            decoded(parts[1]),
            br#"{"iat":1799999940,"exp":1800000540,"iss":"123456"}"#.to_vec()
        );
        let signed = &text[..parts[0].len() + 1 + parts[1].len()];
        let signature = decoded(parts[2]);
        assert_eq!(signature.len(), bits as usize / 8);
        assert!(verifies(&pair, signed.as_bytes(), &signature));
        assert!(!verifies(&pair, parts[0].as_bytes(), &signature));
    }
}

#[test]
fn base64url_has_no_padding() {
    for (bytes, text) in [
        (&b""[..], ""),
        (b"f", "Zg"),
        (b"fo", "Zm8"),
        (b"foo", "Zm9v"),
        (b"foob", "Zm9vYg"),
        (&[0xfb, 0xef, 0xff], "--__"),
    ] {
        let mut out = vec![0; encoded_len(bytes.len())];
        base64url(bytes, &mut out);
        assert_eq!(out, text.as_bytes().to_vec());
    }
}

#[test]
fn keys_that_cannot_sign_are_told_apart() {
    let good = key(2048, PKCS8, None);
    let cut = good.private[..good.private.len() / 2].to_vec();
    for (name, pem, error) in [
        ("an EC key", key(EC, PKCS8, None).private, KeyError::NotRsa),
        ("1024 bits", key(1024, PKCS8, None).private, KeyError::Size),
        ("1024 bits, PKCS#1", key(1024, PKCS1, None).private, KeyError::Size),
        ("a password, PKCS#8", key(2048, PKCS8, Some("secret")).private, KeyError::Unreadable),
        ("a password, PKCS#1", key(2048, PKCS1, Some("secret")).private, KeyError::Unreadable),
        ("a public key", good.public.clone(), KeyError::Unreadable),
        ("half a key", cut, KeyError::Unreadable),
        ("garbage", b"not a key".to_vec(), KeyError::Unreadable),
        ("nothing", Vec::new(), KeyError::Unreadable),
    ] {
        assert_eq!(check_app_key(&pem), Err(error), "{name}");
        assert_eq!(sign_app_jwt(&pem, 1, NOW).err(), Some(error), "{name}");
    }
}

#[test]
fn a_time_before_the_claims_can_start_is_refused() {
    let pair = key(2048, PKCS8, None);
    assert_eq!(sign_app_jwt(&pair.private, 1, 59).err(), Some(KeyError::Failed));
    assert_eq!(sign_app_jwt(&pair.private, 1, u64::MAX).err(), Some(KeyError::Failed));
}

#[test]
fn the_callers_error_queue_is_left_as_it_was() {
    let good = key(2048, PKCS8, None);
    for pem in [good.private, b"not a key".to_vec(), key(EC, PKCS8, None).private] {
        // SAFETY: the two calls take nothing and touch the queue of this thread only.
        unsafe { exodes_test_error_put() };
        let _ = check_app_key(&pem);
        let _ = sign_app_jwt(&pem, 1, NOW);
        // SAFETY: as above.
        assert_eq!(unsafe { exodes_test_error_alone() }, 1);
    }
}
