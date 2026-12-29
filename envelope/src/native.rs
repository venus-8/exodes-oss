//! Safe calls into native/envelope.c.

use std::ops::{Deref, DerefMut};
use std::ptr::NonNull;

use crate::{Error, DATA_KEY, TAG};

unsafe extern "C" {
    fn exodes_random(out: *mut u8, len: usize) -> i32;
    fn exodes_wipe(data: *mut u8, len: usize);
    fn exodes_secure_zalloc(len: usize) -> *mut u8;
    fn exodes_secure_clear_free(data: *mut u8, len: usize);
    fn exodes_sha256(data: *const u8, len: usize, out: *mut u8) -> i32;
    fn exodes_public_key(private_key: *const u8, public_key: *mut u8) -> i32;
    fn exodes_keygen(private_key: *mut u8, public_key: *mut u8) -> i32;
    fn exodes_wrap(
        public_key: *const u8,
        info: *const u8,
        info_len: usize,
        aad: *const u8,
        aad_len: usize,
        data_key: *const u8,
        encapsulated: *mut u8,
        encrypted: *mut u8,
    ) -> i32;
    fn exodes_unwrap(
        private_key: *const u8,
        encapsulated: *const u8,
        info: *const u8,
        info_len: usize,
        aad: *const u8,
        aad_len: usize,
        encrypted: *const u8,
        data_key: *mut u8,
    ) -> i32;
    fn exodes_seal_body(
        key: *const u8,
        nonce: *const u8,
        aad: *const u8,
        aad_len: i32,
        plain: *const u8,
        len: i32,
        out: *mut u8,
    ) -> i32;
    fn exodes_open_body(
        key: *const u8,
        nonce: *const u8,
        aad: *const u8,
        aad_len: i32,
        input: *const u8,
        len: i32,
        out: *mut u8,
    ) -> i32;
}

/// Secret bytes, wiped when dropped. The length never changes, so no copy is left by a reallocation.
/// Neither `Clone` nor `Debug`: a copy and a log line are both leaks.
pub struct Secret(Bytes);

enum Bytes {
    Heap(Box<[u8]>),
    /// The start and length of one allocation in OpenSSL's secure heap, owned by this value.
    Secure(NonNull<u8>, usize),
}

// SAFETY: the pointer is the only one to its allocation, which belongs to no thread.
unsafe impl Send for Bytes {}
// SAFETY: shared access only reads.
unsafe impl Sync for Bytes {}

impl Deref for Bytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Bytes::Heap(bytes) => bytes,
            // SAFETY: the allocation has this length, was zeroed and lives as long as `self`.
            Bytes::Secure(start, len) => unsafe { std::slice::from_raw_parts(start.as_ptr(), *len) },
        }
    }
}

impl DerefMut for Bytes {
    fn deref_mut(&mut self) -> &mut [u8] {
        match self {
            Bytes::Heap(bytes) => bytes,
            // SAFETY: as in `deref`, and `self` is borrowed exclusively.
            Bytes::Secure(start, len) => unsafe { std::slice::from_raw_parts_mut(start.as_ptr(), *len) },
        }
    }
}

impl Secret {
    pub fn zeroed(len: usize) -> Self {
        Self(Bytes::Heap(vec![0u8; len].into_boxed_slice()))
    }

    /// Zeros in OpenSSL's secure heap, for keys: locked in memory and left out of core dumps. Fails
    /// when that heap is full or was never set up, and never falls back to ordinary memory.
    pub fn locked(len: usize) -> Result<Self, Error> {
        // SAFETY: the function takes a length only.
        let start = NonNull::new(unsafe { exodes_secure_zalloc(len) }).ok_or(Error::Internal)?;
        Ok(Self(Bytes::Secure(start, len)))
    }

    /// The caller wipes `bytes` itself.
    pub fn copy_of(bytes: &[u8]) -> Self {
        let mut secret = Self::zeroed(bytes.len());
        secret.0.copy_from_slice(bytes);
        secret
    }

    pub fn random(len: usize) -> Result<Self, Error> {
        let mut secret = Self::zeroed(len);
        random(&mut secret.0)?;
        Ok(secret)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn as_bytes_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        match &mut self.0 {
            // SAFETY: the pointer and the length are those of one live, writable slice.
            Bytes::Heap(bytes) => unsafe { exodes_wipe(bytes.as_mut_ptr(), bytes.len()) },
            // SAFETY: the allocation of this value, freed once; the function wipes it first.
            Bytes::Secure(start, len) => unsafe { exodes_secure_clear_free(start.as_ptr(), *len) },
        }
    }
}

fn internal(status: i32) -> Result<(), Error> {
    if status == 1 { Ok(()) } else { Err(Error::Internal) }
}

pub fn random(out: &mut [u8]) -> Result<(), Error> {
    // SAFETY: the pointer and the length are those of one live, writable slice.
    internal(unsafe { exodes_random(out.as_mut_ptr(), out.len()) })
}

pub fn sha256(data: &[u8]) -> Result<[u8; 32], Error> {
    let mut out = [0u8; 32];
    // SAFETY: `data` is read within its length; the function writes 32 bytes to `out`.
    internal(unsafe { exodes_sha256(data.as_ptr(), data.len(), out.as_mut_ptr()) })?;
    Ok(out)
}

pub fn keygen() -> Result<(Secret, [u8; 32]), Error> {
    let mut private = Secret::zeroed(32);
    let mut public = [0u8; 32];
    // SAFETY: the function writes 32 bytes to each, and each is 32 bytes long.
    internal(unsafe { exodes_keygen(private.0.as_mut_ptr(), public.as_mut_ptr()) })?;
    Ok((private, public))
}

/// `private` is 32 bytes long: `PrivateKey::from_secret` checks it.
pub fn public_key(private: &Secret) -> Result<[u8; 32], Error> {
    assert_eq!(private.0.len(), 32);
    let mut public = [0u8; 32];
    // SAFETY: the function reads 32 bytes of `private`, asserted above, and writes 32 to `public`.
    internal(unsafe { exodes_public_key(private.0.as_ptr(), public.as_mut_ptr()) })?;
    Ok(public)
}

pub fn wrap(
    public: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    data_key: &Secret,
) -> Result<([u8; 32], [u8; DATA_KEY + TAG]), Error> {
    assert_eq!(data_key.0.len(), DATA_KEY);
    let mut encapsulated = [0u8; 32];
    let mut encrypted = [0u8; DATA_KEY + TAG];
    // SAFETY: every fixed length of the function is the length of the array or the assertion above;
    // `info` and `aad` are read within their lengths.
    internal(unsafe {
        exodes_wrap(
            public.as_ptr(),
            info.as_ptr(),
            info.len(),
            aad.as_ptr(),
            aad.len(),
            data_key.0.as_ptr(),
            encapsulated.as_mut_ptr(),
            encrypted.as_mut_ptr(),
        )
    })?;
    Ok((encapsulated, encrypted))
}

pub fn unwrap(
    private: &Secret,
    encapsulated: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    encrypted: &[u8; DATA_KEY + TAG],
) -> Result<Secret, Error> {
    assert_eq!(private.0.len(), 32);
    let mut data_key = Secret::zeroed(DATA_KEY);
    // SAFETY: as in `wrap`; the function writes DATA_KEY bytes to `data_key`.
    let status = unsafe {
        exodes_unwrap(
            private.0.as_ptr(),
            encapsulated.as_ptr(),
            info.as_ptr(),
            info.len(),
            aad.as_ptr(),
            aad.len(),
            encrypted.as_ptr(),
            data_key.0.as_mut_ptr(),
        )
    };
    if status == 1 { Ok(data_key) } else { Err(Error::Rejected) }
}

pub fn seal_body(key: &Secret, nonce: &[u8; 12], aad: &[u8], value: &[u8]) -> Result<Vec<u8>, Error> {
    assert_eq!(key.0.len(), DATA_KEY);
    let aad_len = i32::try_from(aad.len()).map_err(|_| Error::TooLarge)?;
    let len = i32::try_from(value.len()).map_err(|_| Error::TooLarge)?;
    let mut out = vec![0u8; value.len() + TAG];
    // SAFETY: `out` has room for the ciphertext and the tag; the inputs are read within their lengths.
    internal(unsafe {
        exodes_seal_body(key.0.as_ptr(), nonce.as_ptr(), aad.as_ptr(), aad_len, value.as_ptr(), len, out.as_mut_ptr())
    })?;
    Ok(out)
}

pub fn open_body(key: &Secret, nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> Result<Secret, Error> {
    assert_eq!(key.0.len(), DATA_KEY);
    let plain = ciphertext.len().checked_sub(TAG).ok_or(Error::Malformed)?;
    let aad_len = i32::try_from(aad.len()).map_err(|_| Error::TooLarge)?;
    let len = i32::try_from(plain).map_err(|_| Error::TooLarge)?;
    let mut out = Secret::zeroed(plain);
    // SAFETY: the function reads `len` + TAG bytes, all of `ciphertext`, and writes `len` to `out`.
    let status = unsafe {
        exodes_open_body(key.0.as_ptr(), nonce.as_ptr(), aad.as_ptr(), aad_len, ciphertext.as_ptr(), len, out.0.as_mut_ptr())
    };
    if status == 1 { Ok(out) } else { Err(Error::Rejected) }
}
