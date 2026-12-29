//! Key shares: their text form, splitting a key into them and rebuilding it.
//!
//! The text is `exo_s_` and lower-case hex of the version byte, the `x` byte and the value. It has
//! no checksum on purpose: nothing may tell which share of a set was wrong.
//!
//! A value is one point of the key, so digits are converted without branches or table lookups.

use envelope::Secret;

use crate::Error;

const PREFIX: &[u8] = b"exo_s_";
const VERSION: u8 = 1;
pub(crate) const KEY_LEN: usize = 32;
/// Version, `x`, value.
const BODY_LEN: usize = 2 + KEY_LEN;
pub(crate) const TEXT_LEN: usize = PREFIX.len() + 2 * BODY_LEN;

pub(crate) struct Share {
    pub x: u8,
    pub value: Secret,
}

impl Share {
    /// The same `x` and the same value. The values are compared in full.
    pub fn same(&self, other: &Share) -> bool {
        let mut difference = self.x ^ other.x;
        for (a, b) in self.value.as_bytes().iter().zip(other.value.as_bytes()) {
            difference |= a ^ b;
        }
        difference == 0
    }
}

fn digit(nibble: u8) -> u8 {
    b'0' + nibble + (nibble > 9) as u8 * (b'a' - b'0' - 10)
}

/// The value of a lower-case hex digit, and 1 if it is none.
fn nibble(character: u8) -> (u8, u8) {
    let decimal = character.wrapping_sub(b'0');
    let letter = character.wrapping_sub(b'a');
    let is_decimal = (decimal < 10) as u8;
    let is_letter = (letter < 6) as u8;
    let value = decimal.wrapping_mul(is_decimal) | letter.wrapping_add(10).wrapping_mul(is_letter);
    (value, 1 ^ (is_decimal | is_letter))
}

pub(crate) fn encode(x: u8, value: &[u8]) -> Result<Secret, Error> {
    assert_eq!(value.len(), KEY_LEN);
    let mut text = Secret::locked(TEXT_LEN)?;
    let (prefix, digits) = text.as_bytes_mut().split_at_mut(PREFIX.len());
    prefix.copy_from_slice(PREFIX);
    let head = [VERSION, x];
    for (pair, &byte) in digits.chunks_exact_mut(2).zip(head.iter().chain(value)) {
        pair[0] = digit(byte >> 4);
        pair[1] = digit(byte & 0x0f);
    }
    Ok(text)
}

pub(crate) fn parse(text: &[u8]) -> Result<Share, Error> {
    if text.len() != TEXT_LEN || &text[..PREFIX.len()] != PREFIX {
        return Err(Error::Malformed);
    }
    let mut bad = 0;
    let mut byte = |index: usize| {
        let at = PREFIX.len() + 2 * index;
        let (high, high_bad) = nibble(text[at]);
        let (low, low_bad) = nibble(text[at + 1]);
        bad |= high_bad | low_bad;
        high << 4 | low
    };
    let version = byte(0);
    let x = byte(1);
    let mut value = Secret::locked(KEY_LEN)?;
    for (index, out) in value.as_bytes_mut().iter_mut().enumerate() {
        *out = byte(2 + index);
    }
    if bad != 0 || version != VERSION || x == 0 {
        return Err(Error::Malformed);
    }
    Ok(Share { x, value })
}

pub(crate) fn check_counts(count: u32, threshold: u32) -> Result<(), Error> {
    if threshold < 2 || threshold > count || count > 255 {
        return Err(Error::BadThreshold);
    }
    Ok(())
}

/// The texts of the shares with `x` from 1 to `count`.
pub(crate) fn split(key: &[u8], count: u32, threshold: u32) -> Result<Vec<Secret>, Error> {
    check_counts(count, threshold)?;
    let mut coefficients = Secret::locked(key.len() * (threshold as usize - 1))?;
    envelope::random(coefficients.as_bytes_mut())?;
    let mut value = Secret::locked(key.len())?;
    let mut texts = Vec::with_capacity(count as usize);
    for x in 1..=count as u8 {
        if !shamir::evaluate(key, coefficients.as_bytes(), x, value.as_bytes_mut()) {
            return Err(Error::Envelope(envelope::Error::Internal));
        }
        texts.push(encode(x, value.as_bytes())?);
    }
    Ok(texts)
}

/// The key that these shares give. Wrong or too few shares give another key, which only a comparison
/// with the public key shows. Two values for one `x` are `ShareRejected`, as is no share at all.
pub(crate) fn rebuild(shares: &[Share]) -> Result<Secret, Error> {
    if shares.is_empty() || shares.len() > 255 {
        return Err(Error::ShareRejected);
    }
    let mut xs = Vec::with_capacity(shares.len());
    let mut values = Secret::locked(shares.len() * KEY_LEN)?;
    for (share, out) in shares.iter().zip(values.as_bytes_mut().chunks_exact_mut(KEY_LEN)) {
        xs.push(share.x);
        out.copy_from_slice(share.value.as_bytes());
    }
    let mut key = Secret::locked(KEY_LEN)?;
    if !shamir::combine(&xs, values.as_bytes(), key.as_bytes_mut()) {
        return Err(Error::ShareRejected);
    }
    Ok(key)
}
