use alloc::vec;
use alloc::vec::Vec;

use super::*;

const NONCE: [u8; NONCE_LEN] = [9; NONCE_LEN];

#[test]
fn a_wrapped_key_has_the_documented_layout() {
    let bytes = write_wrapped(0x0102, b"enc", b"key").unwrap();
    assert_eq!(&bytes[..], &[1, 1, 2, 0, 3, b'e', b'n', b'c', b'k', b'e', b'y'][..]);
    let wrapped = parse_wrapped(&bytes).unwrap();
    assert_eq!(wrapped.algorithm, 0x0102);
    assert_eq!(wrapped.encapsulated, b"enc");
    assert_eq!(wrapped.encrypted_key, b"key");
}

#[test]
fn a_body_has_the_documented_layout() {
    let bytes = write_body(0x0304, &NONCE, b"sealed");
    let mut expected = vec![1u8, 3, 4];
    expected.extend_from_slice(&NONCE);
    expected.extend_from_slice(b"sealed");
    assert_eq!(bytes, expected);
    let body = parse_body(&bytes).unwrap();
    assert_eq!(body.algorithm, 0x0304);
    assert_eq!(body.nonce, &NONCE[..]);
    assert_eq!(body.ciphertext, b"sealed");
}

#[test]
fn a_long_encapsulated_key_uses_both_length_bytes() {
    let long: Vec<u8> = vec![7; 65535];
    let bytes = write_wrapped(2, &long, b"key").unwrap();
    let wrapped = parse_wrapped(&bytes).unwrap();
    assert_eq!(wrapped.encapsulated.len(), 65535);
    assert_eq!(wrapped.encrypted_key, b"key");
    let too_long: Vec<u8> = vec![7; 65536];
    assert_eq!(write_wrapped(2, &too_long, b"key").err(), Some(FormatError::TooLong));
}

#[test]
fn bytes_shorter_than_their_parts_are_truncated() {
    // The encrypted key has no length of its own: from its first byte on, the whole parses.
    let wrapped = write_wrapped(1, b"enc", b"key").unwrap();
    let shortest = wrapped.len() - b"key".len() + 1;
    for length in 0..shortest {
        assert_eq!(parse_wrapped(&wrapped[..length]).err(), Some(FormatError::Truncated), "length {length}");
    }
    assert!(parse_wrapped(&wrapped[..shortest]).is_ok());

    // The same for the ciphertext.
    let body = write_body(1, &NONCE, b"sealed");
    let shortest = body.len() - b"sealed".len() + 1;
    for length in 0..shortest {
        assert_eq!(parse_body(&body[..length]).err(), Some(FormatError::Truncated), "length {length}");
    }
    assert!(parse_body(&body[..shortest]).is_ok());
}

#[test]
fn an_encapsulated_key_is_never_empty() {
    let bytes = write_wrapped(1, b"", b"key").unwrap();
    assert_eq!(parse_wrapped(&bytes).err(), Some(FormatError::Truncated));
}

#[test]
fn another_layout_is_not_read() {
    for layout in [0, LAYOUT + 1, 255] {
        let mut wrapped = write_wrapped(1, b"enc", b"key").unwrap();
        wrapped[0] = layout;
        assert_eq!(parse_wrapped(&wrapped).err(), Some(FormatError::UnknownLayout), "layout {layout}");
        let mut body = write_body(1, &NONCE, b"sealed");
        body[0] = layout;
        assert_eq!(parse_body(&body).err(), Some(FormatError::UnknownLayout), "layout {layout}");
    }
}
