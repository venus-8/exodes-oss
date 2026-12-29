//! What opens, and what must not.

use super::*;

const RECORD: Record<'static> = Record { kind: Kind::KvValue, name: "db/password", version: 7 };
const VALUE: &[u8] = b"a stored value";

fn key() -> PrivateKey {
    PrivateKey::generate().unwrap()
}

/// `open` with a result that can be compared and printed, which a `Secret` cannot.
fn opened(keys: &[&dyn KeyOpener], record: &Record<'_>, sealed: &Sealed) -> Result<Vec<u8>, Error> {
    open(keys, record, sealed).map(|value| value.as_bytes().to_vec())
}

fn copy(sealed: &Sealed) -> Sealed {
    Sealed { key_id: sealed.key_id.clone(), wrapped_key: sealed.wrapped_key.clone(), body: sealed.body.clone() }
}

/// A key that answers to another id than its own.
struct Renamed<'a>(&'a PrivateKey, &'a str);

impl KeyOpener for Renamed<'_> {
    fn key_id(&self) -> &str {
        self.1
    }

    fn open_data_key(&self, wrapped: &format::Wrapped<'_>, info: &[u8], aad: &[u8]) -> Result<Secret, Error> {
        self.0.open_data_key(wrapped, info, aad)
    }
}

#[test]
fn a_sealed_value_opens() {
    let key = key();
    let large: Vec<u8> = (0..1usize << 20).map(|at| (at % 251) as u8).collect();
    for value in [&b""[..], VALUE, &large[..]] {
        let sealed = seal(key.public(), &RECORD, value).unwrap();
        assert_eq!(sealed.key_id, key.public().id());
        let back = open(&[&key], &RECORD, &sealed).unwrap();
        // Not `assert_eq!`, which would print a megabyte.
        assert!(back.as_bytes() == value, "a value of {} bytes came back changed", value.len());
    }
}

#[test]
fn each_value_has_its_own_data_key_and_nonce() {
    let key = key();
    let first = seal(key.public(), &RECORD, VALUE).unwrap();
    let second = seal(key.public(), &RECORD, VALUE).unwrap();
    let first_key = unwrap(&[&key], &RECORD, &first.key_id, &first.wrapped_key).unwrap();
    let second_key = unwrap(&[&key], &RECORD, &second.key_id, &second.wrapped_key).unwrap();
    assert!(first_key.as_bytes() != second_key.as_bytes());
    let first_body = format::parse_body(&first.body).unwrap();
    let second_body = format::parse_body(&second.body).unwrap();
    assert!(first_body.nonce != second_body.nonce);
}

#[test]
fn a_changed_byte_anywhere_does_not_open() {
    let key = key();
    let sealed = seal(key.public(), &RECORD, VALUE).unwrap();
    assert_eq!(opened(&[&key], &RECORD, &sealed), Ok(VALUE.to_vec()));
    // The lowest and the highest bit: X25519 itself ignores the highest one of a public key.
    for bit in [0x01u8, 0x80] {
        for position in 0..sealed.wrapped_key.len() {
            let mut changed = copy(&sealed);
            changed.wrapped_key[position] ^= bit;
            assert!(opened(&[&key], &RECORD, &changed).is_err(), "wrapped_key byte {position} ^ {bit:#04x} opened");
        }
        for position in 0..sealed.body.len() {
            let mut changed = copy(&sealed);
            changed.body[position] ^= bit;
            assert!(opened(&[&key], &RECORD, &changed).is_err(), "body byte {position} ^ {bit:#04x} opened");
        }
    }
    for position in 0..sealed.key_id.len() {
        let mut id = sealed.key_id.clone().into_bytes();
        id[position] ^= 0x01;
        let changed = Sealed { key_id: String::from_utf8(id).unwrap(), ..copy(&sealed) };
        assert_eq!(opened(&[&key], &RECORD, &changed), Err(Error::UnknownKey), "key_id byte {position}");
    }
}

#[test]
fn the_key_id_is_bound_to_the_wrapped_key() {
    let key = key();
    let sealed = seal(key.public(), &RECORD, VALUE).unwrap();
    let other_id = "key_00000000000000000000000000000000";
    let changed = Sealed { key_id: other_id.to_owned(), ..copy(&sealed) };
    // The right private key is found under the changed id, and the record still does not open.
    assert_eq!(opened(&[&Renamed(&key, other_id)], &RECORD, &changed), Err(Error::Rejected));
}

#[test]
fn cut_bytes_do_not_open() {
    let key = key();
    let sealed = seal(key.public(), &RECORD, VALUE).unwrap();
    for length in 0..sealed.wrapped_key.len() {
        let mut cut = copy(&sealed);
        cut.wrapped_key.truncate(length);
        let result = opened(&[&key], &RECORD, &cut);
        assert!(matches!(result, Err(Error::Malformed | Error::Rejected)), "wrapped_key cut to {length}: {result:?}");
    }
    for length in 0..sealed.body.len() {
        let mut cut = copy(&sealed);
        cut.body.truncate(length);
        let result = opened(&[&key], &RECORD, &cut);
        assert!(matches!(result, Err(Error::Malformed | Error::Rejected)), "body cut to {length}: {result:?}");
    }
}

#[test]
fn a_record_moved_to_another_place_does_not_open() {
    let key = key();
    let places = [
        ("another name", Record { name: "db/other", ..RECORD }),
        ("another version", Record { version: 8, ..RECORD }),
        ("another kind", Record { kind: Kind::KubeCredential, ..RECORD }),
    ];
    let own = seal(key.public(), &RECORD, b"mine").unwrap();
    for (what, place) in places {
        let theirs = seal(key.public(), &place, b"theirs").unwrap();
        assert_eq!(opened(&[&key], &place, &theirs), Ok(b"theirs".to_vec()), "{what}");
        assert_eq!(opened(&[&key], &place, &own), Err(Error::Rejected), "{what}");
        assert_eq!(opened(&[&key], &RECORD, &theirs), Err(Error::Rejected), "{what}");

        // `open` fails as long as either part is bound to its place, so each is checked alone.
        // The wrapped key: a rewrap must not take it to another place.
        let moved_key = rewrap(&[&key], key.public(), &place, &own.key_id, &own.wrapped_key);
        assert_eq!(moved_key, Err(Error::Rejected), "{what}: the wrapped key");
        // The body: with its data key wrapped anew for the other place.
        let data_key = unwrap(&[&key], &RECORD, &own.key_id, &own.wrapped_key).unwrap();
        let moved = Sealed { wrapped_key: wrap(key.public(), &place, &data_key).unwrap(), ..copy(&own) };
        assert_eq!(opened(&[&key], &place, &moved), Err(Error::Rejected), "{what}: the body");
    }
}

#[test]
fn parts_of_two_records_do_not_open_together() {
    let key = key();
    let other = Record { name: "db/other", ..RECORD };
    let first = seal(key.public(), &RECORD, b"first").unwrap();
    let second = seal(key.public(), &other, b"second").unwrap();
    let mixed = Sealed { body: second.body.clone(), ..copy(&first) };
    assert_eq!(opened(&[&key], &RECORD, &mixed), Err(Error::Rejected));
    assert_eq!(opened(&[&key], &other, &mixed), Err(Error::Rejected));

    // Nor two values written to the same place.
    let again = seal(key.public(), &RECORD, b"again").unwrap();
    let mixed = Sealed { body: again.body.clone(), ..copy(&first) };
    assert_eq!(opened(&[&key], &RECORD, &mixed), Err(Error::Rejected));
}

#[test]
fn unknown_numbers_are_named() {
    let key = key();
    let sealed = seal(key.public(), &RECORD, VALUE).unwrap();

    let mut changed = copy(&sealed);
    changed.wrapped_key[2] = 2;
    assert_eq!(opened(&[&key], &RECORD, &changed), Err(Error::UnknownAlgorithm), "wrap algorithm");
    let rewrapped = rewrap(&[&key], key.public(), &RECORD, &changed.key_id, &changed.wrapped_key);
    assert_eq!(rewrapped, Err(Error::UnknownAlgorithm), "wrap algorithm, rewrap");

    let mut changed = copy(&sealed);
    changed.body[2] = 2;
    assert_eq!(opened(&[&key], &RECORD, &changed), Err(Error::UnknownAlgorithm), "body algorithm");

    let mut changed = copy(&sealed);
    changed.wrapped_key[0] = format::LAYOUT + 1;
    assert_eq!(opened(&[&key], &RECORD, &changed), Err(Error::Malformed), "layout of the wrapped key");

    let mut changed = copy(&sealed);
    changed.body[0] = format::LAYOUT + 1;
    assert_eq!(opened(&[&key], &RECORD, &changed), Err(Error::Malformed), "layout of the body");
}

#[test]
fn rewrap_moves_a_record_to_another_key_and_keeps_its_body() {
    let (old_key, new_key) = (key(), key());
    let later = Record { name: "db/later", ..RECORD };
    let old = seal(old_key.public(), &RECORD, b"old").unwrap();
    let new = seal(new_key.public(), &later, b"new").unwrap();

    let both: [&dyn KeyOpener; 2] = [&old_key, &new_key];
    let both_reversed: [&dyn KeyOpener; 2] = [&new_key, &old_key];
    for keys in [both, both_reversed] {
        assert_eq!(opened(&keys, &RECORD, &old), Ok(b"old".to_vec()));
        assert_eq!(opened(&keys, &later, &new), Ok(b"new".to_vec()));
    }
    assert_eq!(opened(&[&new_key], &RECORD, &old), Err(Error::UnknownKey));

    let wrapped_key = rewrap(&both, new_key.public(), &RECORD, &old.key_id, &old.wrapped_key).unwrap();
    // The body is the one sealed before the rewrap, byte for byte.
    let moved = Sealed { key_id: new_key.public().id().to_owned(), wrapped_key, body: old.body.clone() };
    assert_eq!(opened(&both, &RECORD, &moved), Ok(b"old".to_vec()));
    assert_eq!(opened(&[&new_key], &RECORD, &moved), Ok(b"old".to_vec()));
    assert_eq!(opened(&[&old_key], &RECORD, &moved), Err(Error::UnknownKey));
    // And the old key does not open it under the new id either.
    let posing = Renamed(&old_key, new_key.public().id());
    assert_eq!(opened(&[&posing], &RECORD, &moved), Err(Error::Rejected));
    // Until the store has the new wrapped key, the old one goes on opening.
    assert_eq!(opened(&both, &RECORD, &old), Ok(b"old".to_vec()));
}

#[test]
fn a_private_key_is_known_by_its_public_id() {
    let key = key();
    let again = PrivateKey::from_secret(Secret::copy_of(key.secret().as_bytes())).unwrap();
    assert_eq!(again.public(), key.public());
    assert_eq!(PublicKey::from_bytes(key.public().as_bytes()).as_ref(), Ok(key.public()));

    // X25519 ignores some bits of the first and the last byte, none of the second.
    let mut other = Secret::copy_of(key.secret().as_bytes());
    other.as_bytes_mut()[1] ^= 1;
    assert!(PrivateKey::from_secret(other).unwrap().public().id() != key.public().id());

    for length in [0, 31, 33] {
        assert!(matches!(PrivateKey::from_secret(Secret::zeroed(length)), Err(Error::Malformed)), "length {length}");
        assert_eq!(PublicKey::from_bytes(&vec![1; length]), Err(Error::Malformed), "length {length}");
    }
}

// The next two pin what stored records depend on: a change here makes them unreadable.

#[test]
fn the_key_id_is_pinned() {
    let public = PublicKey::from_bytes(&hex(PUBLIC_KEY)).unwrap();
    assert_eq!(public.id(), "key_c6389cbf7789ad2cca437800a4fb1b76");
}

#[test]
fn the_authenticated_data_is_pinned() {
    assert_eq!(
        &wrap_info(1, "key_ab")[..],
        &b"\0\0\0\0\0\0\0\x0dexodes wrap 1\0\0\0\0\0\0\0\x02\0\x01\0\0\0\0\0\0\0\x06key_ab"[..]
    );
    assert_eq!(
        &wrap_context(&RECORD)[..],
        &b"\0\0\0\0\0\0\0\x11exodes data key 1\0\0\0\0\0\0\0\x02kv\0\0\0\0\0\0\0\x0bdb/password\
           \0\0\0\0\0\0\0\x08\0\0\0\0\0\0\0\x07"[..]
    );
    assert_eq!(
        &body_context(&RECORD)[..],
        &b"\0\0\0\0\0\0\0\x0dexodes body 1\0\0\0\0\0\0\0\x02\0\x01\0\0\0\0\0\0\0\x02kv\
           \0\0\0\0\0\0\0\x0bdb/password\0\0\0\0\0\0\0\x08\0\0\0\0\0\0\0\x07"[..]
    );
    assert_eq!(Kind::GithubAppKey.label(), b"github-app");
    assert_eq!(Kind::KubeCredential.label(), b"kube");
}

unsafe extern "C" {
    fn exodes_test_hpke_open(
        private_key: *const u8,
        encapsulated: *const u8,
        info: *const u8,
        info_len: usize,
        aad: *const u8,
        aad_len: usize,
        input: *const u8,
        input_len: usize,
        out: *mut u8,
        out_len: *mut usize,
    ) -> i32;
}

/// `pkRm` of the vector below.
const PUBLIC_KEY: &str = "430f4b9859665145a6b1ba274024487bd66f03a2dd577d7753c68d7d7d00c00c";

fn hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap()).collect()
}

/// The vector of RFC 9180's working group, from test-vectors.json of
/// github.com/cfrg/draft-irtf-cfrg-hpke: mode 0, kem_id 32, kdf_id 1, aead_id 2, sequence number 0.
/// Its plaintext is 29 bytes long and a data key is 32, so a function of the test opens it, with
/// the suite of the envelope.
#[test]
fn the_suite_opens_a_published_hpke_message() {
    let private = Secret::copy_of(&hex("497b4502664cfea5d5af0b39934dac72242a74f8480451e1aee7d6a53320333d"));
    assert_eq!(native::public_key(&private).unwrap().to_vec(), hex(PUBLIC_KEY));
    let encapsulated = hex("6c93e09869df3402d7bf231bf540fadd35cd56be14f97178f0954db94b7fc256");
    let info = hex("4f6465206f6e2061204772656369616e2055726e");
    let aad = hex("436f756e742d30");
    let input = hex("e5d84cd531cfb583096e7cfa9641bd3079cf3a91cda813c52deb5f512be9931980a41de125a925cdad859d5b7a");
    let mut out = [0u8; 64];
    let mut length = out.len();
    // SAFETY: the key and the encapsulated key are 32 bytes long, the other inputs are read within
    // their lengths, and `length` is the room in `out`.
    let status = unsafe {
        exodes_test_hpke_open(
            private.as_bytes().as_ptr(),
            encapsulated.as_ptr(),
            info.as_ptr(),
            info.len(),
            aad.as_ptr(),
            aad.len(),
            input.as_ptr(),
            input.len(),
            out.as_mut_ptr(),
            &mut length,
        )
    };
    assert_eq!(status, 1);
    assert_eq!(&out[..length], &b"Beauty is truth, truth beauty"[..]);
}

#[test]
fn sha256_of_a_known_input() {
    assert_eq!(
        sha256(b"abc").unwrap().to_vec(),
        hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
}

#[test]
fn each_seal_is_new() {
    let key = key();
    let first = seal(key.public(), &RECORD, VALUE).unwrap();
    let second = seal(key.public(), &RECORD, VALUE).unwrap();
    assert!(first.wrapped_key != second.wrapped_key);
    let first = format::parse_body(&first.body).unwrap();
    let second = format::parse_body(&second.body).unwrap();
    assert!(first.ciphertext != second.ciphertext);
}

#[test]
fn a_record_made_anew_with_the_public_key_opens() {
    // The limit of the format, written down at the top of lib.rs.
    let key = key();
    let public = PublicKey::from_bytes(key.public().as_bytes()).unwrap();
    let forged = seal(&public, &RECORD, b"not the stored value").unwrap();
    assert_eq!(opened(&[&key], &RECORD, &forged), Ok(b"not the stored value".to_vec()));
}

#[test]
fn a_ciphertext_shorter_than_a_tag_is_malformed() {
    let key = key();
    let sealed = seal(key.public(), &RECORD, VALUE).unwrap();
    for length in 1..TAG {
        let body = format::write_body(BODY_AES_256_GCM, &[0; format::NONCE_LEN], &vec![0; length]);
        let short = Sealed { body, ..copy(&sealed) };
        assert_eq!(opened(&[&key], &RECORD, &short), Err(Error::Malformed), "{length} bytes");
    }
}

#[test]
fn fields_do_not_run_into_each_other() {
    assert!(context(b"label", &[b"ab", b"c"]) != context(b"label", &[b"a", b"bc"]));
}

#[test]
fn any_name_and_version_are_a_place_of_their_own() {
    let key = key();
    let long = "n".repeat(64 * 1024);
    let names = ["", &long[..]];
    let versions = [0, u64::MAX];
    for name in names {
        for version in versions {
            let record = Record { name, version, ..RECORD };
            let sealed = seal(key.public(), &record, VALUE).unwrap();
            assert_eq!(opened(&[&key], &record, &sealed), Ok(VALUE.to_vec()), "{} bytes, {version}", name.len());
            for other_name in names {
                for other_version in versions {
                    if other_name != name || other_version != version {
                        let other = Record { name: other_name, version: other_version, ..RECORD };
                        assert_eq!(opened(&[&key], &other, &sealed), Err(Error::Rejected), "{} bytes, {version}", name.len());
                    }
                }
            }
        }
    }
}

/// The encodings of the points of small order, with which X25519 gives an all-zero shared secret.
const SMALL_ORDER: [&str; 7] = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
];

#[test]
fn points_of_small_order_fail() {
    let key = key();
    let sealed = seal(key.public(), &RECORD, VALUE).unwrap();
    for point in SMALL_ORDER {
        let public = PublicKey::from_bytes(&hex(point)).unwrap();
        assert!(matches!(seal(&public, &RECORD, VALUE), Err(Error::Internal)), "as the public key: {point}");
        let mut changed = copy(&sealed);
        // After the layout, the algorithm and the length.
        changed.wrapped_key[5..37].copy_from_slice(&hex(point));
        assert_eq!(opened(&[&key], &RECORD, &changed), Err(Error::Rejected), "as the encapsulated key: {point}");
    }
}

/// An opener that gives a data key of a wrong length.
struct WrongLength<'a>(&'a str, usize);

impl KeyOpener for WrongLength<'_> {
    fn key_id(&self) -> &str {
        self.0
    }

    fn open_data_key(&self, _: &format::Wrapped<'_>, _: &[u8], _: &[u8]) -> Result<Secret, Error> {
        Ok(Secret::zeroed(self.1))
    }
}

#[test]
fn a_data_key_of_a_wrong_length_is_an_error() {
    let key = key();
    let sealed = seal(key.public(), &RECORD, VALUE).unwrap();
    for length in [0, DATA_KEY - 1, DATA_KEY + 1] {
        let opener = WrongLength(&sealed.key_id, length);
        assert_eq!(opened(&[&opener], &RECORD, &sealed), Err(Error::Internal), "{length} bytes");
        let rewrapped = rewrap(&[&opener], key.public(), &RECORD, &sealed.key_id, &sealed.wrapped_key);
        assert_eq!(rewrapped, Err(Error::Internal), "{length} bytes, rewrap");
    }
}

/// A private key made for this test and used nowhere else.
const FROZEN_KEY: &[u8] = b"exodes test key, not for any use";

// Stored records, made once. They must open for ever: the layout, the kind labels, the
// authenticated data and the derivation of the key id are all in them. A change that fails here
// makes stored values unreadable.
#[test]
fn stored_records_still_open() {
    let key = PrivateKey::from_secret(Secret::copy_of(FROZEN_KEY)).unwrap();
    let records = [
        (
            Record { kind: Kind::KvValue, name: "db/password", version: 1 },
            &b"a kv value"[..],
            "01000100206d89a19b33d8fb62645b0e958d13d4d8530581cf2337eb8cf807563dbb04a7550c66b995c3797619f4\
             81d0b490f5b4bd3a933caa06a9e647cb43ac056ca2296b99e162ccbe04b9d14edcbbc0878315e8",
            "01000153873ea4f02e93ef754d4f648de0037aa109eb93c397357bb4f78472a443043fab2ab2579366",
        ),
        (
            Record { kind: Kind::GithubAppKey, name: "my-app", version: 2 },
            &b"a github app key"[..],
            "01000100205e1ff87bb5be23f724f30538deecfb72c05cd9128c79117da47b2f1de982d60c0d5cd4a0824ff78508\
             adbafe3fddc7fcd1919914fcf58ddbd797b0b02fa971c2fa1884fa7fdd346abdd722e366a776a3",
            "010001cba950d7e4c01c0ae08cb198b1076c08bae2062e730766c651a298f8be6b88d94d6047bc4eaa1bf592a44cdb",
        ),
        (
            Record { kind: Kind::KubeCredential, name: "cluster-a", version: 3 },
            &b"a kube credential"[..],
            "010001002038d3e6437eec342a0628da3b9d4271c24b28d19017cc62555eb97fd2ce61974dd5e6a00f8dcbc750dc\
             c3e5fbb09ede4f2586dbdb862958acec099a78e2c88bbc17487b44352887b250ab9c65d9960b0c",
            "0100019c7ec94e29b556c99d548ed8c363133094a29e6a536b0f84b267942afdea2c0f02900e6570cfbc59cf5e5178a5",
        ),
    ];
    for (record, value, wrapped_key, body) in records {
        let sealed = Sealed {
            key_id: "key_ff28990aec02e52788528c4e7fc07b7f".to_owned(),
            wrapped_key: hex(wrapped_key),
            body: hex(body),
        };
        assert_eq!(opened(&[&key], &record, &sealed), Ok(value.to_vec()), "{}", record.name);
    }
}

unsafe extern "C" {
    fn exodes_test_error_put();
    fn exodes_test_error_alone() -> i32;
}

/// Makes a call with an entry of the caller's own in the thread's error queue, and checks that
/// exactly that entry is left.
fn beside_an_entry<T>(what: &str, call: impl FnOnce() -> Result<T, Error>) -> Result<T, Error> {
    // SAFETY: the two take no arguments and touch the error queue of this thread only.
    unsafe { exodes_test_error_put() };
    let result = call();
    // SAFETY: as above.
    assert_eq!(unsafe { exodes_test_error_alone() }, 1, "{what}");
    result
}

#[test]
fn the_callers_error_queue_is_left_as_it_was() {
    let mut bytes = [0u8; 16];
    beside_an_entry("random", || native::random(&mut bytes)).unwrap();
    beside_an_entry("sha256", || native::sha256(b"abc")).unwrap();
    let (private, public) = beside_an_entry("keygen", native::keygen).unwrap();
    beside_an_entry("public key", || native::public_key(&private)).unwrap();

    let data_key = Secret::random(DATA_KEY).unwrap();
    let wrap_to = |to: &[u8; 32]| native::wrap(to, b"info", b"aad", &data_key);
    let (encapsulated, encrypted) = beside_an_entry("wrap", || wrap_to(&public)).unwrap();
    assert!(beside_an_entry("failed wrap", || wrap_to(&[0; 32])).is_err());
    let unwrap_from = |from: &[u8; 32], aad: &[u8]| native::unwrap(&private, from, b"info", aad, &encrypted);
    assert!(beside_an_entry("unwrap", || unwrap_from(&encapsulated, b"aad")).is_ok());
    assert!(beside_an_entry("failed open", || unwrap_from(&encapsulated, b"other")).is_err());
    assert!(beside_an_entry("failed decapsulation", || unwrap_from(&[0; 32], b"aad")).is_err());

    let nonce = [0; format::NONCE_LEN];
    let sealed = beside_an_entry("seal body", || native::seal_body(&data_key, &nonce, b"aad", VALUE)).unwrap();
    let open_with = |aad: &[u8]| native::open_body(&data_key, &nonce, aad, &sealed);
    assert!(beside_an_entry("open body", || open_with(b"aad")).is_ok());
    assert!(beside_an_entry("failed open of a body", || open_with(b"other")).is_err());
}
