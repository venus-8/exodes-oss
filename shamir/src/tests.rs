use crate::{combine, evaluate, inverse, multiply};

/// The same product by another route: all partial products first, then the reduction. No table and
/// no code in common with `multiply`.
fn reference(a: u8, b: u8) -> u8 {
    let mut product = 0u16;
    for bit in 0..8 {
        if b & (1 << bit) != 0 {
            product ^= (a as u16) << bit;
        }
    }
    for bit in (8..15).rev() {
        if product & (1 << bit) != 0 {
            product ^= 0x11b << (bit - 8);
        }
    }
    product as u8
}

/// Repeatable filler for secrets and coefficients: the tests must not depend on luck.
fn filler(length: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    (0..length)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8
        })
        .collect()
}

/// The values of shares 1..=count, one after another.
fn split(secret: &[u8], count: u8, threshold: u8) -> Vec<u8> {
    let coefficients = filler(secret.len() * (threshold as usize - 1), 0x5eed);
    let mut values = vec![0; secret.len() * count as usize];
    for (index, out) in values.chunks_mut(secret.len()).enumerate() {
        assert!(evaluate(secret, &coefficients, index as u8 + 1, out));
    }
    values
}

/// Combines the shares with these `x`, taken from what `split` returned.
fn join(values: &[u8], length: usize, xs: &[u8]) -> Vec<u8> {
    let mut picked = Vec::new();
    for &x in xs {
        picked.extend_from_slice(&values[(x as usize - 1) * length..x as usize * length]);
    }
    let mut out = vec![0; length];
    assert!(combine(xs, &picked, &mut out));
    out
}

#[test]
fn multiplication_agrees_with_a_second_implementation() {
    for a in 0..=255u8 {
        for b in 0..=255u8 {
            assert_eq!(multiply(a, b), reference(a, b), "{a} * {b}");
        }
    }
    assert_eq!(multiply(0x57, 0x83), 0xc1);
    assert_eq!(reference(0x57, 0x83), 0xc1);
}

#[test]
fn every_value_but_zero_has_its_inverse() {
    for a in 1..=255u8 {
        assert_eq!(multiply(a, inverse(a)), 1, "{a}");
    }
}

#[test]
fn every_three_of_five_give_the_secret_in_any_order() {
    let secret = filler(32, 1);
    let values = split(&secret, 5, 3);
    let mut subsets = 0;
    for a in 1..=5u8 {
        for b in 1..=5u8 {
            for c in 1..=5u8 {
                if a != b && b != c && a != c {
                    assert_eq!(join(&values, 32, &[a, b, c]), secret, "{a} {b} {c}");
                    subsets += 1;
                }
            }
        }
    }
    assert_eq!(subsets, 60);
}

#[test]
fn too_few_or_wrong_shares_give_something_else() {
    let secret = filler(32, 2);
    let mut values = split(&secret, 5, 3);
    for xs in [[1u8, 2], [2, 5], [4, 3]] {
        assert_ne!(join(&values, 32, &xs), secret);
    }

    let mut picked = values[..96].to_vec();
    let mut out = vec![0; 32];
    assert!(combine(&[1, 2, 4], &picked, &mut out), "a wrong x");
    assert_ne!(out, secret);
    picked[40] ^= 1;
    assert!(combine(&[1, 2, 3], &picked, &mut out));
    assert_ne!(out, secret);

    values[0] ^= 0x80;
    assert_ne!(join(&values, 32, &[1, 2, 3]), secret);
    assert_eq!(join(&values, 32, &[2, 3, 4]), secret);
}

#[test]
fn the_smallest_and_the_largest_threshold() {
    let secret = filler(32, 3);
    let two = split(&secret, 2, 2);
    assert_eq!(join(&two, 32, &[2, 1]), secret);
    assert_ne!(join(&two, 32, &[1]), secret);

    let all = split(&secret, 255, 255);
    let xs: Vec<u8> = (1..=255).collect();
    assert_eq!(join(&all, 32, &xs), secret);
    assert_ne!(join(&all, 32, &xs[1..]), secret);
}

#[test]
fn evaluate_refuses_what_does_not_fit_and_writes_nothing() {
    let secret = [1u8, 2, 3, 4];
    let coefficients = [5u8; 8];
    let mut out = [9u8; 4];
    assert!(!evaluate(&secret, &coefficients, 0, &mut out), "x = 0");
    assert!(!evaluate(&[], &[], 1, &mut []), "no secret");
    assert!(!evaluate(&secret, &coefficients, 1, &mut out[..3]), "short out");
    assert!(!evaluate(&secret, &coefficients, 1, &mut [9u8; 5]), "long out");
    assert!(!evaluate(&secret, &coefficients[..7], 1, &mut out), "part of a coefficient");
    assert_eq!(out, [9; 4]);
}

#[test]
fn combine_refuses_what_does_not_fit_and_writes_nothing() {
    let values = [7u8; 8];
    let mut out = [9u8; 4];
    assert!(!combine(&[], &[], &mut out), "no share");
    assert!(!combine(&[0, 1], &values, &mut out), "x = 0");
    assert!(!combine(&[1, 0], &values, &mut out), "x = 0, not first");
    assert!(!combine(&[3, 3], &values, &mut out), "the same x twice");
    assert!(!combine(&[1, 2], &values[..7], &mut out), "short values");
    assert!(!combine(&[1, 2, 3], &values, &mut out), "values of two for three");
    assert!(!combine(&[1, 2], &[], &mut []), "no secret");
    let many: Vec<u8> = (0..256).map(|i| i as u8).collect();
    assert!(!combine(&many, &[7; 256], &mut [9]), "more shares than there are x");
    let long = vec![7u8; 65536];
    let mut long_out = vec![9u8; 65536];
    assert!(!combine(&[1], &long, &mut long_out), "longer than the limit");
    assert_eq!(out, [9; 4]);
    assert!(long_out.iter().all(|&byte| byte == 9));
}
