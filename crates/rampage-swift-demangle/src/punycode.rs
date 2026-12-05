// This file is a Rust port of the decoding half of the Swift project's lib/Demangling/Punycode.cpp
// (include/swift/Demangling/Punycode.h), at swift-6.4.2-RELEASE.
// Copyright (c) 2014-2025 Apple Inc. and the Swift project authors.
// Licensed under the Apache License v2.0 with Runtime Library Exception (see LICENSE-swift.txt).
// Ported to Rust and modified by the Rampage Authors.

//! Swift's Punycode variant (RFC 3492 with `_` as the delimiter and `a`-`z`, `A`-`J` as digits), used for
//! identifiers with non-ASCII characters.

const BASE: i32 = 36;
const TMIN: i32 = 1;
const TMAX: i32 = 26;
const SKEW: i32 = 38;
const DAMP: i32 = 700;
const INITIAL_BIAS: i32 = 72;
const INITIAL_N: u32 = 128;
const DELIMITER: u8 = b'_';

fn digit_index(value: u8) -> i32 {
    match value {
        b'a'..=b'z' => i32::from(value - b'a'),
        b'A'..=b'J' => i32::from(value - b'A') + 26,
        _ => -1,
    }
}

fn is_valid_unicode_scalar(scalar: u32) -> bool {
    // Also accept the 0xD800-0xD880 range, which is used for non-symbol ASCII characters.
    scalar < 0xD880 || (0xE000..=0x10FFFF).contains(&scalar)
}

fn adapt(mut delta: i32, numpoints: i32, firsttime: bool) -> i32 {
    if firsttime {
        delta /= DAMP;
    } else {
        delta /= 2;
    }
    delta += delta / numpoints.max(1);
    let mut k = 0;
    while delta > ((BASE - TMIN) * TMAX) / 2 {
        delta /= BASE - TMIN;
        k += BASE;
    }
    k + (((BASE - TMIN + 1) * delta) / (delta + SKEW))
}

/// `Punycode::decodePunycode`.
pub fn decode_punycode(input: &[u8]) -> Option<Vec<u32>> {
    let mut output: Vec<u32> = Vec::with_capacity(input.len());
    let mut n = INITIAL_N;
    let mut i: i32 = 0;
    let mut bias = INITIAL_BIAS;
    let mut input = input;
    // The last '_' delimits the ASCII prefix.
    if let Some(last_delimiter) = input.iter().rposition(|&byte| byte == DELIMITER) {
        let (basic, rest) = input.split_at(last_delimiter);
        for &byte in basic {
            if byte > 0x7f {
                return None;
            }
            output.push(u32::from(byte));
        }
        input = rest.get(1..).unwrap_or(&[]);
    }
    while !input.is_empty() {
        let oldi = i;
        let mut w: i32 = 1;
        let mut k = BASE;
        loop {
            let (&code_point, rest) = input.split_first()?;
            input = rest;
            let digit = digit_index(code_point);
            if digit < 0 {
                return None;
            }
            // Fail if i + digit * w would overflow.
            if digit > (i32::MAX - i) / w {
                return None;
            }
            i += digit * w;
            let t = if k <= bias {
                TMIN
            } else if k >= bias + TMAX {
                TMAX
            } else {
                k - bias
            };
            if digit < t {
                break;
            }
            // Fail if w * (base - t) would overflow.
            if w > i32::MAX / (BASE - t) {
                return None;
            }
            w *= BASE - t;
            k = k.checked_add(BASE)?;
        }
        let points = i32::try_from(output.len() + 1).ok()?;
        bias = adapt(i - oldi, points, oldi == 0);
        // Fail if n + i / (output.len() + 1) would overflow.
        let step = u32::try_from(i / points).ok()?;
        if step > u32::try_from(i32::MAX).ok()?.checked_sub(n)? {
            return None;
        }
        n += step;
        i %= points;
        // Insertion of a basic code point is an error.
        if n < 0x80 {
            return None;
        }
        let at = usize::try_from(i).ok()?;
        if at > output.len() {
            return None;
        }
        output.insert(at, n);
        i += 1;
    }
    Some(output)
}

fn encode_to_utf8(scalars: &[u32]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(scalars.len());
    for &scalar in scalars {
        if !is_valid_unicode_scalar(scalar) {
            return None;
        }
        // Map the 0xD800-0xD880 range back to ASCII.
        let s = if (0xD800..0xD880).contains(&scalar) { scalar - 0xD800 } else { scalar };
        if s < 0x80 {
            out.push(s as u8);
        } else if s < 0x800 {
            out.push((s >> 6) as u8 | 0xC0);
            out.push(((s | 0x80) & 0xBF) as u8);
        } else if s < 0x10000 {
            out.push((s >> 12) as u8 | 0xE0);
            out.push((((s >> 6) | 0x80) & 0xBF) as u8);
            out.push(((s | 0x80) & 0xBF) as u8);
        } else {
            out.push((s >> 18) as u8 | 0xF0);
            out.push((((s >> 12) | 0x80) & 0xBF) as u8);
            out.push((((s >> 6) | 0x80) & 0xBF) as u8);
            out.push(((s | 0x80) & 0xBF) as u8);
        }
    }
    Some(out)
}

/// `Punycode::decodePunycodeUTF8`.
pub fn decode_punycode_utf8(input: &[u8]) -> Option<Vec<u8>> {
    encode_to_utf8(&decode_punycode(input)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_swift_punycode() {
        // RFC 3492's `bücher` with Swift's `_` delimiter, and a name with no ASCII prefix.
        assert_eq!(decode_punycode_utf8(b"bcher_kva").unwrap(), "bücher".as_bytes());
        assert_eq!(decode_punycode_utf8(b"tda").unwrap(), "ü".as_bytes());
        // Mapped non-symbol ASCII (0xD800 + '.') comes back as ASCII.
        assert_eq!(encode_to_utf8(&[0xD800 + u32::from(b'.')]).unwrap(), b".");
        // A digit outside the alphabet, a truncated delta and a basic code point after the delimiter fail.
        assert_eq!(decode_punycode_utf8(b"a_9"), None);
        assert_eq!(decode_punycode_utf8(b"zz"), None);
        assert_eq!(decode_punycode_utf8(b"\xff_a"), None);
    }
}
