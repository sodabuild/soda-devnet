//! Keys and signatures for the fuzz generator.
//!
//! The generator signs with `curve25519-dalek`, the original crate. Solana's
//! answer comes from `solana-ed25519`, Solana's fork of it, through
//! `solana-signature`. So a transaction is never signed and checked by the
//! same code.
//!
//! No key here is a secret. Every seed comes from the generator's public
//! byte stream. Never send funds to a key this module makes.

use curve25519_dalek::{
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
};
use sha2::{Digest, Sha512};

/// The fourteen 32-byte strings that decode to a point of small order
/// (section 3 of spec/signature-checker.md), as hex.
pub const SMALL_ORDER: [&str; 14] = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000080",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
];

/// The fourteen keys the checker refuses, as the secret scalar of each: the
/// key is [n/d]B, plus the point of order 2 where the third value is true.
/// The same order as `reference::REFUSED_KEYS`.
const REFUSED_SCALARS: [(i64, u64, bool); 14] = [
    (1, 1, false),
    (-1, 1, false),
    (2, 1, false),
    (3, 1, false),
    (1, 2, false),
    (-1, 2, false),
    (3, 2, false),
    (1, 3, false),
    (-1, 3, false),
    (2, 3, false),
    (1, 1, true),
    (1, 2, true),
    (-1, 2, true),
    (3, 2, true),
];

/// The order L of the base point, least significant byte first.
pub const ORDER_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

pub fn unhex32(text: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("hex");
    }
    out
}

fn sha512(parts: &[&[u8]]) -> [u8; 64] {
    let mut hasher = Sha512::new();
    for part in parts {
        hasher.update(part);
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(&hasher.finalize());
    out
}

/// h of the ed25519 rule: SHA-512(R || A || M) as a number modulo L.
pub fn challenge(r: &[u8; 32], key: &[u8; 32], message: &[u8]) -> Scalar {
    Scalar::from_bytes_mod_order_wide(&sha512(&[r, key, message]))
}

/// The lowest three bits of a scalar, as a number from 0 to 7.
pub fn low_three_bits(scalar: &Scalar) -> u8 {
    scalar.to_bytes()[0] & 7
}

/// A key the generator can sign for.
#[derive(Clone)]
pub struct Signer {
    /// The 32 bytes Solana writes for the key.
    pub public: [u8; 32],
    /// The secret scalar a, with public = [a]B, or [a]B plus the point of
    /// order 2 if `with_order_two` is set.
    scalar: Scalar,
    /// The bytes the nonce of a signature is derived from.
    prefix: [u8; 32],
    with_order_two: bool,
}

impl Signer {
    /// The key of an ed25519 seed, as RFC 8032 section 5.1.5 derives it.
    pub fn from_seed(seed: &[u8; 32]) -> Signer {
        let hash = sha512(&[seed]);
        let mut clamped = [0u8; 32];
        clamped.copy_from_slice(&hash[..32]);
        clamped[0] &= 248;
        clamped[31] &= 127;
        clamped[31] |= 64;
        let scalar = Scalar::from_bytes_mod_order(clamped);
        let mut prefix = [0u8; 32];
        prefix.copy_from_slice(&hash[32..]);
        Signer {
            public: EdwardsPoint::mul_base(&scalar).compress().to_bytes(),
            scalar,
            prefix,
            with_order_two: false,
        }
    }

    /// One of the fourteen refused keys, by its place in the list. Its
    /// secret scalar is public.
    pub fn refused(index: usize) -> Signer {
        let (numerator, denominator, with_order_two) = REFUSED_SCALARS[index];
        let mut scalar =
            Scalar::from(numerator.unsigned_abs()) * Scalar::from(denominator).invert();
        if numerator < 0 {
            scalar = -scalar;
        }
        let mut point = EdwardsPoint::mul_base(&scalar);
        if with_order_two {
            point += order_two_point();
        }
        Signer {
            public: point.compress().to_bytes(),
            scalar,
            prefix: [index as u8; 32],
            with_order_two,
        }
    }

    /// The secret scalar.
    pub fn scalar(&self) -> Scalar {
        self.scalar
    }

    /// A valid signature over `message`: R = [r]B and S = r + h * a.
    ///
    /// For a key with the order-2 part, [h]A = [h * a]B only when h is even,
    /// so the nonce is changed until it is.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        let mut attempt = 0u8;
        loop {
            // The first attempt is the nonce of RFC 8032, section 5.1.6.
            let nonce = Scalar::from_bytes_mod_order_wide(&if attempt == 0 {
                sha512(&[&self.prefix, message])
            } else {
                sha512(&[&self.prefix, &[attempt], message])
            });
            let r = EdwardsPoint::mul_base(&nonce).compress().to_bytes();
            let h = challenge(&r, &self.public, message);
            if self.with_order_two && h.to_bytes()[0] & 1 == 1 {
                attempt += 1;
                continue;
            }
            let s = nonce + h * self.scalar;
            let mut signature = [0u8; 64];
            signature[..32].copy_from_slice(&r);
            signature[32..].copy_from_slice(&s.to_bytes());
            return signature;
        }
    }
}

/// The point of order 2: (0, -1).
fn order_two_point() -> EdwardsPoint {
    CompressedEdwardsY(unhex32(SMALL_ORDER[8]))
        .decompress()
        .expect("the point of order 2")
}

/// The base point B as its 32 bytes.
pub fn base_point() -> [u8; 32] {
    EdwardsPoint::mul_base(&Scalar::ONE).compress().to_bytes()
}

/// `s` + L as 32 bytes, least significant byte first, if it fits.
pub fn plus_order(s: &[u8]) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = u16::from(s[i]) + u16::from(ORDER_LE[i]) + carry;
        out[i] = sum as u8;
        carry = sum >> 8;
    }
    (carry == 0).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ed25519::solana_accepts, reference::REFUSED_KEYS};

    /// RFC 8032, section 7.1, TEST 1: the published seed gives the published
    /// key and the published signature over the empty message.
    #[test]
    fn signs_like_the_rfc() {
        let seed = unhex32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let signer = Signer::from_seed(&seed);
        assert_eq!(
            signer.public,
            unhex32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        );
        let signature = signer.sign(b"");
        assert_eq!(
            signature[..32],
            unhex32("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155")
        );
        assert_eq!(
            signature[32..],
            unhex32("5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        );
        assert!(solana_accepts(
            &signer.public,
            &signature[..32],
            &signature[32..],
            b""
        ));
        assert!(!solana_accepts(
            &signer.public,
            &signature[..32],
            &signature[32..],
            b"x"
        ));
    }

    /// The scalars above give the fourteen keys of the note, and Solana
    /// accepts a signature made with each.
    #[test]
    fn the_refused_keys_are_the_listed_ones() {
        for (index, listed) in REFUSED_KEYS.iter().enumerate() {
            let signer = Signer::refused(index);
            assert_eq!(signer.public, unhex32(listed), "refused key {}", index + 1);
            let signature = signer.sign(b"a message");
            assert!(
                solana_accepts(
                    &signer.public,
                    &signature[..32],
                    &signature[32..],
                    b"a message"
                ),
                "refused key {}",
                index + 1
            );
        }
    }

    #[test]
    fn the_order_is_the_order() {
        // [L]B is the identity: a signature with S = L is S = 0 plus L.
        assert_eq!(plus_order(&[0u8; 32]), Some(ORDER_LE));
        assert_eq!(plus_order(&[0xff; 32]), None);
        assert_eq!(Scalar::from_bytes_mod_order(ORDER_LE), Scalar::ZERO);
    }

    #[test]
    fn every_small_order_string_decodes_to_a_small_order_point() {
        for text in SMALL_ORDER {
            let point = CompressedEdwardsY(unhex32(text))
                .decompress()
                .expect("decodes");
            assert!(point.is_small_order(), "{text}");
        }
    }
}
