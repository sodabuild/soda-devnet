//! Mode `ed25519`: the expected results in `vectors/ed25519/` against
//! Solana's own signature check, `Signature::verify` of solana-signature
//! 3.6.0. That is the call a validator makes for every transaction
//! signature.
//!
//! The files are written by `scripts/vectors/gen-ed25519.mjs`, which computes
//! `solanaAccepts` with a JavaScript port of the rule. This mode runs the real
//! crate over the same inputs.
//!
//! Each case carries a second expected answer, `verifierAccepts`: what the
//! contract library `Ed25519.verify` must give. It may differ from
//! `solanaAccepts` in two documented ways only, both on the strict side. This
//! mode checks that too, so a vector file cannot quietly allow the contract
//! more than that:
//!
//! - the key is one of `keysWithDegenerateTable` in `edge-cases.json`;
//! - the key's y coordinate is written as p or more.

use crate::{vectors, Report};
use serde_json::Value;
use solana_signature::Signature;
use std::path::Path;

/// Every array of cases, by file.
const ARRAYS: &[(&str, &[&str])] = &[
    ("rfc8032.json", &["cases"]),
    ("strict-rules.json", &["cases", "knownScalarKeys"]),
    ("solana-synthetic.json", &["cases"]),
    ("sweep.json", &["cases", "spread"]),
    ("edge-cases.json", &["cases", "refused"]),
];

/// p = 2^255 - 19, least significant byte first.
const FIELD_PRIME_LE: [u8; 32] = [
    0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];

/// Solana's answer for one signature.
pub fn solana_accepts(public_key: &[u8], r: &[u8], s: &[u8], message: &[u8]) -> bool {
    let mut bytes = [0u8; 64];
    if r.len() != 32 || s.len() != 32 {
        return false;
    }
    bytes[..32].copy_from_slice(r);
    bytes[32..].copy_from_slice(s);
    Signature::from(bytes).verify(public_key, message)
}

/// True if the key's y, its low 255 bits read least significant byte first,
/// is p or more.
pub fn y_is_not_reduced(public_key: &[u8]) -> bool {
    let mut y: [u8; 32] = match public_key.try_into() {
        Ok(bytes) => bytes,
        Err(_) => return false,
    };
    y[31] &= 0x7f;
    // Compare from the most significant byte down.
    for i in (0..32).rev() {
        if y[i] != FIELD_PRIME_LE[i] {
            return y[i] > FIELD_PRIME_LE[i];
        }
    }
    true
}

/// What `verifierAccepts` must be, given Solana's answer.
fn verifier_must_accept(solana: bool, public_key: &[u8], refused: &[Vec<u8>]) -> bool {
    solana && !refused.iter().any(|key| key == public_key) && !y_is_not_reduced(public_key)
}

/// Checks one case. Returns Solana's answer and the number of mismatches.
fn check_case(where_: &str, case: &Value, refused: &[Vec<u8>]) -> Result<(bool, usize), String> {
    let name = case["name"].as_str().unwrap_or("?");
    let at = |e: String| format!("{where_} {name}: {e}");
    let public_key = vectors::hex(case, "publicKey").map_err(at)?;
    let r = vectors::hex(case, "r").map_err(at)?;
    let s = vectors::hex(case, "s").map_err(at)?;
    let message = vectors::hex(case, "message").map_err(at)?;
    let expected = vectors::boolean(case, "solanaAccepts").map_err(at)?;
    let verifier = vectors::boolean(case, "verifierAccepts").map_err(at)?;

    let actual = solana_accepts(&public_key, &r, &s, &message);
    let mut mismatches = 0;
    if actual != expected {
        mismatches += 1;
        eprintln!("MISMATCH {where_} {name}: the file says solanaAccepts = {expected}, solana-signature says {actual}");
    }
    let wanted = verifier_must_accept(actual, &public_key, refused);
    if verifier != wanted {
        mismatches += 1;
        eprintln!("MISMATCH {where_} {name}: the file says verifierAccepts = {verifier}, the two documented differences give {wanted}");
    }
    if verifier && !actual {
        // Never reached when the two checks above pass. Kept as its own line
        // because it is the one result that must never happen.
        eprintln!("UNSAFE {where_} {name}: the contract is expected to accept what Solana rejects");
    }
    Ok((actual, mismatches))
}

/// Checks every case of every file in `dir`.
pub fn check_dir(dir: &Path) -> Result<Report, String> {
    let edge = vectors::read(&dir.join("edge-cases.json"))?;
    let refused = vectors::array(&edge, "edge-cases.json", "keysWithDegenerateTable")?
        .iter()
        .map(|key| {
            key.as_str()
                .ok_or_else(|| String::from("keysWithDegenerateTable: not a string"))
                .and_then(vectors::unhex)
        })
        .collect::<Result<Vec<_>, _>>()?;
    if refused.len() != 14 {
        return Err(format!(
            "edge-cases.json: {} refused keys, expected 14",
            refused.len()
        ));
    }

    let mut report = Report {
        checked: 0,
        mismatches: 0,
    };
    for (file, arrays) in ARRAYS {
        let json = vectors::read(&dir.join(file))?;
        for array in *arrays {
            let cases = vectors::array(&json, file, array)?;
            let mut accepted = 0;
            let mut stricter = 0;
            let mut mismatches = 0;
            for case in cases {
                let (solana, wrong) = check_case(&format!("{file} {array}"), case, &refused)?;
                accepted += usize::from(solana);
                stricter += usize::from(solana && !vectors::boolean(case, "verifierAccepts")?);
                mismatches += wrong;
            }
            println!(
                "{file:<22} {array:<16} {:>3} cases, solana-signature accepts {accepted:>3}, the contract is stricter in {stricter:>2}, mismatches {mismatches}",
                cases.len()
            );
            report.checked += cases.len();
            report.mismatches += mismatches;
        }
    }
    Ok(report)
}

/// Entry point of the mode. `arguments` is what follows `ed25519`.
pub fn run(arguments: &[String]) -> Result<Report, String> {
    match arguments {
        [dir] => check_dir(Path::new(dir)),
        _ => Err(String::from(
            "ed25519 takes one argument: the folder vectors/ed25519",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// RFC 8032, section 7.1, TEST 1: the empty message.
    const KEY: &str = "0xd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const R: &str = "0xe5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155";
    const S: &str = "0x5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";

    fn bytes(text: &str) -> Vec<u8> {
        vectors::unhex(text).unwrap()
    }

    #[test]
    fn accepts_the_rfc_vector() {
        assert!(solana_accepts(&bytes(KEY), &bytes(R), &bytes(S), &[]));
    }

    #[test]
    fn rejects_a_changed_message_and_bad_lengths() {
        assert!(!solana_accepts(&bytes(KEY), &bytes(R), &bytes(S), &[0]));
        assert!(!solana_accepts(
            &bytes(KEY),
            &bytes(R)[..31],
            &bytes(S),
            &[]
        ));
        assert!(!solana_accepts(
            &bytes(KEY)[..31],
            &bytes(R),
            &bytes(S),
            &[]
        ));
    }

    /// The strict rule, not ZIP-215: a small-order key is rejected even when
    /// the plain equation holds. Key of order 1 (the identity), R = B, S = 1:
    /// [1]B = B + [h]identity for every h.
    #[test]
    fn rejects_a_small_order_key_whose_equation_holds() {
        let identity = bytes("0x0100000000000000000000000000000000000000000000000000000000000000");
        let base = bytes("0x5866666666666666666666666666666666666666666666666666666666666666");
        let one = bytes("0x0100000000000000000000000000000000000000000000000000000000000000");
        assert!(!solana_accepts(&identity, &base, &one, b"any message"));
    }

    #[test]
    fn y_of_p_or_more_is_recognised() {
        let mut p = FIELD_PRIME_LE.to_vec();
        assert!(y_is_not_reduced(&p), "p");
        p[31] |= 0x80;
        assert!(y_is_not_reduced(&p), "p with the sign bit set");
        p[0] = 0xec;
        assert!(!y_is_not_reduced(&p), "p - 1");
        p[0] = 0xee;
        assert!(y_is_not_reduced(&p), "p + 1");
        assert!(!y_is_not_reduced(&bytes(KEY)));
    }

    #[test]
    fn a_wrong_expected_result_is_a_mismatch() {
        let good = json!({"name": "t", "publicKey": KEY, "r": R, "s": S, "message": "0x",
            "solanaAccepts": true, "verifierAccepts": true});
        assert_eq!(check_case("test", &good, &[]).unwrap(), (true, 0));

        let wrong = json!({"name": "t", "publicKey": KEY, "r": R, "s": S, "message": "0x",
            "solanaAccepts": false, "verifierAccepts": false});
        assert_eq!(check_case("test", &wrong, &[]).unwrap(), (true, 2));

        // A refused key: Solana accepts, the contract must not.
        let refused = [bytes(KEY)];
        assert_eq!(check_case("test", &good, &refused).unwrap(), (true, 1));
        let stricter = json!({"name": "t", "publicKey": KEY, "r": R, "s": S, "message": "0x",
            "solanaAccepts": true, "verifierAccepts": false});
        assert_eq!(check_case("test", &stricter, &refused).unwrap(), (true, 0));

        // The contract may never be expected to accept what Solana rejects.
        let unsafe_case = json!({"name": "t", "publicKey": KEY, "r": R, "s": S, "message": "0x00",
            "solanaAccepts": false, "verifierAccepts": true});
        assert_eq!(check_case("test", &unsafe_case, &[]).unwrap(), (false, 1));
    }

    /// The committed vector files, read from the repository.
    #[test]
    fn the_committed_vectors_match_solana() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/ed25519");
        let report = check_dir(&dir).unwrap();
        assert_eq!(report.mismatches, 0);
        assert_eq!(report.checked, 176);
    }
}
