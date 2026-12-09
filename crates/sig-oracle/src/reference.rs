//! The signature checker's rules, written a second time.
//!
//! This module is a checker of its own, written in Rust from
//! spec/signature-checker.md, sections 1, 4, 5, 6 and 9. It shares no code
//! with the contract in contracts/evm/src/sig/. The tests compare the two:
//! the contract must give this module's answer for every vector and for
//! every case of the fuzz corpus.
//!
//! The ed25519 rule itself is not written again here. Rule 20 calls Solana's
//! own `Signature::verify` (solana-signature 3.6.0) and adds the two refusals
//! of section 9 of the note.

use crate::ed25519::{solana_accepts, y_is_not_reduced};
use sha3::{Digest, Keccak256};

/// The longest signed transaction the checker accepts (rule 1).
pub const MAX_TX_LENGTH: usize = 964;

/// MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr
pub const MEMO_PROGRAM: [u8; 32] = [
    0x05, 0x4a, 0x53, 0x5a, 0x99, 0x29, 0x21, 0x06, 0x4d, 0x24, 0xe8, 0x71, 0x60, 0xda, 0x38, 0x7c,
    0x7c, 0x35, 0xb5, 0xdd, 0xbc, 0x92, 0xbb, 0x81, 0xe4, 0x1f, 0xa8, 0x40, 0x41, 0x05, 0x44, 0x8d,
];

/// ComputeBudget111111111111111111111111111111
pub const BUDGET_PROGRAM: [u8; 32] = [
    0x03, 0x06, 0x46, 0x6f, 0xe5, 0x21, 0x17, 0x32, 0xff, 0xec, 0xad, 0xba, 0x72, 0xc3, 0x9b, 0xe7,
    0xbc, 0x8c, 0xe5, 0xbb, 0xc5, 0xf7, 0x12, 0x6b, 0x2c, 0x43, 0x9b, 0x3a, 0x40, 0x00, 0x00, 0x00,
];

/// The fourteen keys of section 9 of the note. The checker refuses them
/// although Solana accepts a valid signature by them. As hex, in the order
/// of the note.
pub const REFUSED_KEYS: [&str; 14] = [
    "5866666666666666666666666666666666666666666666666666666666666666",
    "58666666666666666666666666666666666666666666666666666666666666e6",
    "c9a3f86aae465f0e56513864510f3997561fa2c9e85ea21dc2292309f3cd6022",
    "d4b4f5784868c3020403246717ec169ff79e26608ea126a1ab69ee77d1b16712",
    "ac1999070321b2c6309cc8e31aa89a8b3baa75b5f8febf47855555a3e744bcf0",
    "ac1999070321b2c6309cc8e31aa89a8b3baa75b5f8febf47855555a3e744bc70",
    "cb4269bd5ec3fbfb90bd3d1a992a667eb6976a8b72c0006df95ffd03a12cdfb5",
    "a57766449a934461866051263c8785663857640e5a32d702f21e085bc31a0283",
    "a57766449a934461866051263c8785663857640e5a32d702f21e085bc31a0203",
    "1647882d2be18721a0953ecee003dc765fbd1b0bf0a5370ba29a1599c952cf56",
    "9599999999999999999999999999999999999999999999999999999999999999",
    "41e666f8fcde4d39cf63371ce5576574c4558a4a070140b87aaaaa5c18bb430f",
    "41e666f8fcde4d39cf63371ce5576574c4558a4a070140b87aaaaa5c18bb438f",
    "22bd9642a13c04046f42c2e566d59981496895748d3fff9206a002fc5ed3204a",
];

/// The nineteen errors of the note, in the order of their rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Error {
    TxTooLarge,
    TxTruncated,
    UnsupportedVersion,
    NoSignatures,
    SignatureCountMismatch,
    BadHeader,
    BadKeyCount,
    BadCompactU16,
    BadProgramIndex,
    BadAccountIndex,
    InstructionNotAllowed,
    BadComputeBudget,
    DuplicateComputeBudget,
    MultipleMemos,
    NoMemo,
    LookupsNotAllowed,
    TrailingBytes,
    OwnerNotSigner,
    BadSignature,
}

impl Error {
    #[cfg(test)]
    pub const ALL: [Error; 19] = [
        Error::TxTooLarge,
        Error::TxTruncated,
        Error::UnsupportedVersion,
        Error::NoSignatures,
        Error::SignatureCountMismatch,
        Error::BadHeader,
        Error::BadKeyCount,
        Error::BadCompactU16,
        Error::BadProgramIndex,
        Error::BadAccountIndex,
        Error::InstructionNotAllowed,
        Error::BadComputeBudget,
        Error::DuplicateComputeBudget,
        Error::MultipleMemos,
        Error::NoMemo,
        Error::LookupsNotAllowed,
        Error::TrailingBytes,
        Error::OwnerNotSigner,
        Error::BadSignature,
    ];

    /// The name of the Solidity error.
    pub fn name(self) -> &'static str {
        match self {
            Error::TxTooLarge => "TxTooLarge",
            Error::TxTruncated => "TxTruncated",
            Error::UnsupportedVersion => "UnsupportedVersion",
            Error::NoSignatures => "NoSignatures",
            Error::SignatureCountMismatch => "SignatureCountMismatch",
            Error::BadHeader => "BadHeader",
            Error::BadKeyCount => "BadKeyCount",
            Error::BadCompactU16 => "BadCompactU16",
            Error::BadProgramIndex => "BadProgramIndex",
            Error::BadAccountIndex => "BadAccountIndex",
            Error::InstructionNotAllowed => "InstructionNotAllowed",
            Error::BadComputeBudget => "BadComputeBudget",
            Error::DuplicateComputeBudget => "DuplicateComputeBudget",
            Error::MultipleMemos => "MultipleMemos",
            Error::NoMemo => "NoMemo",
            Error::LookupsNotAllowed => "LookupsNotAllowed",
            Error::TrailingBytes => "TrailingBytes",
            Error::OwnerNotSigner => "OwnerNotSigner",
            Error::BadSignature => "BadSignature",
        }
    }
}

/// What the checker returns when it accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Accepted {
    /// keccak256 of the data of the one Memo instruction.
    pub memo_hash: [u8; 32],
    /// keccak256 of all of the signed transaction.
    pub tx_hash: [u8; 32],
}

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&Keccak256::digest(data));
    out
}

/// True for one of the fourteen keys of `REFUSED_KEYS`.
pub fn is_refused_key(key: &[u8; 32]) -> bool {
    let text: String = key.iter().map(|byte| format!("{byte:02x}")).collect();
    REFUSED_KEYS.contains(&text.as_str())
}

/// The bytes, read from left to right. Every read checks the length first:
/// rule 2.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    /// Rule 2 for a field of `count` bytes.
    fn need(&self, count: usize) -> Result<(), Error> {
        if count > self.bytes.len() - self.at {
            Err(Error::TxTruncated)
        } else {
            Ok(())
        }
    }

    fn byte(&mut self) -> Result<u8, Error> {
        self.need(1)?;
        self.at += 1;
        Ok(self.bytes[self.at - 1])
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8], Error> {
        self.need(count)?;
        self.at += count;
        Ok(&self.bytes[self.at - count..self.at])
    }

    /// A length: the compact-u16 of section 1 of the note. Rule 2, then
    /// rule 11.
    fn length(&mut self) -> Result<usize, Error> {
        let first = self.byte()?;
        if first & 0x80 == 0 {
            return Ok(usize::from(first));
        }
        let second = self.byte()?;
        if second == 0 || second & 0x80 != 0 {
            return Err(Error::BadCompactU16);
        }
        Ok(usize::from(first & 0x7f) | usize::from(second) << 7)
    }
}

/// The checker: rules 1 to 20 in the order section 6 of the note fixes.
pub fn check(owner: &[u8; 32], signed_tx: &[u8]) -> Result<Accepted, Error> {
    // Rule 1.
    if signed_tx.len() > MAX_TX_LENGTH {
        return Err(Error::TxTooLarge);
    }
    let mut reader = Reader {
        bytes: signed_tx,
        at: 0,
    };

    // The signature count: rule 2, then rules 3 and 4. Then the signatures.
    let signature_count = reader.byte()?;
    if signature_count & 0x80 != 0 {
        return Err(Error::UnsupportedVersion);
    }
    if signature_count == 0 {
        return Err(Error::NoSignatures);
    }
    let signatures = reader.take(64 * usize::from(signature_count))?;
    let message = &signed_tx[reader.at..];

    // Message byte 0: rule 2, then rule 5.
    reader.need(1)?;
    let mut version_zero = false;
    if message[0] & 0x80 != 0 {
        if message[0] != 0x80 {
            return Err(Error::UnsupportedVersion);
        }
        version_zero = true;
        reader.at += 1;
    }

    // The three header bytes: rule 2 for all three, then rules 6 and 7.
    let header = reader.take(3)?;
    let (signer_count, readonly_signed, readonly_unsigned) = (header[0], header[1], header[2]);
    if signer_count != signature_count {
        return Err(Error::SignatureCountMismatch);
    }
    if readonly_signed >= signer_count {
        return Err(Error::BadHeader);
    }

    // The key count: rule 2, then rules 8, 9 and 10. Then the keys and the
    // recent blockhash.
    let key_count = reader.byte()?;
    if key_count == 0 || key_count & 0x80 != 0 {
        return Err(Error::BadKeyCount);
    }
    if key_count < signer_count {
        return Err(Error::BadHeader);
    }
    if readonly_unsigned > key_count - signer_count {
        return Err(Error::BadHeader);
    }
    let keys: Vec<&[u8]> = reader
        .take(32 * usize::from(key_count))?
        .chunks(32)
        .collect();
    reader.take(32)?;

    // The instructions.
    let instruction_count = reader.length()?;
    let mut memo: Option<&[u8]> = None;
    let mut kinds_seen = [false; 5];
    for _ in 0..instruction_count {
        // Read to its end first: rules 2, 11, 12 and 13.
        let program = reader.byte()?;
        if program == 0 || program >= key_count {
            return Err(Error::BadProgramIndex);
        }
        let account_count = reader.length()?;
        let accounts = reader.take(account_count)?;
        if accounts.iter().any(|&index| index >= key_count) {
            return Err(Error::BadAccountIndex);
        }
        let data_length = reader.length()?;
        let data = reader.take(data_length)?;

        // Then what it is for: rules 14a, 14b, 14c and 15. By key bytes.
        let key = keys[usize::from(program)];
        if key == MEMO_PROGRAM {
            if memo.is_some() {
                return Err(Error::MultipleMemos);
            }
            memo = Some(data);
        } else if key == BUDGET_PROGRAM {
            let exact_length = match data.first() {
                Some(1) | Some(2) | Some(4) => 5,
                Some(3) => 9,
                _ => return Err(Error::BadComputeBudget),
            };
            if account_count != 0 || data.len() != exact_length {
                return Err(Error::BadComputeBudget);
            }
            let kind = usize::from(data[0]);
            if kinds_seen[kind] {
                return Err(Error::DuplicateComputeBudget);
            }
            kinds_seen[kind] = true;
        } else {
            return Err(Error::InstructionNotAllowed);
        }
    }
    // Rule 16.
    let memo = memo.ok_or(Error::NoMemo)?;
    // Rule 17.
    if version_zero && reader.byte()? != 0 {
        return Err(Error::LookupsNotAllowed);
    }
    // Rule 18.
    if reader.at != signed_tx.len() {
        return Err(Error::TrailingBytes);
    }

    // Rule 19: the first signer key that equals the owner.
    let index = keys
        .iter()
        .take(usize::from(signer_count))
        .position(|key| *key == owner)
        .ok_or(Error::OwnerNotSigner)?;
    // Rule 20: Solana's rule, and the two refusals of section 9.
    let signature = &signatures[64 * index..64 * index + 64];
    if is_refused_key(owner)
        || y_is_not_reduced(owner)
        || !solana_accepts(owner, &signature[..32], &signature[32..], message)
    {
        return Err(Error::BadSignature);
    }
    Ok(Accepted {
        memo_hash: keccak256(memo),
        tx_hash: keccak256(signed_tx),
    })
}

/// Why the checker may reject bytes that Solana accepts: the rule of the
/// note that explains it, or `None` if no rule does.
///
/// The note lists the reasons in section 7. They are the rules marked "Ours"
/// in section 6. Any other disagreement in this direction is a defect in the
/// note or in this module.
pub fn stricter_rule(
    error: Error,
    owner: &[u8; 32],
    signed_tx: &[u8],
    has_lookups: bool,
    is_v1: bool,
) -> Option<&'static str> {
    match error {
        // Solana's limit is 1232 bytes.
        Error::TxTooLarge if signed_tx.len() > MAX_TX_LENGTH => Some("1"),
        // Solana reads a first byte of 0x81 as Transaction V1.
        Error::UnsupportedVersion if is_v1 => Some("3, Transaction V1"),
        // In a version 0 transaction with lookups, an index may point at a
        // looked-up account. The checker meets the index before the lookups.
        Error::BadAccountIndex if has_lookups => Some("13, with lookups"),
        Error::InstructionNotAllowed => Some("14a"),
        Error::BadComputeBudget => Some("14b"),
        Error::DuplicateComputeBudget => Some("14c"),
        Error::MultipleMemos => Some("15"),
        Error::NoMemo => Some("16"),
        Error::LookupsNotAllowed => Some("17"),
        Error::BadSignature if is_refused_key(owner) => Some("20, refused key"),
        Error::BadSignature if y_is_not_reduced(owner) => {
            Some("20, owner key not in standard form")
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vectors;
    use std::path::Path;

    #[test]
    fn empty_input_is_truncated() {
        assert_eq!(check(&[0u8; 32], &[]), Err(Error::TxTruncated));
    }

    #[test]
    fn the_size_limit_comes_first() {
        assert_eq!(check(&[0u8; 32], &[0x81; 965]), Err(Error::TxTooLarge));
        assert_eq!(
            check(&[0u8; 32], &[0x81; 964]),
            Err(Error::UnsupportedVersion)
        );
        assert_eq!(check(&[0u8; 32], &[0]), Err(Error::NoSignatures));
    }

    #[test]
    fn the_names_are_distinct() {
        let mut names: Vec<&str> = Error::ALL.iter().map(|e| e.name()).collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), 19);
    }

    /// The list here is the list the ed25519 vectors carry, which the vector
    /// script derives.
    #[test]
    fn the_refused_keys_are_the_ones_of_the_ed25519_vectors() {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/ed25519/edge-cases.json");
        let json = vectors::read(&path).unwrap();
        let listed: Vec<String> =
            vectors::array(&json, "edge-cases.json", "keysWithDegenerateTable")
                .unwrap()
                .iter()
                .map(|key| key.as_str().unwrap().trim_start_matches("0x").to_string())
                .collect();
        assert_eq!(listed, REFUSED_KEYS);
    }
}
