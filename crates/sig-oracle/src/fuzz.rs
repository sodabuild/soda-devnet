//! Mode `fuzz`: a corpus of signed transactions for the differential test of
//! the signature checker.
//!
//! Each case is made from a seed and a case number, so the same command
//! always writes the same file. A case is a valid transaction in one of the
//! shapes the checker allows, or a changed copy of one: flipped bits, cut
//! bytes, lengths written another way, swapped or forged signatures,
//! small-order points, added instructions, a second memo, and so on.
//!
//! The generator does not decide what the checker must answer. Three
//! independent things are computed for every case, from the bytes alone:
//!
//! - `solana`: Solana's own answer (`solana::ask`).
//! - `expected`: the checker's rules written a second time in Rust
//!   (`reference::check`), with Solana's own `Signature::verify` for the
//!   signature.
//! - `stricterThanSolana`: where the rules reject and Solana accepts, the
//!   rule of the note that explains it (`reference::stricter_rule`).
//!
//! Two results stop the run with a failure: a case the rules accept and
//! Solana rejects, and a case the rules reject and Solana accepts with no
//! rule to explain it. The Foundry test then runs the contract over the file
//! and fails on any case where the contract does not give `expected`.
//!
//! EVERY TRANSACTION HERE IS SYNTHETIC. No wallet signed one. Every key is
//! derived from the public seed. Never send funds to them.

use crate::{
    reference::{self, Accepted, Error, BUDGET_PROGRAM, MEMO_PROGRAM},
    rng::Rng,
    signer::{self, Signer},
    solana::{self, Answer},
    tx::{expected_word, hex0x},
    Report,
};
use curve25519_dalek::scalar::Scalar;
use serde_json::json;
use std::{collections::BTreeMap, fs, path::Path};

/// The seed of the committed sample and of the run CI makes.
pub const DEFAULT_SEED: u64 = 20261208;

/// The old Memo program, Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo.
const MEMO_V1_PROGRAM: [u8; 32] = [
    0x05, 0x4a, 0x53, 0x50, 0xf8, 0x5d, 0xc8, 0x82, 0xd6, 0x14, 0xa5, 0x56, 0x72, 0x78, 0x8a, 0x29,
    0x6d, 0xdf, 0x1e, 0xab, 0xab, 0xd0, 0xa6, 0x06, 0x78, 0x88, 0x49, 0x32, 0xf4, 0xee, 0xf6, 0xa0,
];

// ------------------------------------------------------------- the model

/// A length the way Solana writes it: a compact-u16 in its shortest form.
fn compact(value: usize) -> Vec<u8> {
    if value < 0x80 {
        vec![value as u8]
    } else if value < 0x4000 {
        vec![0x80 | (value & 0x7f) as u8, (value >> 7) as u8]
    } else {
        vec![
            0x80 | (value & 0x7f) as u8,
            0x80 | ((value >> 7) & 0x7f) as u8,
            (value >> 14) as u8,
        ]
    }
}

#[derive(Clone)]
struct Instruction {
    program: u8,
    accounts: Vec<u8>,
    data: Vec<u8>,
    /// The bytes of the two lengths, where a case writes them another way
    /// than the shortest form of the true length.
    account_count: Option<Vec<u8>>,
    data_length: Option<Vec<u8>>,
}

impl Instruction {
    fn new(program: u8, accounts: Vec<u8>, data: Vec<u8>) -> Instruction {
        Instruction {
            program,
            accounts,
            data,
            account_count: None,
            data_length: None,
        }
    }
}

/// One transaction before it is written as bytes. A valid one first; the
/// mutations then change fields.
#[derive(Clone)]
struct Model {
    version_zero: bool,
    /// The byte in front of a version 0 message. 0x80 unless a case changes
    /// it.
    version_byte: u8,
    /// One for each signature, in order. Signer i signs for key i.
    signers: Vec<Signer>,
    /// The signature count byte, where a case writes another than the number
    /// of signers.
    signature_count: Option<u8>,
    /// Which signer is the owner.
    owner: usize,
    header: [u8; 3],
    /// Every account key. The first keys are the signers' keys unless a case
    /// replaces one.
    keys: Vec<[u8; 32]>,
    /// The key count bytes, where a case writes another than the number of
    /// keys.
    key_count: Option<Vec<u8>>,
    blockhash: [u8; 32],
    instructions: Vec<Instruction>,
    instruction_count: Option<Vec<u8>>,
    /// What follows the instructions. For version 0: the lookup count and
    /// the lookups. Empty for legacy.
    tail: Vec<u8>,
    /// Where the Memo program key is, and the ComputeBudget key if any.
    memo_key: u8,
    budget_key: Option<u8>,
    /// Signatures to put in place of the signers' own, by position.
    forged: Vec<(usize, [u8; 64])>,
}

impl Model {
    fn message(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.version_zero {
            out.push(self.version_byte);
        }
        out.extend(self.header);
        match &self.key_count {
            Some(bytes) => out.extend(bytes),
            None => out.push(self.keys.len() as u8),
        }
        for key in &self.keys {
            out.extend(key);
        }
        out.extend(self.blockhash);
        match &self.instruction_count {
            Some(bytes) => out.extend(bytes),
            None => out.extend(compact(self.instructions.len())),
        }
        for instruction in &self.instructions {
            out.push(instruction.program);
            match &instruction.account_count {
                Some(bytes) => out.extend(bytes),
                None => out.extend(compact(instruction.accounts.len())),
            }
            out.extend(&instruction.accounts);
            match &instruction.data_length {
                Some(bytes) => out.extend(bytes),
                None => out.extend(compact(instruction.data.len())),
            }
            out.extend(&instruction.data);
        }
        out.extend(&self.tail);
        out
    }

    /// The length of the signed transaction, without signing.
    fn length(&self) -> usize {
        1 + 64 * self.signers.len() + self.message().len()
    }

    /// The signed transaction: every signer signs the message.
    fn signed(&self) -> Vec<u8> {
        let message = self.message();
        let mut out = vec![self.signature_count.unwrap_or(self.signers.len() as u8)];
        for (position, signer) in self.signers.iter().enumerate() {
            match self.forged.iter().find(|(at, _)| *at == position) {
                Some((_, signature)) => out.extend(signature),
                None => out.extend(signer.sign(&message)),
            }
        }
        out.extend(message);
        out
    }

    fn owner_key(&self) -> [u8; 32] {
        self.keys[self.owner]
    }

    fn memo_position(&self) -> Option<usize> {
        self.instructions
            .iter()
            .position(|instruction| instruction.program == self.memo_key)
    }

    /// The index of a ComputeBudget program key, adding the key if the
    /// transaction has none.
    fn budget_key_or_add(&mut self) -> u8 {
        if let Some(index) = self.budget_key {
            return index;
        }
        self.keys.push(BUDGET_PROGRAM);
        let index = (self.keys.len() - 1) as u8;
        self.budget_key = Some(index);
        index
    }
}

/// The data of a ComputeBudget instruction of this kind, with a random
/// number.
fn budget_data(rng: &mut Rng, kind: u8) -> Vec<u8> {
    let mut data = vec![kind];
    data.extend(rng.bytes(if kind == 3 { 8 } else { 4 }));
    data
}

/// Memo bytes: mostly printable text, as an approval is.
fn memo_bytes(rng: &mut Rng, length: usize) -> Vec<u8> {
    let mut data = rng.bytes(length);
    if rng.chance(7, 10) {
        for byte in &mut data {
            *byte = 0x20 + *byte % 0x5f;
        }
    }
    data
}

/// A valid transaction in one of the shapes the checker allows: legacy or
/// version 0, one to four signers with the owner at any signer position,
/// ComputeBudget instructions of any subset of the four kinds in any order
/// around the one Memo instruction, keys no instruction uses, and a memo of
/// any length that fits.
fn valid_model(rng: &mut Rng) -> Model {
    let signer_count = match rng.below(20) {
        0..=11 => 1,
        12..=16 => 2,
        17..=18 => 3,
        _ => 4,
    };
    let signers: Vec<Signer> = (0..signer_count)
        .map(|_| Signer::from_seed(&rng.array32()))
        .collect();
    let owner = rng.below(signer_count);

    let mut kinds: Vec<u8> = (1..=4u8).filter(|_| rng.chance(1, 3)).collect();
    rng.shuffle(&mut kinds);
    let unused = match rng.below(20) {
        0..=13 => 0,
        14..=18 => rng.between(1, 3),
        _ => rng.between(4, 6),
    };

    // The keys that do not sign, in a random order: the Memo program, the
    // ComputeBudget program if an instruction needs it (and sometimes when
    // none does), and keys no instruction uses.
    #[derive(Clone, Copy, PartialEq)]
    enum Slot {
        Memo,
        Budget,
        Unused,
    }
    let mut slots = vec![Slot::Memo];
    if !kinds.is_empty() || rng.chance(1, 8) {
        slots.push(Slot::Budget);
    }
    slots.extend(std::iter::repeat_n(Slot::Unused, unused));
    rng.shuffle(&mut slots);
    let mut keys: Vec<[u8; 32]> = signers.iter().map(|signer| signer.public).collect();
    let mut memo_key = 0;
    let mut budget_key = None;
    for slot in &slots {
        let index = keys.len() as u8;
        keys.push(match slot {
            Slot::Memo => {
                memo_key = index;
                MEMO_PROGRAM
            }
            Slot::Budget => {
                budget_key = Some(index);
                BUDGET_PROGRAM
            }
            Slot::Unused => rng.array32(),
        });
    }
    let key_count = keys.len();

    let account_count = match rng.below(20) {
        0..=3 => 0,
        4..=13 => 1,
        14..=16 => rng.between(2, 4),
        17..=18 => rng.between(5, 40),
        _ => rng.between(41, 300),
    };
    let accounts: Vec<u8> = (0..account_count)
        .map(|_| {
            if rng.chance(3, 5) {
                rng.below(signer_count) as u8
            } else {
                rng.below(key_count) as u8
            }
        })
        .collect();
    let memo_length = match rng.below(100) {
        0..=2 => 0,
        3..=14 => rng.between(1, 127),
        15..=19 => rng.between(128, 327),
        20..=74 => rng.between(328, 564),
        75..=89 => rng.between(565, 793),
        _ => 1200, // cut below to what fits: a transaction of exactly 964 bytes
    };

    let mut instructions: Vec<Instruction> = kinds
        .iter()
        .map(|&kind| {
            Instruction::new(
                budget_key.expect("a key for the kinds"),
                vec![],
                budget_data(rng, kind),
            )
        })
        .collect();
    let memo_at = rng.below(instructions.len() + 1);
    instructions.insert(
        memo_at,
        Instruction::new(memo_key, accounts, memo_bytes(rng, memo_length)),
    );

    let version_zero = rng.chance(1, 2);
    let mut model = Model {
        version_zero,
        version_byte: 0x80,
        signature_count: None,
        header: [
            signer_count as u8,
            rng.below(signer_count) as u8,
            rng.below(slots.len() + 1) as u8,
        ],
        signers,
        owner,
        keys,
        key_count: None,
        blockhash: rng.array32(),
        instructions,
        instruction_count: None,
        tail: if version_zero { vec![0] } else { vec![] },
        memo_key,
        budget_key,
        forged: vec![],
    };

    // Shorten the memo, then its account list, until the whole fits.
    loop {
        let length = model.length();
        if length <= reference::MAX_TX_LENGTH {
            break;
        }
        let excess = length - reference::MAX_TX_LENGTH;
        let memo = &mut model.instructions[memo_at];
        if !memo.data.is_empty() {
            let keep = memo.data.len().saturating_sub(excess);
            memo.data.truncate(keep);
        } else {
            let keep = memo.accounts.len().saturating_sub(excess);
            memo.accounts.truncate(keep);
        }
    }
    model
}

/// Shortens the memo, then its account list, until the transaction is at
/// least `room` bytes under the size limit.
fn leave_room(model: &mut Model, room: usize) {
    let Some(at) = model.memo_position() else {
        return;
    };
    let limit = reference::MAX_TX_LENGTH - room;
    while model.length() > limit {
        let excess = model.length() - limit;
        let memo = &mut model.instructions[at];
        if !memo.data.is_empty() {
            let keep = memo.data.len().saturating_sub(excess);
            memo.data.truncate(keep);
        } else if !memo.accounts.is_empty() {
            let keep = memo.accounts.len().saturating_sub(excess);
            memo.accounts.truncate(keep);
        } else {
            return;
        }
    }
}

// --------------------------------------------------------- the mutations

/// The kinds of changed copies, each with its weight.
const MUTATIONS: &[(&str, usize)] = &[
    ("bit-flip", 8),
    ("byte-set", 5),
    ("truncate", 6),
    ("append", 3),
    ("bit-flip-resigned", 10),
    ("byte-set-resigned", 6),
    ("length-alias", 6),
    ("length-off", 6),
    ("extra-memo", 5),
    ("other-program", 5),
    ("budget-malformed", 8),
    ("budget-duplicate", 5),
    ("no-memo", 3),
    ("lookups", 6),
    ("owner-not-signer", 4),
    ("signature-swap", 4),
    ("signature-edge", 8),
    ("small-order-owner", 4),
    ("refused-owner", 4),
    ("owner-not-reduced", 2),
    ("header", 6),
    ("header-cut", 3),
    ("version", 4),
    ("too-large", 4),
    ("bad-index", 5),
    ("duplicate-keys", 5),
    ("garbage", 4),
    ("other-signature-bad", 3),
    ("trailing-resigned", 2),
];

/// One case: what kind it is, the owner to check with, and the bytes.
pub struct Case {
    pub kind: String,
    pub owner: [u8; 32],
    pub signed_tx: Vec<u8>,
}

/// Signs the message part of `signed_tx` again with every signer, in place.
/// Used after a change to the message, so that the change meets the rules
/// with valid signatures on it.
fn resign(signed_tx: &mut [u8], signers: &[Signer]) {
    let message_start = 1 + 64 * signers.len();
    if signed_tx.len() < message_start {
        return;
    }
    let message = signed_tx[message_start..].to_vec();
    for (position, signer) in signers.iter().enumerate() {
        signed_tx[1 + 64 * position..65 + 64 * position].copy_from_slice(&signer.sign(&message));
    }
}

/// A length written in a form the checker must refuse. `form` picks one.
fn aliased(value: usize, form: usize) -> Vec<u8> {
    let low = 0x80 | (value & 0x7f) as u8;
    let high = ((value >> 7) & 0x7f) as u8;
    match form {
        // A second byte of zero: a longer way to write a value below 128.
        0 => vec![low, 0x00],
        // Three bytes, the third zero.
        1 => vec![low, 0x80 | high, 0x00],
        // Three bytes for a value of 16384 or more.
        2 => vec![low, 0x80 | high, 0x01],
        // A second byte with its top bit set, and nothing after it.
        _ => vec![low, 0x80 | high],
    }
}

fn mutate(rng: &mut Rng, kind: &str, mut model: Model) -> Case {
    let mut owner = model.owner_key();
    let key_count = model.keys.len() as u8;
    let signer_count = model.signers.len();
    let message_start = 1 + 64 * signer_count;

    let signed_tx = match kind {
        "bit-flip" => {
            let mut bytes = model.signed();
            let at = rng.below(bytes.len());
            bytes[at] ^= 1 << rng.below(8);
            bytes
        }
        "byte-set" => {
            let mut bytes = model.signed();
            let at = rng.below(bytes.len());
            bytes[at] = rng.byte();
            bytes
        }
        "truncate" => {
            let mut bytes = model.signed();
            let keep = if rng.chance(1, 4) {
                bytes.len() - 1
            } else {
                rng.below(bytes.len())
            };
            bytes.truncate(keep);
            bytes
        }
        "append" => {
            let mut bytes = model.signed();
            let extra = rng.between(1, 4);
            bytes.extend(rng.bytes(extra));
            bytes
        }
        "bit-flip-resigned" | "byte-set-resigned" => {
            let mut bytes = model.signed();
            let at = rng.between(message_start, bytes.len() - 1);
            if kind == "bit-flip-resigned" {
                bytes[at] ^= 1 << rng.below(8);
            } else {
                bytes[at] = rng.byte();
            }
            resign(&mut bytes, &model.signers);
            // The owner is whatever now sits at the owner's place.
            let key_at = bytes
                .len()
                .min(message_start + usize::from(model.version_zero) + 4 + 32 * model.owner);
            if bytes.len() >= key_at + 32 && rng.chance(1, 2) {
                owner.copy_from_slice(&bytes[key_at..key_at + 32]);
            }
            bytes
        }
        "length-alias" => {
            let form = rng.below(4);
            let which = rng.below(model.instructions.len() + 1);
            if which == model.instructions.len() {
                model.instruction_count = Some(aliased(model.instructions.len(), form));
            } else if rng.chance(1, 2) {
                let instruction = &mut model.instructions[which];
                instruction.account_count = Some(aliased(instruction.accounts.len(), form));
            } else {
                let instruction = &mut model.instructions[which];
                instruction.data_length = Some(aliased(instruction.data.len(), form));
            }
            model.signed()
        }
        "length-off" => {
            let delta = |rng: &mut Rng, value: usize| -> Vec<u8> {
                compact(match rng.below(4) {
                    0 => value + 1,
                    1 => value.saturating_sub(1),
                    2 => value + rng.between(2, 200),
                    _ => rng.below(300),
                })
            };
            let which = rng.below(model.instructions.len() + 1);
            if which == model.instructions.len() {
                model.instruction_count = Some(delta(rng, model.instructions.len()));
            } else if rng.chance(1, 2) {
                let value = model.instructions[which].accounts.len();
                model.instructions[which].account_count = Some(delta(rng, value));
            } else {
                let value = model.instructions[which].data.len();
                model.instructions[which].data_length = Some(delta(rng, value));
            }
            model.signed()
        }
        "extra-memo" => {
            // A second Memo instruction: through the same key, or through a
            // second copy of the Memo program key.
            let program = if rng.chance(1, 2) {
                model.memo_key
            } else {
                model.keys.push(MEMO_PROGRAM);
                key_count
            };
            let accounts = if rng.chance(1, 2) {
                vec![model.owner as u8]
            } else {
                vec![]
            };
            let length = rng.below(40);
            let extra = Instruction::new(program, accounts, memo_bytes(rng, length));
            let at = rng.below(model.instructions.len() + 1);
            model.instructions.insert(at, extra);
            model.signed()
        }
        "other-program" => {
            let program = match rng.below(5) {
                0 => [0u8; 32], // the System program
                1 => MEMO_V1_PROGRAM,
                2 => {
                    // The Memo program with one bit changed.
                    let mut key = MEMO_PROGRAM;
                    key[rng.below(32)] ^= 1 << rng.below(8);
                    key
                }
                3 => {
                    let mut key = BUDGET_PROGRAM;
                    key[rng.below(32)] ^= 1 << rng.below(8);
                    key
                }
                _ => rng.array32(),
            };
            // Sometimes a key that is already there: a signer other than
            // key 0, named as a program.
            let index = if signer_count > 1 && rng.chance(1, 6) {
                rng.between(1, signer_count - 1) as u8
            } else {
                model.keys.push(program);
                key_count
            };
            let accounts: Vec<u8> = (0..rng.below(3))
                .map(|_| rng.below(model.keys.len()) as u8)
                .collect();
            let length = rng.below(20);
            let extra = Instruction::new(index, accounts, rng.bytes(length));
            let at = rng.below(model.instructions.len() + 1);
            model.instructions.insert(at, extra);
            model.signed()
        }
        "budget-malformed" => {
            let program = model.budget_key_or_add();
            let kind_byte = *rng.pick(&[1u8, 2, 3, 4]);
            let mut bad = Instruction::new(program, vec![], budget_data(rng, kind_byte));
            match rng.below(8) {
                0 => bad.data.push(0),
                1 => {
                    bad.data.pop();
                }
                2 => bad.data.clear(),
                3 => bad.accounts.push(rng.below(model.keys.len()) as u8),
                4 => bad.data[0] = 0,
                5 => bad.data[0] = *rng.pick(&[5u8, 6, 0x7f, 0x80, 0xff]),
                // The kind of one form with the length of another.
                6 => {
                    bad.data = if kind_byte == 3 {
                        vec![3, 1, 0, 0, 0]
                    } else {
                        vec![kind_byte, 1, 0, 0, 0, 0, 0, 0, 0]
                    }
                }
                _ => bad.data.truncate(1),
            }
            // In place of an instruction of that kind if there is one, so
            // that only this rule is broken. Otherwise beside the others.
            let existing = model
                .instructions
                .iter()
                .position(|i| i.program == program && i.data.first() == Some(&kind_byte));
            match existing {
                Some(at) if rng.chance(2, 3) => model.instructions[at] = bad,
                _ => {
                    let at = rng.below(model.instructions.len() + 1);
                    model.instructions.insert(at, bad);
                }
            }
            model.signed()
        }
        "budget-duplicate" => {
            let program = model.budget_key_or_add();
            let present: Vec<u8> = model
                .instructions
                .iter()
                .filter(|i| i.program == program)
                .map(|i| i.data[0])
                .collect();
            let kind_byte = if present.is_empty() {
                let kind_byte = *rng.pick(&[1u8, 2, 3, 4]);
                model.instructions.push(Instruction::new(
                    program,
                    vec![],
                    budget_data(rng, kind_byte),
                ));
                kind_byte
            } else {
                *rng.pick(&present)
            };
            // The second one through the same key, or through a second copy
            // of the ComputeBudget program key.
            let second = if rng.chance(1, 3) {
                model.keys.push(BUDGET_PROGRAM);
                (model.keys.len() - 1) as u8
            } else {
                program
            };
            let at = rng.below(model.instructions.len() + 1);
            model.instructions.insert(
                at,
                Instruction::new(second, vec![], budget_data(rng, kind_byte)),
            );
            model.signed()
        }
        "no-memo" => {
            if rng.chance(1, 4) {
                model.instructions.clear();
            } else if let Some(at) = model.memo_position() {
                model.instructions.remove(at);
            }
            model.signed()
        }
        "lookups" => {
            model.version_zero = true;
            let lookup = |rng: &mut Rng| -> Vec<u8> {
                let mut bytes = rng.bytes(32);
                let writable = rng.between(1, 3);
                bytes.push(writable as u8);
                bytes.extend(rng.bytes(writable));
                let readonly = rng.below(3);
                bytes.push(readonly as u8);
                bytes.extend(rng.bytes(readonly));
                bytes
            };
            model.tail = match rng.below(8) {
                // One or two lookups that no instruction uses.
                0 | 1 => [vec![1], lookup(rng)].concat(),
                2 => [vec![2], lookup(rng), lookup(rng)].concat(),
                // A lookup, and the Memo instruction lists the first
                // looked-up account: index k.
                3 | 4 => {
                    if let Some(at) = model.memo_position() {
                        model.instructions[at].accounts.push(key_count);
                    }
                    [vec![1], lookup(rng)].concat()
                }
                // A count with nothing after it.
                5 => vec![rng.between(1, 3) as u8],
                // A count with its top bit set.
                6 => vec![0x80 | rng.below(4) as u8],
                // A lookup that names no account: Solana rejects it.
                _ => [vec![1], rng.bytes(32), vec![0, 0]].concat(),
            };
            model.signed()
        }
        "owner-not-signer" => {
            let others: Vec<[u8; 32]> = model.keys[signer_count..].to_vec();
            owner = if !others.is_empty() && rng.chance(2, 3) {
                *rng.pick(&others)
            } else {
                rng.array32()
            };
            model.signed()
        }
        "signature-swap" => {
            let mut bytes = model.signed();
            if signer_count > 1 {
                let other = (model.owner + rng.between(1, signer_count - 1)) % signer_count;
                let (a, b) = (1 + 64 * model.owner, 1 + 64 * other);
                for i in 0..64 {
                    bytes.swap(a + i, b + i);
                }
            } else {
                let stranger = Signer::from_seed(&rng.array32());
                let signature = stranger.sign(&bytes[message_start..]);
                bytes[1..65].copy_from_slice(&signature);
            }
            bytes
        }
        "signature-edge" => {
            let mut bytes = model.signed();
            let at = 1 + 64 * model.owner;
            let message = bytes[message_start..].to_vec();
            let small = signer::unhex32(rng.pick(&signer::SMALL_ORDER));
            match rng.below(9) {
                // S + L: the same number modulo L, written out of range.
                0 => {
                    if let Some(sum) = signer::plus_order(&bytes[at + 32..at + 64]) {
                        bytes[at + 32..at + 64].copy_from_slice(&sum);
                    }
                }
                1 => bytes[at + 32..at + 64].copy_from_slice(&signer::ORDER_LE),
                2 => bytes[at + 32..at + 64].fill(0),
                3 => bytes[at + 63] ^= 0x80,
                // A small-order R with the S of the honest signature.
                4 => bytes[at..at + 32].copy_from_slice(&small),
                // A small-order R with S = h * a. For an R that is the
                // identity the plain equation then holds. For the others it
                // holds only after multiplying by 8.
                5 | 6 => {
                    let h = signer::challenge(&small, &owner, &message);
                    let s = h * model.signers[model.owner].scalar();
                    bytes[at..at + 32].copy_from_slice(&small);
                    bytes[at + 32..at + 64].copy_from_slice(&s.to_bytes());
                }
                7 => bytes[at..at + 64].fill(0),
                // The other sign bit on R.
                _ => bytes[at + 31] ^= 0x80,
            }
            bytes
        }
        "small-order-owner" => {
            // A small-order key in the owner's place, with R = B and S = 1.
            // The recent blockhash is changed until h is a multiple of 8.
            // Then [h]A is the identity and the plain equation holds.
            let key = signer::unhex32(rng.pick(&signer::SMALL_ORDER));
            model.keys[model.owner] = key;
            owner = key;
            let base = signer::base_point();
            for _ in 0..200 {
                let h = signer::challenge(&base, &key, &model.message());
                if signer::low_three_bits(&h) == 0 {
                    break;
                }
                model.blockhash = rng.array32();
            }
            let mut forged = [0u8; 64];
            forged[..32].copy_from_slice(&base);
            forged[32..].copy_from_slice(&Scalar::ONE.to_bytes());
            model.forged.push((model.owner, forged));
            model.signed()
        }
        "refused-owner" => {
            // One of the fourteen refused keys as the owner, with a valid
            // signature. Solana accepts it.
            let refused = Signer::refused(rng.below(14));
            owner = refused.public;
            model.keys[model.owner] = refused.public;
            model.signers[model.owner] = refused;
            model.signed()
        }
        "owner-not-reduced" => {
            // A key whose y is written as p + j, for j from 0 to 18. Nobody
            // can sign for one, so the signature is the forgery above or
            // random bytes.
            let mut key = [0xffu8; 32];
            key[0] = 0xed + rng.below(19) as u8;
            key[31] = if rng.chance(1, 2) { 0x7f } else { 0xff };
            model.keys[model.owner] = key;
            owner = key;
            let mut forged = [0u8; 64];
            if rng.chance(1, 2) {
                forged[..32].copy_from_slice(&signer::base_point());
                forged[32] = 1;
            } else {
                rng.fill(&mut forged);
                forged[63] &= 0x0f;
            }
            model.forged.push((model.owner, forged));
            model.signed()
        }
        "header" => {
            let n = signer_count as u8;
            match rng.below(9) {
                // Fewer keys than signers, where there are two signers or
                // more.
                8 if n > 1 => {
                    model.key_count = Some(vec![rng.between(1, usize::from(n) - 1) as u8])
                }
                0 | 8 => model.header[0] = n + 1,
                1 => model.header[0] = n - 1,
                2 => model.header[0] = 0x80 | n,
                // As many read-only signers as signers, or more.
                3 => {
                    model.header[1] = if rng.chance(1, 2) {
                        n
                    } else {
                        rng.between(usize::from(n), 255) as u8
                    }
                }
                4 => model.header[2] = rng.between(usize::from(key_count - n) + 1, 255) as u8,
                5 => model.key_count = Some(vec![0]),
                6 => model.key_count = Some(vec![0x80 | key_count, rng.below(2) as u8]),
                _ => {
                    let delta = if rng.chance(1, 2) {
                        key_count + 1
                    } else {
                        key_count - 1
                    };
                    model.key_count = Some(vec![delta]);
                }
            }
            model.signed()
        }
        "header-cut" => {
            // The transaction ends inside the header or right after it,
            // sometimes with a header that is wrong as well. Which error
            // comes first is fixed by the order of the note.
            let n = signer_count as u8;
            match rng.below(4) {
                0 => model.header[0] = n + 1,
                1 => model.header[1] = n,
                2 => model.header[0] = n - 1,
                _ => {}
            }
            let mut bytes = model.signed();
            let keep = message_start + usize::from(model.version_zero) + rng.below(5);
            bytes.truncate(keep);
            bytes
        }
        "version" => {
            match rng.below(5) {
                0 => {
                    model.version_zero = true;
                    model.tail = vec![0];
                    model.version_byte = rng.between(0x81, 0xff) as u8;
                }
                1 => model.signature_count = Some(0),
                2 => model.signature_count = Some(0x80 | signer_count as u8),
                3 => model.signature_count = Some(0x81),
                _ => model.signature_count = Some(rng.between(0x80, 0xff) as u8),
            }
            model.signed()
        }
        "too-large" => {
            // More memo, or more listed accounts, until the transaction is
            // past the checker's 964 bytes. Up to 1232 Solana still takes
            // it.
            let target = if rng.chance(4, 5) {
                rng.between(965, 1232)
            } else {
                rng.between(1233, 1400)
            };
            if let Some(at) = model.memo_position() {
                let grow_data = rng.chance(1, 2);
                while model.length() < target {
                    let missing = target - model.length();
                    let instruction = &mut model.instructions[at];
                    if grow_data {
                        instruction.data.extend(std::iter::repeat_n(b'x', missing));
                    } else {
                        instruction.accounts.extend(std::iter::repeat_n(0, missing));
                    }
                }
            }
            model.signed()
        }
        "bad-index" => {
            let at = rng.below(model.instructions.len());
            let out_of_range = rng.between(usize::from(key_count), 255) as u8;
            match rng.below(3) {
                0 => model.instructions[at].program = 0,
                1 => model.instructions[at].program = out_of_range,
                _ => {
                    let place = rng.below(model.instructions[at].accounts.len() + 1);
                    model.instructions[at].accounts.insert(place, out_of_range);
                }
            }
            model.signed()
        }
        "duplicate-keys" => {
            // The checker does not reject a key that is in the list twice.
            match rng.below(3) {
                // The Memo program key a second time; the Memo instruction
                // names the second copy.
                0 => {
                    model.keys.push(MEMO_PROGRAM);
                    if let Some(at) = model.memo_position() {
                        model.instructions[at].program = key_count;
                    }
                }
                // The ComputeBudget program key a second time; one
                // instruction names the second copy.
                1 => {
                    let program = model.budget_key_or_add();
                    model.keys.push(BUDGET_PROGRAM);
                    let second = (model.keys.len() - 1) as u8;
                    if let Some(instruction) =
                        model.instructions.iter_mut().find(|i| i.program == program)
                    {
                        instruction.program = second;
                    }
                }
                // The owner's key a second time, as one more signer after
                // the others. Every index at or after its place moves up.
                _ => {
                    let duplicate = model.signers[model.owner].clone();
                    model.keys.insert(signer_count, duplicate.public);
                    model.signers.push(duplicate);
                    model.header[0] += 1;
                    let moved = |index: &mut u8| {
                        if usize::from(*index) >= signer_count {
                            *index += 1;
                        }
                    };
                    for instruction in &mut model.instructions {
                        moved(&mut instruction.program);
                        instruction.accounts.iter_mut().for_each(moved);
                    }
                }
            }
            model.signed()
        }
        "garbage" => {
            if rng.chance(1, 2) {
                let length = rng.below(1100);
                owner = rng.array32();
                rng.bytes(length)
            } else {
                // A valid start, up to the instruction count, then random
                // bytes.
                let mut bytes = model.signed();
                let keep = message_start
                    + usize::from(model.version_zero)
                    + 4
                    + 32 * model.keys.len()
                    + 32;
                bytes.truncate(keep);
                let length = rng.below(200);
                bytes.extend(rng.bytes(length));
                bytes
            }
        }
        "other-signature-bad" => {
            // A changed bit in a signature that is not the owner's. The
            // owner's signature stays valid.
            let mut bytes = model.signed();
            if signer_count > 1 {
                let other = (model.owner + rng.between(1, signer_count - 1)) % signer_count;
                bytes[1 + 64 * other + rng.below(64)] ^= 1 << rng.below(8);
            }
            bytes
        }
        "trailing-resigned" => {
            let extra = rng.between(1, 3);
            model.tail.extend(rng.bytes(extra));
            model.signed()
        }
        other => unreachable!("no mutation named {other}"),
    };
    Case {
        kind: kind.to_string(),
        owner,
        signed_tx,
    }
}

/// Case number `id` of `seed`.
pub fn case(seed: u64, id: u64) -> Case {
    let mut rng = Rng::new(seed, id);
    let model = valid_model(&mut rng);
    // Three cases in ten are the valid transaction itself.
    if rng.chance(3, 10) {
        return Case {
            kind: String::from("valid"),
            owner: model.owner_key(),
            signed_tx: model.signed(),
        };
    }
    let total: usize = MUTATIONS.iter().map(|(_, weight)| weight).sum();
    let mut choice = rng.below(total);
    for (kind, weight) in MUTATIONS {
        if choice < *weight {
            // Most changes add bytes. Three times in four, make room first,
            // so that the change meets its own rule and not the size limit.
            let mut model = model;
            if rng.chance(3, 4) {
                leave_room(&mut model, 160);
            }
            return mutate(&mut rng, kind, model);
        }
        choice -= weight;
    }
    unreachable!("the weights cover every choice")
}

// ------------------------------------------------------------ the verdict

/// What the three independent sources say about one case.
pub struct Verdict {
    pub expected: Result<Accepted, Error>,
    pub solana: Answer,
    /// The rule that explains a case the rules reject and Solana accepts.
    pub stricter: Option<&'static str>,
    /// Set if the case breaks one of the two things that must hold.
    pub problem: Option<String>,
    /// True if the rules accept the case although a signature that is not
    /// the owner's does not verify. A validator drops such a transaction.
    pub other_signature_bad: bool,
}

pub fn verdict(case: &Case) -> Verdict {
    let view = solana::ask(&case.owner, &case.signed_tx);
    let expected = reference::check(&case.owner, &case.signed_tx);
    let solana_accepts = view.answer == Answer::Accepts;
    let mut stricter = None;
    let mut problem = None;
    match &expected {
        Ok(_) if !solana_accepts => {
            problem = Some(format!(
                "UNSAFE: the rules accept and Solana says {}",
                view.answer.word()
            ));
        }
        Err(error) if solana_accepts => {
            stricter = reference::stricter_rule(
                *error,
                &case.owner,
                &case.signed_tx,
                view.has_lookups,
                view.is_v1,
            );
            if stricter.is_none() {
                problem = Some(format!(
                    "UNEXPLAINED: the rules reject with {} and Solana accepts",
                    error.name()
                ));
            }
        }
        _ => {}
    }
    if case.kind == "valid" && expected.is_err() {
        problem = Some(format!(
            "a transaction built as valid is rejected with {}",
            expected_word(&expected)
        ));
    }
    Verdict {
        other_signature_bad: expected.is_ok() && !view.all_signatures_verify,
        expected,
        solana: view.answer,
        stricter,
        problem,
    }
}

/// One line of the corpus file: a JSON object.
fn line(id: u64, case: &Case, verdict: &Verdict) -> String {
    let mut object = json!({
        "id": id,
        "kind": case.kind,
        "owner": hex0x(&case.owner),
        "signedTx": hex0x(&case.signed_tx),
        "expected": expected_word(&verdict.expected),
        "solana": verdict.solana.word(),
        "solanaAccepts": verdict.solana == Answer::Accepts,
    });
    if let Ok(hashes) = &verdict.expected {
        object["memoHash"] = json!(hex0x(&hashes.memo_hash));
        object["txHash"] = json!(hex0x(&hashes.tx_hash));
    }
    if let Some(rule) = verdict.stricter {
        object["stricterThanSolana"] = json!(rule);
    }
    if let Some(problem) = &verdict.problem {
        object["problem"] = json!(problem);
    }
    object.to_string()
}

/// What a corpus holds, counted.
#[derive(Default)]
pub struct Summary {
    pub cases: usize,
    pub problems: usize,
    /// Accepted cases in which another signature does not verify.
    pub other_signature_bad: usize,
    pub by_expected: BTreeMap<&'static str, usize>,
    pub by_solana: BTreeMap<&'static str, usize>,
    pub by_stricter: BTreeMap<&'static str, usize>,
    pub by_kind: BTreeMap<String, (usize, usize)>,
}

/// The corpus of `count` cases of `seed`: the text of the file, one line for
/// each case, and what it holds.
pub fn corpus(seed: u64, count: u64) -> (String, Summary) {
    let mut text = String::new();
    let mut summary = Summary::default();
    for id in 0..count {
        let case = case(seed, id);
        let verdict = verdict(&case);
        if let Some(problem) = &verdict.problem {
            summary.problems += 1;
            eprintln!("case {id} ({}): {problem}", case.kind);
        }
        summary.cases += 1;
        summary.other_signature_bad += usize::from(verdict.other_signature_bad);
        *summary
            .by_expected
            .entry(expected_word(&verdict.expected))
            .or_default() += 1;
        *summary.by_solana.entry(verdict.solana.word()).or_default() += 1;
        if let Some(rule) = verdict.stricter {
            *summary.by_stricter.entry(rule).or_default() += 1;
        }
        let kind = summary.by_kind.entry(case.kind.clone()).or_default();
        kind.0 += 1;
        kind.1 += usize::from(verdict.expected.is_ok());
        text.push_str(&line(id, &case, &verdict));
        text.push('\n');
    }
    (text, summary)
}

fn print(summary: &Summary) {
    println!("{} cases", summary.cases);
    println!("  what the checker must answer:");
    for (word, count) in &summary.by_expected {
        println!("    {word:<24} {count:>6}");
    }
    println!(
        "  of the accepted, {} carry another signature that does not verify: a validator drops them",
        summary.other_signature_bad
    );
    println!("  what Solana's own code answers:");
    for (word, count) in &summary.by_solana {
        println!("    {word:<24} {count:>6}");
    }
    println!("  the checker rejects and Solana accepts, by the rule that explains it:");
    for (rule, count) in &summary.by_stricter {
        println!("    rule {rule:<36} {count:>6}");
    }
    println!("  by kind of case (cases, of which accepted):");
    for (kind, (count, accepted)) in &summary.by_kind {
        println!("    {kind:<24} {count:>6} {accepted:>6}");
    }
    println!(
        "  accepted by the checker and rejected by Solana, or rejected with no rule to explain it: {}",
        summary.problems
    );
}

/// Entry point of the mode. `arguments` is what follows `fuzz`.
pub fn run(arguments: &[String]) -> Result<Report, String> {
    let usage = "fuzz takes: write|check <count> <file> [seed]";
    let (action, count, file, seed) = match arguments {
        [action, count, file] => (action, count, file, DEFAULT_SEED),
        [action, count, file, seed] => (
            action,
            count,
            file,
            seed.parse()
                .map_err(|_| format!("`{seed}` is not a seed"))?,
        ),
        _ => return Err(String::from(usage)),
    };
    let count: u64 = count
        .parse()
        .map_err(|_| format!("`{count}` is not a count"))?;
    let path = Path::new(file);
    let (text, summary) = corpus(seed, count);
    print(&summary);
    let mut report = Report {
        checked: summary.cases,
        mismatches: summary.problems,
    };
    match action.as_str() {
        "write" => {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
            }
            fs::write(path, &text).map_err(|e| format!("{}: {e}", path.display()))?;
            println!("wrote {} (seed {seed})", path.display());
        }
        "check" => {
            let committed =
                fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
            if committed == text {
                println!("same      {} (seed {seed})", path.display());
            } else {
                println!(
                    "DIFFERENT {} (seed {seed}): not what this tool writes",
                    path.display()
                );
                report.mismatches += 1;
            }
        }
        _ => return Err(String::from(usage)),
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_old_memo_program_id_is_right() {
        // Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo, decoded by the vector
        // script; vectors/signed-tx.json holds it in `memo-v1-program`.
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/signed-tx.json");
        let text = fs::read_to_string(path).unwrap();
        let digits: String = MEMO_V1_PROGRAM.iter().map(|b| format!("{b:02x}")).collect();
        assert!(text.contains(&digits));
    }

    #[test]
    fn a_case_is_the_same_every_time() {
        for id in 0..50 {
            let (a, b) = (case(DEFAULT_SEED, id), case(DEFAULT_SEED, id));
            assert_eq!(a.signed_tx, b.signed_tx);
            assert_eq!(a.owner, b.owner);
            assert_eq!(a.kind, b.kind);
        }
        assert_ne!(case(1, 0).signed_tx, case(2, 0).signed_tx);
    }

    #[test]
    fn a_valid_transaction_fits_and_is_accepted_by_both() {
        for id in 0..300 {
            let mut rng = Rng::new(99, id);
            let model = valid_model(&mut rng);
            let case = Case {
                kind: String::from("valid"),
                owner: model.owner_key(),
                signed_tx: model.signed(),
            };
            assert!(case.signed_tx.len() <= reference::MAX_TX_LENGTH);
            let verdict = verdict(&case);
            assert!(
                verdict.expected.is_ok(),
                "case {id}: {:?}",
                verdict.expected
            );
            assert_eq!(verdict.solana, Answer::Accepts, "case {id}");
            assert!(verdict.problem.is_none());
        }
    }

    /// The corpus reaches every error, every answer of Solana and every rule
    /// that explains a difference, and a good share of it is accepted.
    #[test]
    fn two_thousand_cases_cover_the_rules() {
        let (_, summary) = corpus(DEFAULT_SEED, 2000);
        assert_eq!(summary.problems, 0);
        for error in Error::ALL {
            assert!(
                summary.by_expected.contains_key(error.name()),
                "{} is never reached",
                error.name()
            );
        }
        assert!(
            summary.by_expected["accept"] >= 600,
            "accepted: {}",
            summary.by_expected["accept"]
        );
        for answer in [
            "accepts",
            "parser-rejects",
            "owner-signature-fails",
            "owner-not-a-signer",
        ] {
            assert!(summary.by_solana.contains_key(answer), "{answer}");
        }
        for rule in [
            "1",
            "13, with lookups",
            "14a",
            "14b",
            "14c",
            "15",
            "16",
            "17",
            "20, refused key",
        ] {
            assert!(
                summary.by_stricter.contains_key(rule),
                "rule {rule} never explains a case"
            );
        }
        for (kind, _) in MUTATIONS {
            assert!(summary.by_kind.contains_key(*kind), "{kind} never happens");
        }
    }

    /// The committed sample is the first cases of the default seed.
    #[test]
    fn the_committed_sample_is_what_the_generator_writes() {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/signed-tx-fuzz-sample.jsonl");
        let committed = fs::read_to_string(path).unwrap();
        let count = committed.lines().count() as u64;
        assert_eq!(count, 200);
        let (text, summary) = corpus(DEFAULT_SEED, count);
        assert_eq!(summary.problems, 0);
        assert!(
            committed == text,
            "the committed sample differs from what the generator writes"
        );
    }
}
