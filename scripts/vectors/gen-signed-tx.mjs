// Writes vectors/signed-tx.json: every test vector that
// spec/signature-checker.md names in section 6, each with its bytes, the
// owner key to check it with, and the expected result.
//
//   node gen-signed-tx.mjs           write the file
//   node gen-signed-tx.mjs --check   fail if the committed file differs
//
// Run it from scripts/vectors/ after `npm ci`. It needs no network and no key.
// The output is the same on every run.
//
// EVERY TRANSACTION HERE IS SYNTHETIC. This script builds each one byte by
// byte and signs it. No wallet signed them, their recent blockhash is made
// up, and none was ever sent to a network. A real wallet capture needs the
// owner and is a separate task.
//
// THE KEYS ARE NOT SECRETS. The owner is the first test key of RFC 8032,
// section 7.1, whose secret is printed in the RFC: the note's worked example
// is signed with it. The other keys are derived from the public labels
// below. Never send funds to any of them.
//
// Three answers are written for each vector:
//
//   expected       what the signature checker must return: "accept" with the
//                  two hashes, or the name of one error. Stated by hand from
//                  the note's table. This script also runs a checker written
//                  from the note in JavaScript, `referenceCheck`, and fails
//                  if it gives another answer.
//   solana         what Solana's own code says about the same bytes. Stated
//                  by hand from section 7 of the note. This script cannot
//                  run Solana's parser. crates/sig-oracle does, with the
//                  real crates, and fails on any difference.
//   stricterThanSolana
//                  for a vector the checker rejects and Solana accepts: the
//                  rule that explains it.

import {ed25519} from "@noble/curves/ed25519.js";
import {sha256, sha512} from "@noble/hashes/sha2.js";
import {keccak_256} from "@noble/hashes/sha3.js";
import {Keypair, PublicKey, Transaction, TransactionInstruction, TransactionMessage, VersionedTransaction} from "@solana/web3.js";
import {OWNER, ascii, base58, exampleMemo, approvalId, hex, hex0x, unbase58, unhex} from "./lib/approval.mjs";
import {vectorPath, writeOrCheck} from "./lib/output.mjs";

const check = process.argv.includes("--check");

// ---------------------------------------------------------------- helpers

const Point = ed25519.Point;
const P = (1n << 255n) - 19n;
const L = (1n << 252n) + 27742317777372353535851937790883648493n;
const utf8 = (s) => new TextEncoder().encode(s);
const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
const cat = (...parts) => Uint8Array.from(parts.flatMap((p) => (typeof p === "number" ? [p] : [...p])));
const leToBig = (b) => BigInt("0x" + (hex(Uint8Array.from(b).reverse()) || "0"));
const bigToLe32 = (n) => unhex(n.toString(16).padStart(64, "0")).reverse();
const mod = (a, m) => ((a % m) + m) % m;
const filled = (len, byte) => new Uint8Array(len).fill(byte);

function assert(cond, what) {
    if (!cond) throw new Error("self-check failed: " + what);
}

/** SHA-512 blocks needed to hash R || A || message. */
const sha512Blocks = (messageLength) => Math.ceil((64 + messageLength + 17) / 128);

// ------------------------------------------------------------------- keys

const LABEL = "soda-devnet signed-tx vectors";
// RFC 8032, section 7.1, TEST 1. Published in the RFC. Never fund.
const OWNER_SEED = unhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
const PAYER_SEED = sha256(utf8(`${LABEL} / fee payer / never fund`));
const OTHER_SEED = sha256(utf8(`${LABEL} / another signer / never fund`));
const OWNER_KEY = ed25519.getPublicKey(OWNER_SEED);
const PAYER_KEY = ed25519.getPublicKey(PAYER_SEED);
const OTHER_KEY = ed25519.getPublicKey(OTHER_SEED);
assert(hex0x(OWNER_KEY) === OWNER, "the owner is the key of the note's examples");

/** The secret scalar behind a seed, as RFC 8032 section 5.1.5 derives it. */
const secretScalar = (seed) => ed25519.utils.getExtendedPublicKey(seed).scalar;

// --------------------------------------------------------------- programs

const MEMO_PROGRAM = unhex("054a535a992921064d24e87160da387c7c35b5ddbc92bb81e41fa8404105448d");
const BUDGET_PROGRAM = unhex("0306466fe5211732ffecadba72c39be7bc8ce5bbc5f7126b2c439b3a40000000");
const SYSTEM_PROGRAM = new Uint8Array(32);
const MEMO_V1_PROGRAM = unbase58("Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo");
assert(base58(MEMO_PROGRAM) === "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr", "Memo program id");
assert(base58(BUDGET_PROGRAM) === "ComputeBudget111111111111111111111111111111", "ComputeBudget program id");
assert(base58(SYSTEM_PROGRAM) === "11111111111111111111111111111111", "System program id");
assert(MEMO_V1_PROGRAM.length === 32, "the old Memo program id is 32 bytes");

// The four ComputeBudget kinds: the kind byte, then one number, least
// significant byte first.
const BUDGET = {
    heap: cat([1], [0, 0, 1, 0]), // RequestHeapFrame(65536)
    limit: cat([2], [0x40, 0x0d, 0x03, 0x00]), // SetComputeUnitLimit(200000)
    price: cat([3], [1, 0, 0, 0, 0, 0, 0, 0]), // SetComputeUnitPrice(1)
    loaded: cat([4], [0, 0, 1, 0]), // SetLoadedAccountsDataSizeLimit(65536)
};

// ----------------------------------------------------------- wire format

/** A length as a compact-u16, in its shortest form. */
const compactU16 = (n) => (n < 0x80 ? [n] : n < 0x4000 ? [0x80 | (n & 0x7f), n >> 7] : [0x80 | (n & 0x7f), 0x80 | ((n >> 7) & 0x7f), n >> 14]);

/** One instruction: program index, account indexes, data. */
const instruction = (program, accounts, data) => cat([program], compactU16(accounts.length), accounts, compactU16(data.length), data);

/** The recent blockhash of every vector: thirty-two 0x07 bytes. Never valid on any network. */
const BLOCKHASH = filled(32, 7);

/** A message. `lookups` is everything after the instructions of a version 0 message. */
function message({v0 = false, header, keys, instructions, blockhash = BLOCKHASH, lookups = [0]}) {
    return cat(v0 ? [0x80] : [], header, [keys.length], ...keys, blockhash, compactU16(instructions.length), ...instructions, v0 ? lookups : []);
}

/** The signed transaction: the signature count, one signature for each seed, the message. */
const signed = (msg, seeds) => cat([seeds.length], ...seeds.map((seed) => ed25519.sign(msg, seed)), msg);

/** `tx` with `count` bytes at `offset` replaced by `bytes`. */
const replaced = (tx, offset, bytes, count = 1) => cat(tx.slice(0, offset), bytes, tx.slice(offset + count));

// ------------------------------------------- Solana's strict rule, in JS
//
// The six conditions of section 3 of the note, which are `verify_dalek` of
// solana-ed25519 0.2.4. `Point.fromBytes(bytes, true)` decodes the way that
// crate does: y is taken modulo p, and a set sign bit with x = 0 is not an
// error.

function solanaStrictVerify(publicKey, signature, msg) {
    let A, R;
    try {
        A = Point.fromBytes(publicKey, true);
    } catch {
        return false;
    }
    if (A.isSmallOrder()) return false;
    const rBytes = signature.slice(0, 32);
    try {
        R = Point.fromBytes(rBytes, true);
    } catch {
        return false;
    }
    if (R.isSmallOrder()) return false;
    const s = leToBig(signature.slice(32, 64));
    if (s >= L) return false;
    const h = mod(leToBig(sha512(cat(rBytes, publicKey, msg))), L);
    const expected = Point.BASE.multiplyUnsafe(s).subtract(A.multiplyUnsafe(h));
    return same(expected.toBytes(), rBytes);
}

// The fourteen keys of section 9 of the note, which the checker refuses
// although Solana accepts a valid signature by them. Each is [n/d]B, or that
// plus the point of order 2 where the third number is 1. Their secret
// scalars are public, so anyone can sign for them.
const REFUSED_SCALARS = [
    [1, 1, 0], [-1, 1, 0], [2, 1, 0], [3, 1, 0], [1, 2, 0], [-1, 2, 0], [3, 2, 0],
    [1, 3, 0], [-1, 3, 0], [2, 3, 0], [1, 1, 1], [1, 2, 1], [-1, 2, 1], [3, 2, 1],
];
const REFUSED_KEYS = [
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
const REFUSED = new Set(REFUSED_KEYS);

/** The checker's rule 20: Solana's rule, and the two refusals of section 9. */
function checkerVerify(publicKey, signature, msg) {
    if ((leToBig(publicKey) & ((1n << 255n) - 1n)) >= P) return false;
    if (REFUSED.has(hex(publicKey))) return false;
    return solanaStrictVerify(publicKey, signature, msg);
}

// ------------------------------------- the checker, written from the note
//
// Sections 1, 4, 5 and 6 of spec/signature-checker.md, in the order of
// checks the note fixes. It returns {memoHash, txHash} or throws `Reject`
// with the name of the error. It shares no code with the contract.

class Reject extends Error {}
const reject = (name) => {
    throw new Reject(name);
};

function referenceCheck(owner, tx) {
    if (tx.length > 964) reject("TxTooLarge"); // 1
    let at = 0;
    const need = (count) => {
        if (count > tx.length - at) reject("TxTruncated"); // 2
    };
    const byte = () => {
        need(1);
        return tx[at++];
    };
    const length = () => {
        const first = byte();
        if ((first & 0x80) === 0) return first;
        const second = byte();
        if (second === 0 || (second & 0x80) !== 0) reject("BadCompactU16"); // 11
        return (first & 0x7f) | (second << 7);
    };

    const signatureCount = byte();
    if (signatureCount & 0x80) reject("UnsupportedVersion"); // 3
    if (signatureCount === 0) reject("NoSignatures"); // 4
    need(64 * signatureCount);
    at += 64 * signatureCount;
    const messageStart = at;

    need(1);
    let versionZero = false;
    if (tx[at] & 0x80) {
        if (tx[at] !== 0x80) reject("UnsupportedVersion"); // 5
        versionZero = true;
        at += 1;
    }
    need(3);
    const [signerCount, readonlySigned, readonlyUnsigned] = tx.slice(at, at + 3);
    at += 3;
    if (signerCount !== signatureCount) reject("SignatureCountMismatch"); // 6
    if (readonlySigned >= signerCount) reject("BadHeader"); // 7

    const keyCount = byte();
    if (keyCount === 0 || keyCount & 0x80) reject("BadKeyCount"); // 8
    if (keyCount < signerCount) reject("BadHeader"); // 9
    if (readonlyUnsigned > keyCount - signerCount) reject("BadHeader"); // 10
    need(32 * keyCount);
    const keys = [];
    for (let j = 0; j < keyCount; j++) keys.push(tx.slice(at + 32 * j, at + 32 * j + 32));
    at += 32 * keyCount;
    need(32);
    at += 32;

    const instructionCount = length();
    let memo = null;
    const kinds = new Set();
    for (let i = 0; i < instructionCount; i++) {
        const program = byte();
        if (program === 0 || program >= keyCount) reject("BadProgramIndex"); // 12
        const accountCount = length();
        need(accountCount);
        for (let j = 0; j < accountCount; j++) if (tx[at + j] >= keyCount) reject("BadAccountIndex"); // 13
        at += accountCount;
        const dataLength = length();
        need(dataLength);
        const data = tx.slice(at, at + dataLength);
        at += dataLength;

        const isMemo = same(keys[program], MEMO_PROGRAM);
        const isBudget = same(keys[program], BUDGET_PROGRAM);
        if (!isMemo && !isBudget) reject("InstructionNotAllowed"); // 14a
        if (isBudget) {
            const lengths = {1: 5, 2: 5, 3: 9, 4: 5};
            if (accountCount !== 0 || dataLength === 0 || !(data[0] in lengths) || dataLength !== lengths[data[0]]) {
                reject("BadComputeBudget"); // 14b
            }
            if (kinds.has(data[0])) reject("DuplicateComputeBudget"); // 14c
            kinds.add(data[0]);
        }
        if (isMemo) {
            if (memo !== null) reject("MultipleMemos"); // 15
            memo = data;
        }
    }
    if (memo === null) reject("NoMemo"); // 16
    if (versionZero && byte() !== 0) reject("LookupsNotAllowed"); // 17
    if (at !== tx.length) reject("TrailingBytes"); // 18

    let index = -1;
    for (let j = 0; j < signerCount && index < 0; j++) if (same(keys[j], owner)) index = j;
    if (index < 0) reject("OwnerNotSigner"); // 19
    const signature = tx.slice(1 + 64 * index, 65 + 64 * index);
    if (!checkerVerify(owner, signature, tx.slice(messageStart))) reject("BadSignature"); // 20
    return {memoHash: hex0x(keccak_256(memo)), txHash: hex0x(keccak_256(tx)), messageStart, memoLength: memo.length};
}

// ---------------------------------------------------------------- vectors

const MEMO_A = ascii(exampleMemo("A"));
const MEMO_B = ascii(exampleMemo("B"));
const MEMO_E = ascii(exampleMemo("E"));
const MEMO_A_ID = approvalId(exampleMemo("A"));
const MEMO_E_ID = approvalId(exampleMemo("E"));
/** A short memo that is not an approval. */
const SHORT_MEMO = ascii("SODA approval v2|type=cancel");

const ERRORS = [
    "TxTooLarge", "TxTruncated", "UnsupportedVersion", "NoSignatures", "SignatureCountMismatch", "BadHeader",
    "BadKeyCount", "BadCompactU16", "BadProgramIndex", "BadAccountIndex", "InstructionNotAllowed",
    "BadComputeBudget", "DuplicateComputeBudget", "MultipleMemos", "NoMemo", "LookupsNotAllowed", "TrailingBytes",
    "OwnerNotSigner", "BadSignature",
];
/** What Solana's own code says about the bytes. See section 7 of the note. */
const SOLANA = {
    accepts: "accepts", // the validator's parser accepts, and the owner's signature verifies
    parser: "parser-rejects", // the validator's parser rejects the bytes
    signature: "owner-signature-fails", // the parser accepts; the owner's signature does not verify
    notSigner: "owner-not-a-signer", // the parser accepts; the owner is not one of the signer keys
};

/**
 * The error of each rule of section 6 of the note. Every vector that is
 * rejected is for one of these rules and expects its error, and every rule
 * has at least one vector: both are checked below.
 */
const RULE_ERRORS = {
    1: "TxTooLarge", 2: "TxTruncated", 3: "UnsupportedVersion", 4: "NoSignatures", 5: "UnsupportedVersion",
    6: "SignatureCountMismatch", 7: "BadHeader", 8: "BadKeyCount", 9: "BadHeader", 10: "BadHeader",
    11: "BadCompactU16", 12: "BadProgramIndex", 13: "BadAccountIndex", "14a": "InstructionNotAllowed",
    "14b": "BadComputeBudget", "14c": "DuplicateComputeBudget", 15: "MultipleMemos", 16: "NoMemo",
    17: "LookupsNotAllowed", 18: "TrailingBytes", 19: "OwnerNotSigner", 20: "BadSignature",
};

const cases = [];
const names = new Set();

/**
 * Adds one vector. `rule` is "accept" or the number of the rule in section 6
 * of the note. `expected` is "accept" or an error name. `stricter` names the
 * rule that explains a vector the checker rejects and Solana accepts.
 */
function add(name, {rule, expected, solana, how, tx, owner = OWNER_KEY, stricter = null, memoId = null}) {
    assert(!names.has(name), `${name}: a name is used once`);
    names.add(name);
    assert(expected === "accept" || ERRORS.includes(expected), `${name}: a known expected result`);
    assert(expected === (rule === "accept" ? "accept" : RULE_ERRORS[rule]), `${name}: ${expected} is not the result of rule ${rule}`);
    assert(Object.values(SOLANA).includes(solana), `${name}: a known Solana answer`);

    let got;
    let result = null;
    try {
        result = referenceCheck(owner, tx);
        got = "accept";
    } catch (e) {
        if (!(e instanceof Reject)) throw e;
        got = e.message;
    }
    assert(got === expected, `${name}: the note says ${expected}, the reference checker says ${got}`);

    const solanaAccepts = solana === SOLANA.accepts;
    // The requirement of section 7: whenever the checker accepts, Solana accepts.
    assert(expected !== "accept" || solanaAccepts, `${name}: an accepted vector must be one Solana accepts`);
    assert((expected !== "accept" && solanaAccepts) === (stricter !== null), `${name}: a stricter rule is named exactly when it is needed`);

    const entry = {
        name,
        rule: String(rule),
        description: how,
        owner: hex0x(owner),
        signedTx: hex0x(tx),
        signedTxLength: tx.length,
        expected,
    };
    if (result !== null) {
        if (memoId !== null) assert(result.memoHash === memoId, `${name}: the memo hash is the approval id`);
        entry.memoHash = result.memoHash;
        entry.txHash = result.txHash;
        entry.memoLength = result.memoLength;
        entry.messageLength = tx.length - result.messageStart;
        entry.sha512Blocks = sha512Blocks(entry.messageLength);
    }
    entry.solana = solana;
    entry.solanaAccepts = solanaAccepts;
    if (stricter !== null) entry.stricterThanSolana = stricter;
    cases.push(entry);
    return tx;
}

// ---- the worked example of section 2, and the accepted shapes

const messageA = message({header: [1, 0, 1], keys: [OWNER_KEY, MEMO_PROGRAM], instructions: [instruction(1, [0], MEMO_A)]});
const messageA0 = message({v0: true, header: [1, 0, 1], keys: [OWNER_KEY, MEMO_PROGRAM], instructions: [instruction(1, [0], MEMO_A)]});
const A = signed(messageA, [OWNER_SEED]);
const A0 = signed(messageA0, [OWNER_SEED]);

// What section 2 of the note prints for the two.
assert(A.length === 564 && A0.length === 566, "the worked example is 564 bytes, and 566 as version 0");
assert(
    hex(A.slice(1, 65)) ===
        "deac76f3ad66fb3a32c173c97d62b655a5f88748f78e7c88fc79676fc56cbfc6" + "18dbd89e9064a4697421eca90a261974449b03129f4d7ab866feea72fd617b04",
    "the signature of the worked example",
);
assert(
    hex(A0.slice(1, 65)) ===
        "3d513babc4bb5fa73845c4eeab9da40e87dbc7060d894508fb7e95c650a7d220" + "261ab439790525720950913c1fc0cb957ca188b2e7a6c6b527bb6170631d5a03",
    "the signature of the version 0 form",
);
assert(hex0x(keccak_256(A)) === "0x1259749cca2df0b6c79eed3266efbe1f874c7d24b2ce1a0856fa9d199e719ba8", "txHash of the worked example");
assert(hex0x(keccak_256(A0)) === "0xdb8307fe36c42e745e7284e8b923cb7ce383b9d4716578be0ffb4fec727e0299", "txHash of the version 0 form");
assert(MEMO_A_ID === "0x5562e690e48b453a00754a64b39b5229e26706d42648d1c66c8ad6a9772ff216", "memoHash of the worked example");
assert(hex(A.slice(169, 171)) === "8903" && A[165] === 1 && A[166] === 1 && A[167] === 1 && A[168] === 0, "the offsets of section 2");

// The same two transactions built by @solana/web3.js give the same bytes.
{
    const ownerPair = Keypair.fromSeed(OWNER_SEED);
    const memoInstruction = new TransactionInstruction({
        programId: new PublicKey(MEMO_PROGRAM),
        keys: [{pubkey: ownerPair.publicKey, isSigner: true, isWritable: false}],
        data: Buffer.from(MEMO_A),
    });
    const blockhash = base58(BLOCKHASH);
    const legacy = new Transaction({feePayer: ownerPair.publicKey, blockhash, lastValidBlockHeight: 0}).add(memoInstruction);
    legacy.sign(ownerPair);
    assert(same(new Uint8Array(legacy.serialize()), A), "@solana/web3.js builds the same legacy bytes");
    const v0 = new VersionedTransaction(
        new TransactionMessage({payerKey: ownerPair.publicKey, recentBlockhash: blockhash, instructions: [memoInstruction]}).compileToV0Message(),
    );
    v0.sign([ownerPair]);
    assert(same(new Uint8Array(v0.serialize()), A0), "@solana/web3.js builds the same version 0 bytes");
}

/** A with ComputeBudget instructions in front of the Memo instruction. Keys: owner, ComputeBudget, Memo. */
const withBudget = (budgetInstructions, memo = MEMO_A) =>
    signed(
        message({header: [1, 0, 2], keys: [OWNER_KEY, BUDGET_PROGRAM, MEMO_PROGRAM], instructions: [...budgetInstructions, instruction(2, [0], memo)]}),
        [OWNER_SEED],
    );
const budget = (kind) => instruction(1, [], BUDGET[kind]);

add("a-legacy", {rule: "accept", expected: "accept", solana: SOLANA.accepts, tx: A, memoId: MEMO_A_ID, how: "The worked example of section 2: example A of the approval note in a legacy transaction, 564 bytes."});
add("a-v0", {rule: "accept", expected: "accept", solana: SOLANA.accepts, tx: A0, memoId: MEMO_A_ID, how: "The same approval as a version 0 transaction, 566 bytes."});
add("a-budget-two", {
    rule: "accept", expected: "accept", solana: SOLANA.accepts, memoId: MEMO_A_ID,
    tx: withBudget([budget("limit"), budget("price")]),
    how: "A with a SetComputeUnitLimit and a SetComputeUnitPrice instruction in front of the Memo instruction.",
});
const budgetFour = add("a-budget-four", {
    rule: "accept", expected: "accept", solana: SOLANA.accepts, memoId: MEMO_A_ID,
    tx: withBudget([budget("heap"), budget("limit"), budget("price"), budget("loaded")]),
    how: "A with one instruction of each of the four ComputeBudget kinds, 632 bytes.",
});
assert(budgetFour.length === 632, "a-budget-four is 632 bytes");
const separatePayer = add("a-separate-payer", {
    rule: "accept", expected: "accept", solana: SOLANA.accepts, memoId: MEMO_A_ID,
    tx: signed(message({header: [2, 0, 1], keys: [PAYER_KEY, OWNER_KEY, MEMO_PROGRAM], instructions: [instruction(2, [1], MEMO_A)]}), [PAYER_SEED, OWNER_SEED]),
    how: "A with another fee payer: the owner is key 1 and its signature is signature 1.",
});
const largestShape = add("e-largest-shape", {
    rule: "accept", expected: "accept", solana: SOLANA.accepts, memoId: MEMO_E_ID,
    tx: signed(
        message({
            v0: true, header: [2, 1, 2], keys: [PAYER_KEY, OWNER_KEY, BUDGET_PROGRAM, MEMO_PROGRAM],
            instructions: [instruction(2, [], BUDGET.limit), instruction(2, [], BUDGET.price), instruction(2, [], BUDGET.heap), instruction(2, [], BUDGET.loaded), instruction(3, [1, 0], MEMO_E)],
        }),
        [PAYER_SEED, OWNER_SEED],
    ),
    how: "The largest memo, example E, as a version 0 transaction with a separate fee payer and one instruction of each of the four ComputeBudget kinds. 902 bytes, a message of 773 bytes.",
});
assert(largestShape.length === 902 && largestShape.length - 129 === 773, "e-largest-shape is 902 bytes with a message of 773");
add("memo-contains-instruction-bytes", {
    rule: "accept", expected: "accept", solana: SOLANA.accepts,
    tx: signed(message({header: [1, 0, 1], keys: [OWNER_KEY, MEMO_PROGRAM], instructions: [instruction(1, [0], cat(MEMO_A, instruction(1, [0], MEMO_B)))]}), [OWNER_SEED]),
    how: "The memo data is the memo of example A followed by the bytes of a whole Memo instruction for example B. memoHash is the hash of all the data.",
});
/** A whose Memo instruction lists the owner's index `count` times. */
const listed = (count, memo = MEMO_A) => signed(message({header: [1, 0, 1], keys: [OWNER_KEY, MEMO_PROGRAM], instructions: [instruction(1, new Uint8Array(count), memo)]}), [OWNER_SEED]);
const size964 = add("size-964", {
    rule: "accept", expected: "accept", solana: SOLANA.accepts, memoId: MEMO_A_ID, tx: listed(400),
    how: "A whose Memo instruction lists the owner's index 400 times in place of once. Exactly 964 bytes, a message of 899 bytes.",
});
assert(size964.length === 964, "size-964 is 964 bytes");
const unusedKeys = add("unused-keys-12", {
    rule: "accept", expected: "accept", solana: SOLANA.accepts, memoId: MEMO_A_ID,
    tx: signed(
        message({header: [1, 0, 13], keys: [OWNER_KEY, ...Array.from({length: 12}, (_, i) => filled(32, 0xa0 + i)), MEMO_PROGRAM], instructions: [instruction(13, [0], MEMO_A)]}),
        [OWNER_SEED],
    ),
    how: "A with twelve more account keys that no instruction uses. 948 bytes, a message of 883 bytes.",
});
assert(unusedKeys.length === 948, "unused-keys-12 is 948 bytes");
const memo793 = add("memo-793-bytes", {
    rule: "accept", expected: "accept", solana: SOLANA.accepts,
    tx: signed(message({header: [1, 0, 1], keys: [OWNER_KEY, MEMO_PROGRAM], instructions: [instruction(1, [0], filled(793, 0x78))]}), [OWNER_SEED]),
    how: "The shape of A with a memo of 793 bytes, each the letter x, which is not an approval. Exactly 964 bytes.",
});
assert(memo793.length === 964, "memo-793-bytes is 964 bytes");
add("other-signature-bad", {
    rule: "accept", expected: "accept", solana: SOLANA.accepts, memoId: MEMO_A_ID,
    tx: replaced(separatePayer, 1, [separatePayer[1] ^ 1]),
    how: "a-separate-payer with one bit changed in the fee payer's signature. The owner's signature is intact. A validator drops this transaction; the checker verifies the owner's signature only.",
});

// ---- rules 1 to 13

const tooLarge = add("too-large-965", {
    rule: 1, expected: "TxTooLarge", solana: SOLANA.accepts, stricter: "1", tx: listed(401),
    how: "size-964 with the index listed 401 times. A valid signed transaction of 965 bytes.",
});
assert(tooLarge.length === 965, "too-large-965 is 965 bytes");
add("truncated-last-byte", {rule: 2, expected: "TxTruncated", solana: SOLANA.parser, tx: A.slice(0, A.length - 1), how: "A without its last byte."});
add("empty", {rule: 2, expected: "TxTruncated", solana: SOLANA.parser, tx: new Uint8Array(0), how: "Zero bytes."});
add("first-byte-0x81", {rule: 3, expected: "UnsupportedVersion", solana: SOLANA.parser, tx: replaced(A, 0, [0x81, 0x00]), how: "A with 81 00 in place of the first byte."});
add("signature-count-zero", {rule: 4, expected: "NoSignatures", solana: SOLANA.parser, tx: cat([0], messageA), how: "The message of A after a single 00."});
add("message-version-0x81", {rule: 5, expected: "UnsupportedVersion", solana: SOLANA.parser, tx: replaced(A0, 65, [0x81]), how: "A0 with byte 65 set to 81."});
add("message-version-0x82", {rule: 5, expected: "UnsupportedVersion", solana: SOLANA.parser, tx: replaced(A0, 65, [0x82]), how: "A0 with byte 65 set to 82."});
add("required-signatures-2", {rule: 6, expected: "SignatureCountMismatch", solana: SOLANA.parser, tx: replaced(A, 65, [2]), how: "A with byte 65 set to 02."});
add("readonly-signed-1", {rule: 7, expected: "BadHeader", solana: SOLANA.parser, tx: replaced(A, 66, [1]), how: "A with byte 66 set to 01."});
add("key-count-zero", {rule: 8, expected: "BadKeyCount", solana: SOLANA.parser, tx: replaced(A, 68, [0]), how: "A with byte 68 set to 00."});
add("key-count-two-bytes", {rule: 8, expected: "BadKeyCount", solana: SOLANA.parser, tx: replaced(A, 68, [0x82, 0x00]), how: "A with 82 00 in place of byte 68."});
add("keys-fewer-than-signers", {
    rule: 9, expected: "BadHeader", solana: SOLANA.parser,
    tx: signed(cat([2, 0, 0], [1], OWNER_KEY, BLOCKHASH, [1], instruction(0, [0], MEMO_A)), [OWNER_SEED, PAYER_SEED]),
    how: "Two signatures, num_required_signatures 2, one key.",
});
add("readonly-unsigned-2", {rule: 10, expected: "BadHeader", solana: SOLANA.parser, tx: replaced(A, 67, [2]), how: "A with byte 67 set to 02."});
add("instruction-count-alias", {rule: 11, expected: "BadCompactU16", solana: SOLANA.parser, tx: replaced(A, 165, [0x81, 0x00]), how: "A with 81 00 in place of byte 165, the instruction count."});
add("data-length-three-bytes", {rule: 11, expected: "BadCompactU16", solana: SOLANA.parser, tx: replaced(A, 169, [0x89, 0x83, 0x00], 2), how: "A with 89 83 00 in place of bytes 169 to 170, the data length."});
add("data-length-alias", {
    rule: 11, expected: "BadCompactU16", solana: SOLANA.parser,
    tx: withBudget([cat([1], [0], [0x85, 0x00], BUDGET.limit)]),
    how: "A with a SetComputeUnitLimit instruction in front whose 5-byte data has its length written 85 00.",
});
add("program-index-0", {rule: 12, expected: "BadProgramIndex", solana: SOLANA.parser, tx: replaced(A, 166, [0]), how: "A with byte 166, the program index, set to 00."});
add("program-index-2", {rule: 12, expected: "BadProgramIndex", solana: SOLANA.parser, tx: replaced(A, 166, [2]), how: "A with byte 166, the program index, set to 02, the key count."});
add("account-index-2", {rule: 13, expected: "BadAccountIndex", solana: SOLANA.parser, tx: replaced(A, 168, [2]), how: "A with byte 168, the account index, set to 02, the key count."});

// ---- rule 14

add("system-transfer-added", {
    rule: "14a", expected: "InstructionNotAllowed", solana: SOLANA.accepts, stricter: "14a",
    tx: signed(
        message({
            header: [1, 0, 2], keys: [OWNER_KEY, PAYER_KEY, SYSTEM_PROGRAM, MEMO_PROGRAM],
            instructions: [instruction(2, [0, 1], cat([2, 0, 0, 0], [1, 0, 0, 0, 0, 0, 0, 0])), instruction(3, [0], MEMO_A)],
        }),
        [OWNER_SEED],
    ),
    how: "A valid signed transaction with a System transfer of one lamport in front of the Memo instruction.",
});
add("memo-v1-program", {
    rule: "14a", expected: "InstructionNotAllowed", solana: SOLANA.accepts, stricter: "14a",
    tx: signed(message({header: [1, 0, 1], keys: [OWNER_KEY, MEMO_V1_PROGRAM], instructions: [instruction(1, [0], MEMO_A)]}), [OWNER_SEED]),
    how: "A valid signed transaction whose only instruction is for the old Memo program, Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo.",
});
const bad14b = (name, tx, how) => add(name, {rule: "14b", expected: "BadComputeBudget", solana: SOLANA.accepts, stricter: "14b", tx, how});
bad14b("budget-with-account", withBudget([instruction(1, [0], BUDGET.limit)]), "A with a SetComputeUnitLimit instruction in front that lists account index 0.");
bad14b("budget-empty-data", withBudget([instruction(1, [], [])]), "A with a ComputeBudget instruction in front that has no data.");
bad14b("budget-kind-0", withBudget([instruction(1, [], [0, 0, 0, 0, 0])]), "A with a ComputeBudget instruction in front whose five data bytes start with 00.");
bad14b("budget-kind-5", withBudget([instruction(1, [], [5, 0, 0, 0, 0])]), "A with a ComputeBudget instruction in front whose five data bytes start with 05.");
for (const [kind, data] of Object.entries(BUDGET)) {
    bad14b(`budget-${kind}-short`, withBudget([instruction(1, [], data.slice(0, data.length - 1))]), `A with a ComputeBudget instruction of kind ${data[0]} in front, without its last data byte: ${data.length - 1} bytes.`);
}
for (const [kind, data] of Object.entries(BUDGET)) {
    bad14b(`budget-${kind}-long`, withBudget([instruction(1, [], cat(data, [0]))]), `A with a ComputeBudget instruction of kind ${data[0]} in front, with a 00 byte added to its data: ${data.length + 1} bytes.`);
}
bad14b("budget-price-5-bytes", withBudget([instruction(1, [], [3, 1, 0, 0, 0])]), "A with a ComputeBudget instruction in front whose data is 03 01 00 00 00: the kind of a price with the length of a limit.");
{
    const hidden = instruction(2, [0], SHORT_MEMO);
    assert(hidden[0] === 2 && hidden.length > 5, "the hidden instruction starts with 02 and is longer than 5 bytes");
    bad14b("budget-data-contains-memo", withBudget([instruction(1, [], hidden)]), "A with a ComputeBudget instruction in front whose data is the bytes of a whole Memo instruction for a different memo. Those bytes start with 02 and are longer than 5.");
}
for (const [kind, data] of Object.entries(BUDGET)) {
    const second = data.slice();
    second[1] ^= 1;
    add(`budget-${kind}-twice`, {
        rule: "14c", expected: "DuplicateComputeBudget", solana: SOLANA.accepts, stricter: "14c",
        tx: withBudget([instruction(1, [], data), instruction(1, [], second)]),
        how: `A with two ComputeBudget instructions of kind ${data[0]} in front. The two carry different numbers.`,
    });
}
add("budget-price-twice-two-key-indexes", {
    rule: "14c", expected: "DuplicateComputeBudget", solana: SOLANA.accepts, stricter: "14c",
    tx: signed(
        message({header: [1, 0, 3], keys: [OWNER_KEY, BUDGET_PROGRAM, BUDGET_PROGRAM, MEMO_PROGRAM], instructions: [instruction(1, [], BUDGET.price), instruction(2, [], BUDGET.price), instruction(3, [0], MEMO_A)]}),
        [OWNER_SEED],
    ),
    how: "The ComputeBudget program key is both key 1 and key 2, with one SetComputeUnitPrice instruction for each.",
});

// ---- rules 15 to 19

const twoMemos = signed(message({header: [1, 0, 1], keys: [OWNER_KEY, MEMO_PROGRAM], instructions: [instruction(1, [0], MEMO_A), instruction(1, [0], MEMO_B)]}), [OWNER_SEED]);
add("two-memos", {rule: 15, expected: "MultipleMemos", solana: SOLANA.accepts, stricter: "15", tx: twoMemos, how: "A valid signed transaction with two Memo instructions, for examples A and B."});
add("two-memos-two-key-indexes", {
    rule: 15, expected: "MultipleMemos", solana: SOLANA.accepts, stricter: "15",
    tx: signed(message({header: [1, 0, 2], keys: [OWNER_KEY, MEMO_PROGRAM, MEMO_PROGRAM], instructions: [instruction(1, [0], MEMO_A), instruction(2, [0], SHORT_MEMO)]}), [OWNER_SEED]),
    how: "The Memo program key is both key 1 and key 2, with one Memo instruction for each.",
});
const noMemo = add("no-memo", {
    rule: 16, expected: "NoMemo", solana: SOLANA.accepts, stricter: "16",
    tx: signed(message({header: [1, 0, 1], keys: [OWNER_KEY, BUDGET_PROGRAM], instructions: [budget("limit")]}), [OWNER_SEED]),
    how: "A valid signed transaction with only a SetComputeUnitLimit instruction.",
});
add("no-instructions", {
    rule: 16, expected: "NoMemo", solana: SOLANA.accepts, stricter: "16",
    tx: signed(message({header: [1, 0, 1], keys: [OWNER_KEY, MEMO_PROGRAM], instructions: []}), [OWNER_SEED]),
    how: "A valid signed transaction with an instruction count of zero.",
});
/** One address table lookup: a table address, one writable index, no read-only index. */
const LOOKUP = cat(filled(32, 9), [1], [0], [0]);
add("v0-one-lookup", {
    rule: 17, expected: "LookupsNotAllowed", solana: SOLANA.accepts, stricter: "17",
    tx: signed(message({v0: true, header: [1, 0, 1], keys: [OWNER_KEY, MEMO_PROGRAM], instructions: [instruction(1, [0], MEMO_A)], lookups: cat([1], LOOKUP)}), [OWNER_SEED]),
    how: "A valid signed version 0 transaction with one address table lookup. No instruction uses the looked-up account.",
});
add("trailing-byte", {rule: 18, expected: "TrailingBytes", solana: SOLANA.parser, tx: cat(A, [0]), how: "A with 00 added."});
add("trailing-byte-v0", {rule: 18, expected: "TrailingBytes", solana: SOLANA.parser, tx: cat(A0, [0]), how: "A0 with 00 added."});
add("owner-absent", {rule: 19, expected: "OwnerNotSigner", solana: SOLANA.notSigner, tx: A, owner: OTHER_KEY, how: "A checked with a key that is not in the transaction."});
add("owner-not-a-signer", {
    rule: 19, expected: "OwnerNotSigner", solana: SOLANA.notSigner,
    tx: signed(message({header: [1, 0, 2], keys: [PAYER_KEY, OWNER_KEY, MEMO_PROGRAM], instructions: [instruction(2, [0], MEMO_A)]}), [PAYER_SEED]),
    how: "A transaction signed by another key alone. The owner is key 1, a read-only key that does not sign.",
});

// ---- rule 20

const bad20 = (name, tx, how, extra = {}) => add(name, {rule: 20, expected: "BadSignature", solana: SOLANA.signature, tx, how, ...extra});
bad20("memo-bit-flipped", replaced(A, 200, [A[200] ^ 1]), "A with one bit changed in the memo, at byte 200.");
bad20("r-bit-flipped", replaced(A, 1, [A[1] ^ 1]), "A with one bit changed in R, at byte 1.");
bad20("s-bit-flipped", replaced(A, 33, [A[33] ^ 1]), "A with one bit changed in S, at byte 33.");
{
    const s = leToBig(A.slice(33, 65));
    assert(s < L && s + L < 1n << 256n, "S + L fits in 32 bytes");
    bad20("s-plus-l", replaced(A, 33, bigToLe32(s + L), 32), "A with S replaced by S + L.");
}
bad20("signed-by-other-key", cat([1], ed25519.sign(messageA, OTHER_SEED), messageA), "The message of A with a valid signature by a different key.");
{
    const swapped = separatePayer.slice();
    swapped.set(separatePayer.slice(65, 129), 1);
    swapped.set(separatePayer.slice(1, 65), 65);
    bad20("owner-index-1-signature-0", swapped, "a-separate-payer with its two signatures swapped: the owner is key 1 and its valid signature sits at index 0.");
}

// The fourteen 32-byte strings that decode to a point of small order
// (section 3 of the note).
const SMALL_ORDER = [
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
].map(unhex);
for (const encoding of SMALL_ORDER) assert(Point.fromBytes(encoding, true).isSmallOrder(), "a small-order encoding");
/** The order of a small-order point: 1, 2, 4 or 8. */
const smallOrder = (point) => [1n, 2n, 4n, 8n].find((k) => point.multiplyUnsafe(k).equals(Point.ZERO));
const hashScalar = (r, key, msg) => mod(leToBig(sha512(cat(r, key, msg))), L);
const BASE = Point.BASE.toBytes();

// A small-order key with a signature for which the plain equation holds:
// R is the base point and S is 1. The recent blockhash is changed until h is
// a multiple of the order of the key, so that [h]A is the identity and
// [1]B = B + [h]A. No secret is needed. Only condition 2 rejects it.
SMALL_ORDER.forEach((key, i) => {
    const order = smallOrder(Point.fromBytes(key, true));
    for (let counter = 0; ; counter++) {
        assert(counter < 65536, "a blockhash is found");
        const blockhash = BLOCKHASH.slice();
        blockhash[0] = counter & 0xff;
        blockhash[1] = counter >> 8;
        const msg = message({header: [1, 0, 1], keys: [key, MEMO_PROGRAM], instructions: [instruction(1, [0], MEMO_A)], blockhash});
        if (hashScalar(BASE, key, msg) % order !== 0n) continue;
        const tx = cat([1], BASE, bigToLe32(1n), msg);
        assert(Point.BASE.equals(Point.fromBytes(BASE, true).add(Point.fromBytes(key, true).multiplyUnsafe(hashScalar(BASE, key, msg)))), "the plain equation holds");
        bad20(`small-order-key-${i + 1}`, tx, `The small-order encoding ${hex(key)} as owner and as key 0, of order ${order}. R is the base point and S is 1, and the recent blockhash is chosen so that the plain equation [S]B = R + [h]A holds.`, {owner: key});
        break;
    }
});

// A small-order R with the S that makes the plain equation hold: S = h * a,
// where a is the owner's secret scalar. Only condition 4 rejects the first.
// Conditions 4 and 6 both reject the second.
{
    const a = secretScalar(OWNER_SEED);
    for (const [name, r, how] of [
        ["small-order-r-identity", unhex("01" + "00".repeat(31)), "R is the identity, written 01 00 ... 00"],
        ["non-canonical-r", unhex("ee" + "ff".repeat(30) + "7f"), "R is the identity, written ee ff ... ff 7f, which is y = p + 1"],
    ]) {
        const s = mod(hashScalar(r, OWNER_KEY, messageA) * a, L);
        const tx = cat([1], r, bigToLe32(s), messageA);
        assert(Point.BASE.multiplyUnsafe(s).equals(Point.fromBytes(OWNER_KEY).multiplyUnsafe(hashScalar(r, OWNER_KEY, messageA))), `${name}: the plain equation holds`);
        bad20(name, tx, `The message of A. ${how}, with the S that makes the plain equation hold.`);
    }
}
// The other seven standard small-order strings as R, with the S of A.
{
    const standard = SMALL_ORDER.filter((e) => same(Point.fromBytes(e, true).toBytes(), e));
    const others = standard.filter((e) => hex(e) !== "01" + "00".repeat(31));
    assert(standard.length === 8 && others.length === 7, "eight standard small-order encodings, seven besides the identity");
    others.forEach((r, i) => bad20(`small-order-r-other-${i + 1}`, replaced(A, 1, r, 32), `A with R replaced by the small-order encoding ${hex(r)}. S is the S of A.`));
}

// The same seven strings as R, each with a signature for which the plain
// equation holds. `small-order-r-other-1` to `-7` above do not show that
// condition 4 is there: their equation does not hold, so condition 6 rejects
// them on any implementation. And `small-order-r-identity` is rejected a
// second way by a verifier that refuses the identity as the computed point.
// Here only condition 4 rejects.
//
// The key is [a]B + T, with a the owner's secret scalar and T a point of
// order 8. It is not of small order, so it passes condition 2. With S = h * a
// the computed point is [S]B - [h]A = -[h]T, a small-order point. The recent
// blockhash is changed until that point is the R wanted.
{
    const a = secretScalar(OWNER_SEED);
    const ORDER_8 = Point.fromBytes(unhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"));
    assert(smallOrder(ORDER_8) === 8n, "a point of order 8");
    const keyPoint = Point.fromBytes(OWNER_KEY).add(ORDER_8);
    const key = keyPoint.toBytes();
    assert(!keyPoint.isSmallOrder() && !REFUSED.has(hex(key)) && leToBig(key) % (1n << 255n) < P, "the key is one the checker takes");
    const standard = SMALL_ORDER.filter((e) => same(Point.fromBytes(e, true).toBytes(), e));
    const others = standard.filter((e) => hex(e) !== "01" + "00".repeat(31));
    others.forEach((r, i) => {
        const rPoint = Point.fromBytes(r, true);
        for (let counter = 0; ; counter++) {
            assert(counter < 65536, "a blockhash is found");
            const blockhash = BLOCKHASH.slice();
            blockhash[0] = counter & 0xff;
            blockhash[1] = counter >> 8;
            const msg = message({header: [1, 0, 1], keys: [key, MEMO_PROGRAM], instructions: [instruction(1, [0], MEMO_A)], blockhash});
            const h = hashScalar(r, key, msg);
            const s = mod(h * a, L);
            if (!Point.BASE.multiplyUnsafe(s).subtract(keyPoint.multiplyUnsafe(h)).equals(rPoint)) continue;
            const tx = cat([1], r, bigToLe32(s), msg);
            // The computed point is R, byte for byte: conditions 1, 2, 3, 5 and 6 hold.
            assert(same(Point.BASE.multiplyUnsafe(s).subtract(keyPoint.multiplyUnsafe(h)).toBytes(), r), "the plain equation holds, and R is in standard form");
            assert(!solanaStrictVerify(key, tx.slice(1, 65), msg), "Solana's rule rejects it");
            bad20(
                `extra-small-order-r-holds-${i + 1}`, tx,
                `R is the small-order encoding ${hex(r)}, of order ${smallOrder(rPoint)}. The key is the owner's key plus a point of order 8, as owner and as key 0, and the recent blockhash is chosen so that [S]B - [h]A is exactly R. Only condition 4 of section 3 rejects it.`,
                {owner: key},
            );
            break;
        }
    });
}

// A signature for which the computed point is -R: the same y as R, and x
// with the other sign. S = h * a - r, where R = [r]B. The two encodings
// differ in one bit, the sign bit of x. Condition 6 compares all 32 bytes, so
// it rejects. A verifier that compared y alone would accept.
{
    const a = secretScalar(OWNER_SEED);
    const r = mod(leToBig(sha512(utf8(`${LABEL} / the computed point is minus R / nonce`))), L);
    const rPoint = Point.BASE.multiplyUnsafe(r);
    const rBytes = rPoint.toBytes();
    const h = hashScalar(rBytes, OWNER_KEY, messageA);
    const s = mod(h * a - r, L);
    const computed = Point.BASE.multiplyUnsafe(s).subtract(Point.fromBytes(OWNER_KEY).multiplyUnsafe(h));
    assert(computed.equals(rPoint.negate()), "the computed point is -R");
    const difference = computed.toBytes().map((byte, i) => byte ^ rBytes[i]);
    assert(difference.slice(0, 31).every((byte) => byte === 0) && difference[31] === 0x80, "the two encodings differ in the sign bit alone");
    bad20(
        "extra-computed-point-is-minus-r", cat([1], rBytes, bigToLe32(s), messageA),
        "The message of A. R is [r]B and S is h * a - r, so [S]B - [h]A is -R: the encoding of R with the sign bit of x turned. Condition 6 of section 3 rejects it.",
    );
}

// The fourteen keys the checker refuses (section 9 of the note), each with a
// valid signature. Solana accepts all fourteen. The secret scalar of each
// key is public: the key is [k]B, plus the point of order 2 for the last
// four, and the signature is made from k the ordinary way, with R = [r]B and
// S = r + h * k. Where the key has the order-2 part, r is chosen so that h is
// even.
{
    const inverse = (x) => {
        let result = 1n;
        let base = mod(x, L);
        for (let e = L - 2n; e > 0n; e >>= 1n) {
            if (e & 1n) result = (result * base) % L;
            base = (base * base) % L;
        }
        return result;
    };
    const ORDER_2 = Point.fromBytes(unhex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"));
    REFUSED_SCALARS.forEach(([n, d, withOrder2], i) => {
        const k = mod(BigInt(n) * inverse(BigInt(d)), L);
        let point = Point.BASE.multiplyUnsafe(k);
        if (withOrder2) point = point.add(ORDER_2);
        const key = point.toBytes();
        assert(hex(key) === REFUSED_KEYS[i], `refused key ${i + 1} is the one the note lists`);
        const msg = message({header: [1, 0, 1], keys: [key, MEMO_PROGRAM], instructions: [instruction(1, [0], MEMO_A)]});
        for (let attempt = 1; ; attempt++) {
            const r = mod(leToBig(sha512(utf8(`${LABEL} / refused key ${i + 1} / nonce ${attempt}`))), L);
            const rBytes = Point.BASE.multiplyUnsafe(r).toBytes();
            const h = hashScalar(rBytes, key, msg);
            if (withOrder2 && h & 1n) continue;
            const tx = cat([1], rBytes, bigToLe32(mod(r + h * k, L)), msg);
            assert(solanaStrictVerify(key, tx.slice(1, 65), msg), `refused key ${i + 1}: Solana's rule accepts the signature`);
            add(`refused-key-${i + 1}`, {
                rule: 20, expected: "BadSignature", solana: SOLANA.accepts, stricter: "20, refused key", tx, owner: key,
                how: `The refused key ${hex(key)} as owner and as key 0, in the shape of A, with a valid signature. Solana accepts it. The key's secret scalar is public.`,
            });
            break;
        }
    });
}

// ---- vectors that break two rules at once: they pin the order of checks

const order = (name, ruleNumber, expected, otherRule, tx, how, extra = {}) =>
    add(name, {rule: ruleNumber, expected, solana: SOLANA.parser, tx, how: `${how} It also breaks rule ${otherRule}.`, ...extra});
const ZERO_SIGNATURE = new Uint8Array(64);

order("order-count-before-readonly", 6, "SignatureCountMismatch", 7, replaced(replaced(A, 65, [2]), 66, [5]), "A with byte 65 set to 02 and byte 66 set to 05.");
order("order-account-list-cut", 2, "TxTruncated", 13, cat([1], ZERO_SIGNATURE, [1, 0, 1], [2], OWNER_KEY, MEMO_PROGRAM, BLOCKHASH, [1], [1], [5], [9, 0]), "One instruction that says five account indexes follow. Only two bytes follow, 09 00, and the input ends.");
order(
    "order-system-bad-index", 13, "BadAccountIndex", "14a",
    signed(message({header: [1, 0, 2], keys: [OWNER_KEY, SYSTEM_PROGRAM, MEMO_PROGRAM], instructions: [instruction(1, [9], [1]), instruction(2, [0], MEMO_A)]}), [OWNER_SEED]),
    "A signed transaction whose first instruction is for the System program and has the one account index 09.",
);
order(
    "order-second-memo-bad-index", 13, "BadAccountIndex", 15,
    signed(message({header: [1, 0, 1], keys: [OWNER_KEY, MEMO_PROGRAM], instructions: [instruction(1, [0], MEMO_A), instruction(1, [9], SHORT_MEMO)]}), [OWNER_SEED]),
    "A signed transaction with two Memo instructions. The second has the one account index 09.",
);
order("order-second-memo-cut", 2, "TxTruncated", 15, twoMemos.slice(0, twoMemos.length - 1), "two-memos without its last byte.");
order("order-budget-bad-index", 13, "BadAccountIndex", "14b", withBudget([instruction(1, [9], BUDGET.limit)]), "A with a SetComputeUnitLimit instruction in front that has the one account index 09.");
add("order-budget-long-and-duplicate", {
    rule: "14b", expected: "BadComputeBudget", solana: SOLANA.accepts, stricter: "14b",
    tx: withBudget([budget("limit"), instruction(1, [], cat(BUDGET.limit, [0]))]),
    how: "A with two SetComputeUnitLimit instructions in front. The second has a 00 byte added to its data. It also breaks rule 14c.",
});
{
    const tx = signed(message({header: [1, 0, 2], keys: [OWNER_KEY, BUDGET_PROGRAM, MEMO_PROGRAM], instructions: [instruction(2, [0], MEMO_A), instruction(1, [], cat(BUDGET.limit, [0]))]}), [OWNER_SEED]);
    order("order-budget-cut", 2, "TxTruncated", "14b", tx.slice(0, tx.length - 1), "A with a SetComputeUnitLimit instruction after the Memo instruction, with a 00 byte added to its data, without the last byte of the transaction.");
}
// The order of the fields before the instructions, and after them.
order("order-too-large-first", 1, "TxTooLarge", 3, filled(965, 0x81), "965 bytes, each 81.");
order("order-version-byte-alone", 3, "UnsupportedVersion", 2, Uint8Array.of(0x81), "The single byte 81. No signature follows.");
order("order-no-signatures-alone", 4, "NoSignatures", 2, Uint8Array.of(0x00), "The single byte 00. No message follows.");
order("order-message-version-cut", 5, "UnsupportedVersion", 2, cat([1], ZERO_SIGNATURE, [0x81]), "One signature of zero bytes, then the byte 81, and the input ends before the header.");
order("order-header-cut-count", 2, "TxTruncated", 6, cat([1], ZERO_SIGNATURE, [2]), "One signature of zero bytes, then the byte 02, and the input ends inside the header.");
order("order-header-cut-readonly", 2, "TxTruncated", 7, cat([1], ZERO_SIGNATURE, [1, 5]), "One signature of zero bytes, then the bytes 01 05, and the input ends inside the header.");
order("order-key-count-before-keys", 9, "BadHeader", 2, cat([2], ZERO_SIGNATURE, ZERO_SIGNATURE, [2, 0, 0], [1]), "Two signatures of zero bytes, the header 02 00 00 and the key count 01. The input ends before the key.");
order("order-program-index-before-count", 12, "BadProgramIndex", 11, replaced(A, 166, [0, 0x81, 0x00], 2), "A with 00 81 00 in place of bytes 166 to 167: the program index 00, then the number of account indexes written 81 00.");
order("order-bad-index-before-data-length", 13, "BadAccountIndex", 11, replaced(A, 168, [9, 0x85, 0x00], 3), "A with 09 85 00 in place of bytes 168 to 170: the account index 09, then the data length written 85 00.");
add("order-lookup-index-before-lookups", {
    rule: 13, expected: "BadAccountIndex", solana: SOLANA.accepts, stricter: "13, with lookups",
    tx: signed(message({v0: true, header: [1, 0, 1], keys: [OWNER_KEY, MEMO_PROGRAM], instructions: [instruction(1, [0, 2], MEMO_A)], lookups: cat([1], LOOKUP)}), [OWNER_SEED]),
    how: "A valid signed version 0 transaction with one address table lookup, whose Memo instruction lists index 02, the looked-up account. Solana accepts it. It also breaks rule 17.",
});
add("order-no-memo-before-lookups", {
    rule: 16, expected: "NoMemo", solana: SOLANA.accepts, stricter: "16",
    tx: signed(message({v0: true, header: [1, 0, 1], keys: [OWNER_KEY, BUDGET_PROGRAM], instructions: [budget("limit")], lookups: cat([1], LOOKUP)}), [OWNER_SEED]),
    how: "A valid signed version 0 transaction with only a SetComputeUnitLimit instruction and one address table lookup. It also breaks rule 17.",
});
order("order-no-memo-before-trailing", 16, "NoMemo", 18, cat(noMemo, [0]), "no-memo with 00 added.");
order("order-trailing-before-owner", 18, "TrailingBytes", 19, cat(A, [0]), "A with 00 added, checked with a key that is not in the transaction.", {owner: OTHER_KEY});

// ---- the vectors the note lists as added with the code
//
// Section 6 of the note names them in a table of their own, with the eight
// `extra-` signature vectors above. They pin statements of sections 4, 5 and
// 8 that the note's first tables have no vector for, and the largest accepted
// transactions the gas test measures.

const extra = (name, expected, solana, tx, how, more = {}) => add(name, {rule: expected === "accept" ? "accept" : more.rule, expected, solana, tx, how, ...more});
extra("extra-empty-memo", "accept", SOLANA.accepts, signed(message({header: [1, 0, 1], keys: [OWNER_KEY, MEMO_PROGRAM], instructions: [instruction(1, [0], [])]}), [OWNER_SEED]), "The shape of A with a memo of zero bytes. memoHash is the hash of the empty string.");
{
    const tx = listed(794, new Uint8Array(0));
    assert(tx.length === 964, "extra-most-account-indexes is 964 bytes");
    extra("extra-most-account-indexes", "accept", SOLANA.accepts, tx, "The shape of A with an empty memo and the owner's index listed 794 times, the most that fits. Exactly 964 bytes. The transaction with the most bytes for the parser to look at one by one.");
}
{
    // Four ComputeBudget instructions, and a Memo instruction that lists as
    // many indexes as then fit: the most work for the parser in 964 bytes.
    // The same transaction with one index is this much shorter than with
    // `count` of them: count - 1 indexes, and one more byte for the count.
    const withOne = withBudget([budget("heap"), budget("limit"), budget("price"), budget("loaded")], new Uint8Array(0)).length;
    const count = 964 - withOne;
    const tx = signed(
        message({
            header: [1, 0, 2], keys: [OWNER_KEY, BUDGET_PROGRAM, MEMO_PROGRAM],
            instructions: [budget("heap"), budget("limit"), budget("price"), budget("loaded"), instruction(2, new Uint8Array(count), [])],
        }),
        [OWNER_SEED],
    );
    assert(tx.length === 964, `extra-most-parser-work is 964 bytes, got ${tx.length}`);
    extra("extra-most-parser-work", "accept", SOLANA.accepts, tx, `One instruction of each of the four ComputeBudget kinds, and a Memo instruction with an empty memo that lists the owner's index ${count} times, the most that then fits. Exactly 964 bytes. The accepted transaction with the most work for the parser.`);
}
{
    // The most gas found for an accepted transaction. Two things are added
    // to `extra-most-parser-work`.
    //
    // It is a version 0 transaction: 335 gas more for the parser, and two
    // account indexes fewer.
    //
    // And its recent blockhash is chosen so that the signature check does
    // the most work. The check multiplies with the two numbers S and h, two
    // bits of each at a time, and does one addition for each of those places
    // unless all four bits are zero. With a blockhash taken as it comes,
    // about 8 of the 126 places are skipped. Here none is. An owner can
    // search for such a blockhash, so a gas ceiling has to allow for it.
    //
    // The blockhash is BLOCKHASH with a counter in its first three bytes.
    // MOST_GAS_COUNTER is the first counter from 0 with no place skipped.
    // `node gen-signed-tx.mjs --search-most-gas` searches again and prints
    // it. The search signs a few thousand transactions, so it is not run
    // every time: the constant is checked instead.
    const MOST_GAS_COUNTER = 2197;
    const withOne = signed(
        message({
            v0: true, header: [1, 0, 2], keys: [OWNER_KEY, BUDGET_PROGRAM, MEMO_PROGRAM],
            instructions: [budget("heap"), budget("limit"), budget("price"), budget("loaded"), instruction(2, [0], [])],
        }),
        [OWNER_SEED],
    ).length;
    const count = 964 - withOne;
    const build = (counter) => {
        const blockhash = BLOCKHASH.slice();
        blockhash[0] = counter & 0xff;
        blockhash[1] = (counter >> 8) & 0xff;
        blockhash[2] = counter >> 16;
        const msg = message({
            v0: true, header: [1, 0, 2], keys: [OWNER_KEY, BUDGET_PROGRAM, MEMO_PROGRAM], blockhash,
            instructions: [budget("heap"), budget("limit"), budget("price"), budget("loaded"), instruction(2, new Uint8Array(count), [])],
        });
        return {msg, tx: signed(msg, [OWNER_SEED])};
    };
    /** The places, of 126, where the multiplication with S and h skips its addition. -1 if the top place is empty. */
    const skipped = ({msg, tx}) => {
        const s = leToBig(tx.slice(33, 65));
        const h = hashScalar(tx.slice(1, 33), OWNER_KEY, msg);
        const pair = (n, place) => (n >> BigInt(2 * place)) & 3n;
        assert(s >> 252n === 0n && h >> 252n === 0n, "S and h are below 2^252");
        if (pair(s, 125) === 0n && pair(h, 125) === 0n) return -1;
        let empty = 0;
        for (let place = 0; place < 125; place++) if (pair(s, place) === 0n && pair(h, place) === 0n) empty++;
        return empty;
    };
    if (process.argv.includes("--search-most-gas")) {
        for (let counter = 0; counter < 1 << 24; counter++) {
            if (skipped(build(counter)) !== 0) continue;
            console.log(`MOST_GAS_COUNTER = ${counter}`);
            process.exit(0);
        }
        throw new Error("no counter found");
    }
    const found = build(MOST_GAS_COUNTER);
    assert(found.tx.length === 964, `extra-most-gas is 964 bytes, got ${found.tx.length}`);
    assert(skipped(found) === 0, "extra-most-gas: the multiplication skips no addition. Search again with --search-most-gas.");
    extra("extra-most-gas", "accept", SOLANA.accepts, found.tx, `extra-most-parser-work as a version 0 transaction, with ${count} account indexes, and with a recent blockhash chosen so that the signature check skips none of its additions. Exactly 964 bytes. The accepted transaction with the most gas found.`);
}
extra("extra-memo-no-accounts", "accept", SOLANA.accepts, signed(message({header: [1, 0, 1], keys: [OWNER_KEY, MEMO_PROGRAM], instructions: [instruction(1, [], MEMO_A)]}), [OWNER_SEED]), "A whose Memo instruction lists no account.", {memoId: MEMO_A_ID});
extra("extra-budget-after-memo", "accept", SOLANA.accepts, signed(message({header: [1, 0, 2], keys: [OWNER_KEY, MEMO_PROGRAM, BUDGET_PROGRAM], instructions: [instruction(1, [0], MEMO_A), instruction(2, [], BUDGET.price)]}), [OWNER_SEED]), "A with a SetComputeUnitPrice instruction after the Memo instruction, and the ComputeBudget key after the Memo key.", {memoId: MEMO_A_ID});
extra(
    "extra-owner-third-signer", "accept", SOLANA.accepts,
    signed(message({header: [3, 2, 1], keys: [PAYER_KEY, OTHER_KEY, OWNER_KEY, MEMO_PROGRAM], instructions: [instruction(3, [2, 1, 0], MEMO_A)]}), [PAYER_SEED, OTHER_SEED, OWNER_SEED]),
    "Three signers. The owner is key 2, marked read-only, and its signature is signature 2.",
    {memoId: MEMO_A_ID},
);
{
    // The owner's key at two signer positions. The first position counts.
    const msg = message({header: [2, 0, 1], keys: [OWNER_KEY, OWNER_KEY, MEMO_PROGRAM], instructions: [instruction(2, [0], MEMO_A)]});
    const valid = ed25519.sign(msg, OWNER_SEED);
    const invalid = valid.slice();
    invalid[0] ^= 1;
    extra("extra-owner-key-twice-first-valid", "accept", SOLANA.accepts, cat([2], valid, invalid, msg), "The owner's key is both key 0 and key 1. Signature 0 is valid and signature 1 is not. The first position counts.", {memoId: MEMO_A_ID});
    extra("extra-owner-key-twice-second-valid", "BadSignature", SOLANA.signature, cat([2], invalid, valid, msg), "The owner's key is both key 0 and key 1. Signature 1 is valid and signature 0 is not. The first position counts.", {rule: 20});
}
extra("extra-account-index-0x80", "BadAccountIndex", SOLANA.parser, replaced(A, 168, [0x80]), "A with byte 168, the account index, set to 80: an index with its top bit set.", {rule: 13});
extra("extra-account-index-0xff", "BadAccountIndex", SOLANA.parser, replaced(A, 168, [0xff]), "A with byte 168, the account index, set to ff.", {rule: 13});
extra("extra-lookup-count-0x80", "LookupsNotAllowed", SOLANA.parser, replaced(A0, A0.length - 1, [0x80]), "A0 with its last byte, the lookup count, set to 80.", {rule: 17});

// ------------------------------------------------------------------- main

// Every rule of the note has a vector that is rejected by it.
for (const rule of Object.keys(RULE_ERRORS)) {
    assert(cases.some((c) => c.rule === rule), `rule ${rule} has a vector`);
}

const file = {
    description:
        "Signed Solana transactions for the signature checker: one for each vector spec/signature-checker.md names in " +
        "section 6, and no other. `owner` and `signedTx` are the two arguments of " +
        "check(owner, signedTx). `expected` is \"accept\", with `memoHash` and `txHash` as the two results, or the " +
        "name of the one error the call must revert with. `rule` is the rule of the note the vector is for.",
    warning:
        "SYNTHETIC. Built byte by byte and signed by the generator script. Not signed by a wallet, never sent to a " +
        "network, made-up recent blockhash. The keys are not secrets: the owner is the first test key of RFC 8032, " +
        "section 7.1, and the others are derived from public labels. Never send funds to them.",
    solana:
        "`solana` is what Solana's own code says about the same bytes: \"accepts\" (the validator's parser accepts " +
        "them and the owner's signature verifies), \"parser-rejects\", \"owner-signature-fails\" or " +
        "\"owner-not-a-signer\". `solanaAccepts` is true for the first only. crates/sig-oracle checks both with " +
        "agave-transaction-view 10.1.0 and solana-signature 3.6.0. Where the checker rejects and Solana accepts, " +
        "`stricterThanSolana` names the rule of the note that explains it.",
    note: "spec/signature-checker.md, sections 6 and 7",
    generatedBy: "scripts/vectors/gen-signed-tx.mjs",
    keys: {
        owner: {key: hex0x(OWNER_KEY), from: "RFC 8032, section 7.1, TEST 1. A published test key."},
        feePayer: {key: hex0x(PAYER_KEY), from: `ed25519 seed = sha256("${LABEL} / fee payer / never fund")`},
        otherSigner: {key: hex0x(OTHER_KEY), from: `ed25519 seed = sha256("${LABEL} / another signer / never fund")`},
    },
    recentBlockhash: hex0x(BLOCKHASH),
    errors: ERRORS,
    count: cases.length,
    cases,
};

const sameFile = writeOrCheck(vectorPath("signed-tx.json"), file, check, `${cases.length} cases`);
const accepted = cases.filter((c) => c.expected === "accept").length;
const stricter = cases.filter((c) => c.stricterThanSolana).length;
console.log(`  ${accepted} accepted, ${cases.length - accepted} rejected; the checker is stricter than Solana in ${stricter}`);
if (!sameFile) {
    console.error("vectors/signed-tx.json differs from what this script writes. Run it without --check and commit.");
    process.exit(1);
}
