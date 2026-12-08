// The approval memo of spec/approval.md, built from the fields, and the five
// worked examples of its section 9. Shared by gen-approval.mjs and
// gen-signed-tx.mjs.
//
// This is test tooling. The contract that builds the memo on the chain
// (ApprovalLib) and the SDK's builder do not exist yet. When they do, they
// are checked against vectors/approval.json, which this code writes.

import {keccak_256} from "@noble/hashes/sha3.js";

export const hex = (b) => Buffer.from(b).toString("hex");
export const hex0x = (b) => "0x" + hex(b);
export const unhex = (s) => new Uint8Array(Buffer.from(s.replace(/^0x/, ""), "hex"));
export const ascii = (s) => new Uint8Array(Buffer.from(s, "ascii"));

// ----------------------------------------------------------------- base58

const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/** Base58 as section 1 of the note defines it, for any number of bytes. */
export function base58(bytes) {
    let zeros = 0;
    while (zeros < bytes.length && bytes[zeros] === 0) zeros++;
    let n = BigInt("0x" + (hex(bytes) || "0"));
    let digits = "";
    while (n > 0n) {
        digits = ALPHABET[Number(n % 58n)] + digits;
        n /= 58n;
    }
    return "1".repeat(zeros) + digits;
}

/** The bytes a base58 text stands for, or null if a character is not in the alphabet. */
export function unbase58(text) {
    let zeros = 0;
    while (zeros < text.length && text[zeros] === "1") zeros++;
    let n = 0n;
    for (const c of text) {
        const digit = ALPHABET.indexOf(c);
        if (digit < 0) return null;
        n = n * 58n + BigInt(digit);
    }
    let digits = n.toString(16);
    if (digits.length % 2) digits = "0" + digits;
    const body = n === 0n ? new Uint8Array(0) : unhex(digits);
    const out = new Uint8Array(zeros + body.length);
    out.set(body, zeros);
    return out;
}

// ------------------------------------------------------------------- memo

export const TYPE_WORDS = ["execute", "cancel", "set-verifier"];

/**
 * The memo text of section 3. `a` holds the eleven fields: `approvalType` as
 * 0, 1 or 2, the numbers as decimal strings, the addresses and hashes as
 * lower-case hex with "0x", `owner` and `sourceNetwork` as 32 bytes of hex.
 */
export function memoText(a) {
    return (
        "SODA approval v2" +
        `|type=${TYPE_WORDS[a.approvalType]}` +
        `|chain=${a.chainId}` +
        `|account=${a.account}` +
        `|owner=${base58(unhex(a.owner))}` +
        `|target=${a.target}` +
        `|value=${a.value}` +
        `|datahash=${a.dataHash}` +
        `|nonce=${a.nonce}` +
        `|deadline=${a.deadline}` +
        `|maxfee=${a.maxFee}` +
        `|source=${base58(unhex(a.sourceNetwork))}`
    );
}

/** The approval id of section 4: keccak256 of the memo bytes. */
export const approvalId = (memo) => hex0x(keccak_256(ascii(memo)));

const word = (n) => BigInt(n).toString(16).padStart(64, "0");

/**
 * The ABI encoding of the `Approval` struct of section 1: eleven 32-byte
 * words, in field order.
 */
export function abiEncode(a) {
    return (
        "0x" +
        word(a.approvalType) +
        word(a.chainId) +
        word(a.account) +
        a.owner.slice(2) +
        word(a.target) +
        word(a.value) +
        a.dataHash.slice(2) +
        word(a.nonce) +
        word(a.deadline) +
        word(a.maxFee) +
        a.sourceNetwork.slice(2)
    );
}

// --------------------------------------------------------------- examples

// The values of section 9. The owner is the public key of the first test
// vector of RFC 8032, section 7.1: a published test key. Never send funds
// to it. The account and the verifier are made up.
export const OWNER = "0xd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const SOURCE = "0xce59db5080fc2c6d3bcf7ca90712d3c2e5e6c28f27f0dfbb9953bdb0894c03ab"; // Solana devnet genesis hash
const ACCOUNT = "0x9c5b3a1f2e4d6c8b0a9f7e5d3c1b2a4f6e8d0c1b";
const ZERO_20 = "0x" + "00".repeat(20);
const ZERO_32 = "0x" + "00".repeat(32);
const FF_20 = "0x" + "ff".repeat(20);
const FF_32 = "0x" + "ff".repeat(32);
const U64_MAX = ((1n << 64n) - 1n).toString();
const U256_MAX = ((1n << 256n) - 1n).toString();

/** The calldata of example A: depositETH(pool, onBehalfOf, 0) on the Aave V3 WETH gateway. */
export const EXAMPLE_A_CALLDATA =
    "0x474cf53d" +
    "0000000000000000000000008bab6d1b75f19e9ed9fce8b9bd338844ff79ae27" +
    "0000000000000000000000009c5b3a1f2e4d6c8b0a9f7e5d3c1b2a4f6e8d0c1b" +
    "0".repeat(64);

const shared = {
    chainId: "84532",
    account: ACCOUNT,
    owner: OWNER,
    deadline: "1796731800",
    maxFee: "50000000000000",
    sourceNetwork: SOURCE,
};

/**
 * The five examples, with what the note prints for each: the memo length and
 * the approval id. `examples()` fails if this code builds anything else.
 */
const EXAMPLES = [
    {
        name: "example-a-execute",
        description: "Example A: deposit 0.0001 ETH into Aave V3 through its WETH gateway.",
        approval: {
            ...shared,
            approvalType: 0,
            target: "0x0568130e794429d2eebc4dafe18f25ff1a1ed8b6",
            value: "100000000000000",
            dataHash: hex0x(keccak_256(unhex(EXAMPLE_A_CALLDATA))),
            nonce: "1",
        },
        data: EXAMPLE_A_CALLDATA,
        memoLength: 393,
        approvalId: "0x5562e690e48b453a00754a64b39b5229e26706d42648d1c66c8ad6a9772ff216",
    },
    {
        name: "example-b-cancel",
        description: "Example B: cancel whatever was approved for nonce 2.",
        approval: {...shared, approvalType: 1, target: ZERO_20, value: "0", dataHash: ZERO_32, nonce: "2"},
        data: "0x",
        memoLength: 378,
        approvalId: "0x6e83e039472ae28023b7c5defdc7a8ded242479a36bfd4af7c8c359fd13a671b",
    },
    {
        name: "example-c-set-verifier",
        description: "Example C: point the account at a made-up verifier.",
        approval: {
            ...shared,
            approvalType: 2,
            target: "0x7e57ab1e00000000000000000000000000c0ffee",
            value: "0",
            dataHash: ZERO_32,
            nonce: "0",
        },
        data: "0x",
        memoLength: 384,
        approvalId: "0x23f498a8523d9d542753478d1fc5511e0e7b3027a7cc486ef717074a3fbd438f",
    },
    {
        name: "example-d-smallest",
        description: "Example D: the smallest memo, a cancel with every field zero. An encoding example only.",
        approval: {
            approvalType: 1,
            chainId: "0",
            account: ZERO_20,
            owner: ZERO_32,
            target: ZERO_20,
            value: "0",
            dataHash: ZERO_32,
            nonce: "0",
            deadline: "0",
            maxFee: "0",
            sourceNetwork: ZERO_32,
        },
        data: "0x",
        memoLength: 328,
        approvalId: "0x647a1e1ee1cbeb5fb64e6f6acb8b41535de8f8ce19b3d285d812e5c01f302b03",
    },
    {
        name: "example-e-largest",
        description: "Example E: the largest memo, an execute with every field at its maximum. An encoding example only.",
        approval: {
            approvalType: 0,
            chainId: U64_MAX,
            account: FF_20,
            owner: FF_32,
            target: FF_20,
            value: U256_MAX,
            dataHash: FF_32,
            nonce: U64_MAX,
            deadline: U64_MAX,
            maxFee: U256_MAX,
            sourceNetwork: FF_32,
        },
        data: null,
        memoLength: 564,
        approvalId: "0x20f32f145c07235081110abe0a5015b28330b65e532b0678f8f58eb520a92597",
    },
];

/** The five examples with their memo, checked against what the note prints. */
export function examples() {
    return EXAMPLES.map((e) => {
        const memo = memoText(e.approval);
        if (ascii(memo).length !== e.memoLength) throw new Error(`${e.name}: the memo is ${memo.length} bytes, the note says ${e.memoLength}`);
        if (approvalId(memo) !== e.approvalId) throw new Error(`${e.name}: the approval id is not the one the note prints`);
        return {...e, memo};
    });
}

/** The memo text of one example, by its letter. */
export function exampleMemo(letter) {
    const found = examples().find((e) => e.name.startsWith(`example-${letter.toLowerCase()}-`));
    if (!found) throw new Error(`no example ${letter}`);
    return found.memo;
}
