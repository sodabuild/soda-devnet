// Writes vectors/approval.json: the five worked examples of spec/approval.md,
// section 9, each with its fields, its memo text and its approval id.
//
//   node gen-approval.mjs           write the file
//   node gen-approval.mjs --check   fail if the committed file differs
//
// Run it from scripts/vectors/ after `npm ci`. It needs no network and no key.
//
// The memo lengths and the approval ids are the ones the note prints. This
// script builds each memo from its fields and fails if it gets another
// length or another id. The accounts and the verifier in the examples are
// made up. The owner is a published RFC 8032 test key: never send funds to
// it.

import {PublicKey} from "@solana/web3.js";
import {examples, abiEncode, base58, unbase58, unhex, hex0x, memoText} from "./lib/approval.mjs";
import {vectorPath, writeOrCheck} from "./lib/output.mjs";

const check = process.argv.includes("--check");

function assert(cond, what) {
    if (!cond) throw new Error("self-check failed: " + what);
}

// The base58 here is written from the note. Compare it with the one
// @solana/web3.js uses, and check that every text decodes to its bytes.
for (const sample of [
    "0x" + "00".repeat(32),
    "0x" + "ff".repeat(32),
    "0x" + "00".repeat(31) + "01",
    "0x00" + "ab".repeat(31),
    "0xd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    "0xce59db5080fc2c6d3bcf7ca90712d3c2e5e6c28f27f0dfbb9953bdb0894c03ab",
]) {
    const bytes = unhex(sample);
    assert(base58(bytes) === new PublicKey(bytes).toBase58(), `base58 of ${sample} agrees with @solana/web3.js`);
    assert(hex0x(unbase58(base58(bytes))) === sample, `base58 of ${sample} decodes to the same bytes`);
}

/** The fields in the order of the struct, which is the order of the memo. */
const FIELD_ORDER = ["approvalType", "chainId", "account", "owner", "target", "value", "dataHash", "nonce", "deadline", "maxFee", "sourceNetwork"];
const inStructOrder = (a) => Object.fromEntries(FIELD_ORDER.map((field) => [field, a[field]]));

const cases = examples().map((e) => {
    assert(Object.keys(e.approval).length === FIELD_ORDER.length, `${e.name}: eleven fields`);
    assert(memoText(e.approval) === e.memo, `${e.name}: one text for one approval`);
    assert(/^[\x20-\x7e]+$/.test(e.memo), `${e.name}: the memo is printable ASCII`);
    const encoded = abiEncode(e.approval);
    assert(encoded.length === 2 + 11 * 64, `${e.name}: the ABI encoding is eleven words`);
    return {
        name: e.name,
        description: e.description,
        approval: inStructOrder(e.approval),
        ...(e.data === null ? {} : {data: e.data}),
        abiEncoded: encoded,
        memo: e.memo,
        memoLength: e.memoLength,
        approvalId: e.approvalId,
    };
});

const file = {
    description:
        "The five worked examples of spec/approval.md, section 9. `approval` holds the eleven fields of the Approval " +
        "struct: `approvalType` is 0 execute, 1 cancel or 2 set-verifier; numbers are decimal strings; `owner` and " +
        "`sourceNetwork` are 32 bytes of hex and appear in the memo as base58. `memo` is the text of section 3, " +
        "`approvalId` is keccak256 of its bytes, and `abiEncoded` is the ABI encoding of the struct, eleven words. " +
        "`data` is the calldata `dataHash` was computed from, where the note gives one.",
    warning:
        "The accounts and the verifier are made up. They are not deployments. The owner is a published RFC 8032 " +
        "test key: never send funds to it.",
    note: "spec/approval.md, section 9",
    generatedBy: "scripts/vectors/gen-approval.mjs",
    count: cases.length,
    cases,
};

const same = writeOrCheck(vectorPath("approval.json"), file, check, `${cases.length} cases`);
if (!same) {
    console.error("vectors/approval.json differs from what this script writes. Run it without --check and commit.");
    process.exit(1);
}
