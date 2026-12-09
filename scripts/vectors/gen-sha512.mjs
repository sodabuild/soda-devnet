// Writes the SHA-512 test data into vectors/sha512/generated.json and checks
// the recorded NIST file next to it.
//
//   node gen-sha512.mjs           write generated.json
//   node gen-sha512.mjs --check   fail if the committed file differs
//
// Run it from scripts/vectors/ after `npm ci`. It needs no network.
//
// Why: the signature checker's SHA-512 is new assembly code that no audit
// covers. SHA-512 has one right answer for every input, so it is compared
// here with a reference, @noble/hashes, on every input length the checker can
// meet and a little beyond.
//
// Both modes also check vectors/sha512/nist-cavp.json, which this script does
// not write: every digest in it must be what @noble/hashes computes. That
// file is recorded from NIST by record-sha512-nist.mjs.

import {readFileSync, writeFileSync, mkdirSync} from "node:fs";
import {dirname, join} from "node:path";
import {fileURLToPath} from "node:url";
import {sha512} from "@noble/hashes/sha2.js";
import {keccak_256} from "@noble/hashes/sha3.js";

const here = dirname(fileURLToPath(import.meta.url));
const outDir = join(here, "..", "..", "vectors", "sha512");
const check = process.argv.includes("--check");

const utf8 = (s) => new TextEncoder().encode(s);
const hex0x = (b) => "0x" + Buffer.from(b).toString("hex");
const unhex0x = (s) => new Uint8Array(Buffer.from(s.slice(2), "hex"));
const cat = (...parts) => new Uint8Array(Buffer.concat(parts.map((p) => Buffer.from(p))));
const be32 = (n) => Uint8Array.of(n >>> 24, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);

function assert(cond, what) {
    if (!cond) throw new Error("self-check failed: " + what);
}

/** SHA-512 blocks needed for a message of this many bytes: 17 bytes of padding at least. */
const blocksOf = (length) => Math.ceil((length + 17) / 128);

// ------------------------------------------------- every length, 0 to 1152
//
// The message of length n is the first n bytes of
//
//   keccak256(LABEL || be32(n) || be32(0)) || keccak256(LABEL || be32(n) || be32(1)) || ...
//
// so the messages of two lengths share no bytes. The file holds the digests
// only: the Solidity test builds the same messages with the EVM's keccak256.
//
// 1152 bytes is nine full blocks of input. The largest input of the signature
// checker is 963 bytes, 64 and a message of 899: eight blocks. Every block
// count from 1 to 10 and every position of the padding inside a block occurs.

const LABEL = "soda-devnet sha512 vectors";
const MAX_LENGTH = 1152;

function messageOfLength(n) {
    const out = new Uint8Array(n);
    for (let i = 0; i * 32 < n; i++) {
        const chunk = keccak_256(cat(utf8(LABEL), be32(n), be32(i)));
        out.set(chunk.subarray(0, Math.min(32, n - i * 32)), i * 32);
    }
    return out;
}

const digests = [];
const blockCounts = new Set();
for (let n = 0; n <= MAX_LENGTH; n++) {
    digests.push(hex0x(sha512(messageOfLength(n))));
    blockCounts.add(blocksOf(n));
}
assert([1, 2, 3, 4, 5, 6, 7, 8, 9, 10].every((b) => blockCounts.has(b)), "block counts 1 to 10 all occur");
assert(new Set(digests).size === digests.length, "all digests differ");

// ------------------------------------------------- one repeated byte
//
// Messages of one repeated byte at the lengths around each boundary: a word
// of 32 bytes, the 112 bytes that still leave room for the length in the
// same block, and a block of 128 bytes. 0xff makes every addition carry;
// 0x80 is the padding byte itself.

const FILLS = [0x00, 0xff, 0x80, 0x7f];
const BOUNDARY_LENGTHS = [
    1, 31, 32, 33, 63, 64, 65, 110, 111, 112, 113, 119, 120, 121, 127, 128, 129, 239, 240, 241, 255, 256, 257, 367, 368,
    383, 384, 962, 963, 964, 1007, 1008, 1023, 1024, 1025, 1135, 1136, 1151, 1152,
];
const repeated = [];
for (const fill of FILLS) {
    for (const length of BOUNDARY_LENGTHS) {
        repeated.push({fill, length, digest: hex0x(sha512(new Uint8Array(length).fill(fill)))});
    }
}

// ------------------------------------------------- the FIPS 180 examples
//
// The three example messages of FIPS 180-2, appendix C. The digests below
// are typed from the standard, not computed, and compared with the reference
// here. "long" is one million times the letter a; the file gives its length
// and the test builds it.

const FIPS = [
    {
        name: "fips180-one-block",
        text: "abc",
        digest:
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a" +
            "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    },
    {
        name: "fips180-two-blocks",
        text:
            "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno" +
            "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
        digest:
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018" +
            "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
    },
];
const MILLION_A = {
    name: "fips180-long",
    repeatedByte: 0x61,
    length: 1_000_000,
    digest:
        "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973eb" +
        "de0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b",
};
const fips = FIPS.map(({name, text, digest}) => {
    assert(hex0x(sha512(utf8(text))) === "0x" + digest, `${name}: the reference gives the digest of the standard`);
    return {name, message: hex0x(utf8(text)), length: text.length, digest: "0x" + digest};
});
assert(
    hex0x(sha512(new Uint8Array(MILLION_A.length).fill(MILLION_A.repeatedByte))) === "0x" + MILLION_A.digest,
    "fips180-long: the reference gives the digest of the standard",
);

const generated = {
    description:
        "SHA-512 digests to compare an implementation with. `digests[n]` is the digest of the message of length n, for " +
        "every n from 0 to `maxLength`; `contentRule` says how that message is made. `repeated`: messages of one " +
        "repeated byte at boundary lengths. `fips180`: the example messages of FIPS 180-2, appendix C, with the digests " +
        "printed there; `fips180Long` is one million times the byte 0x61.",
    generatedBy: "scripts/vectors/gen-sha512.mjs",
    reference: "@noble/hashes 2.0.1, sha512",
    contentRule:
        "Message n is the first n bytes of keccak256(label || be32(n) || be32(0)) || keccak256(label || be32(n) || be32(1)) || ..., " +
        "where be32 is a 4-byte big-endian number and label is the ASCII string in `label`.",
    label: LABEL,
    maxLength: MAX_LENGTH,
    count: digests.length,
    digests,
    repeatedCount: repeated.length,
    repeated,
    fips180Count: fips.length,
    fips180: fips,
    fips180Long: {...MILLION_A, digest: "0x" + MILLION_A.digest},
};

// ------------------------------------------------- the recorded NIST file

const nistPath = join(outDir, "nist-cavp.json");
const nist = JSON.parse(readFileSync(nistPath, "utf8"));
assert(nist.count === nist.cases.length && nist.count > 0, "nist-cavp.json: count");
for (const c of nist.cases) {
    const message = unhex0x(c.message);
    assert(message.length === c.length, `nist-cavp.json ${c.name}: length`);
    assert(hex0x(sha512(message)) === c.digest, `nist-cavp.json ${c.name}: the reference gives NIST's digest`);
}
console.log(`checked  vectors/sha512/nist-cavp.json (${nist.count} cases agree with the reference)`);

// ------------------------------------------------------------------ main

const text = JSON.stringify(generated, null, 2) + "\n";
const path = join(outDir, "generated.json");
if (check) {
    let committed = null;
    try {
        committed = readFileSync(path, "utf8");
    } catch {
        // missing file
    }
    if (committed !== text) {
        console.log("DIFFERENT vectors/sha512/generated.json");
        console.error("The file differs from what this script writes. Run it without --check and commit.");
        process.exit(1);
    }
    console.log("same      vectors/sha512/generated.json");
} else {
    mkdirSync(outDir, {recursive: true});
    writeFileSync(path, text);
    console.log(`wrote vectors/sha512/generated.json (${digests.length} lengths, ${repeated.length} repeated-byte, ${fips.length + 1} FIPS 180)`);
}
