// Records vectors/sha512/nist-cavp.json from NIST's SHA test vectors.
//
//   node record-sha512-nist.mjs <folder>
//
// <folder> holds SHA512ShortMsg.rsp and SHA512LongMsg.rsp, unpacked from
// NIST's "SHA Test Vectors for Hashing Byte-Oriented Messages":
//
//   https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/shabytetestvectors.zip
//
// This is the one script here that needs a download. CI does not run it. The
// two files are not committed: the long one is 1.7 MB. The output names them
// by SHA-256, and gen-sha512.mjs checks every recorded digest against
// @noble/hashes on each run.
//
// Recorded: all 129 short messages (0 to 128 bytes), the long messages of up
// to 2,048 bytes (227 to 2,009 bytes, 19 of them), and the longest (12,800
// bytes, 101 blocks). The signature checker never hashes more than 963 bytes.

import {readFileSync, writeFileSync, mkdirSync} from "node:fs";
import {dirname, join} from "node:path";
import {fileURLToPath} from "node:url";
import {sha256} from "@noble/hashes/sha2.js";

const here = dirname(fileURLToPath(import.meta.url));
const outDir = join(here, "..", "..", "vectors", "sha512");
const folder = process.argv[2];
if (!folder) {
    console.error("usage: node record-sha512-nist.mjs <folder with SHA512ShortMsg.rsp and SHA512LongMsg.rsp>");
    process.exit(2);
}

const SOURCE_URL =
    "https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/shabytetestvectors.zip";
const LONG_LIMIT = 2048;
const hex = (b) => Buffer.from(b).toString("hex");

/** Reads the `Len`, `Msg`, `MD` triples of a CAVS response file. `Len` is in bits. */
function parse(file) {
    const bytes = readFileSync(join(folder, file));
    const cases = [];
    let current = {};
    for (const line of bytes.toString("latin1").split(/\r?\n/)) {
        const match = /^(Len|Msg|MD) = (\S+)$/.exec(line.trim());
        if (!match) continue;
        current[match[1]] = match[2];
        if (match[1] !== "MD") continue;
        const bits = Number(current.Len);
        if (bits % 8 !== 0) throw new Error(`${file}: a length that is not whole bytes`);
        // The file writes the empty message as "Msg = 00" with "Len = 0".
        const message = bits === 0 ? "" : current.Msg;
        if (message.length !== bits / 4) throw new Error(`${file}: Msg does not have Len bits`);
        cases.push({length: bits / 8, message: "0x" + message, digest: "0x" + current.MD});
        current = {};
    }
    return {sha256: hex(sha256(bytes)), cases};
}

const short = parse("SHA512ShortMsg.rsp");
const long = parse("SHA512LongMsg.rsp");
if (short.cases.length !== 129 || long.cases.length !== 128) throw new Error("unexpected number of cases");
const longest = long.cases.reduce((a, b) => (b.length > a.length ? b : a));
const cases = [
    ...short.cases.map((c) => ({name: `short-${c.length}`, file: "SHA512ShortMsg.rsp", ...c})),
    ...long.cases.filter((c) => c.length <= LONG_LIMIT).map((c) => ({name: `long-${c.length}`, file: "SHA512LongMsg.rsp", ...c})),
    {name: `long-${longest.length}`, file: "SHA512LongMsg.rsp", ...longest},
];

const out = {
    description:
        "SHA-512 test vectors recorded from NIST's Cryptographic Algorithm Validation Program: every short message, " +
        `the long messages of up to ${LONG_LIMIT} bytes, and the longest. \`digest\` is the MD value NIST publishes.`,
    source: SOURCE_URL,
    sourceFiles: {
        "SHA512ShortMsg.rsp": {sha256: short.sha256, casesInFile: short.cases.length},
        "SHA512LongMsg.rsp": {sha256: long.sha256, casesInFile: long.cases.length},
    },
    recordedBy: "scripts/vectors/record-sha512-nist.mjs",
    recordedOn: "2026-12-08",
    count: cases.length,
    cases,
};
mkdirSync(outDir, {recursive: true});
writeFileSync(join(outDir, "nist-cavp.json"), JSON.stringify(out, null, 2) + "\n");
console.log(`wrote vectors/sha512/nist-cavp.json (${cases.length} cases)`);
