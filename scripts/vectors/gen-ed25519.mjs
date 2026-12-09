// Writes the ed25519 test data into vectors/ed25519/.
//
//   node gen-ed25519.mjs           write the files
//   node gen-ed25519.mjs --check   fail if a committed file differs
//
// Run it from scripts/vectors/ after `npm ci`. It needs no network and no key.
// The output is the same on every run: every key is derived from a fixed,
// public label, and every "random" byte comes from SHA-256 of a label.
//
// THE SOLANA TRANSACTIONS HERE ARE SYNTHETIC. They are built and signed by
// this script with @solana/web3.js. No wallet signed them, their blockhash is
// made up, and they were never sent to a network. A real wallet capture
// needs the owner and is a separate task.
//
// The keys are not secrets. Anyone can derive them from the labels below.
// Never send funds to them.
//
// Two inputs are read from this folder: ed25519-rfc8032-7.1.json, copied from
// the RFC, and ed25519-recorded.json, five signatures this script checks but
// does not build.

import {readFileSync, writeFileSync, mkdirSync} from "node:fs";
import {dirname, join} from "node:path";
import {fileURLToPath} from "node:url";
import {ed25519} from "@noble/curves/ed25519.js";
import {sha256, sha512} from "@noble/hashes/sha2.js";
import {keccak_256} from "@noble/hashes/sha3.js";
import {
    Keypair,
    PublicKey,
    Transaction,
    TransactionInstruction,
    TransactionMessage,
    VersionedTransaction,
    ComputeBudgetProgram,
} from "@solana/web3.js";

const here = dirname(fileURLToPath(import.meta.url));
const outDir = join(here, "..", "..", "vectors", "ed25519");
const check = process.argv.includes("--check");

// ---------------------------------------------------------------- helpers

const Point = ed25519.Point;
const P = Point.CURVE().p; // 2^255 - 19
const L = Point.CURVE().n; // order of the base point
const utf8 = (s) => new TextEncoder().encode(s);
const hex = (b) => Buffer.from(b).toString("hex");
const hex0x = (b) => "0x" + hex(b);
const unhex = (s) => new Uint8Array(Buffer.from(s, "hex"));
const cat = (...parts) => new Uint8Array(Buffer.concat(parts.map((p) => Buffer.from(p))));
const same = (a, b) => Buffer.from(a).equals(Buffer.from(b));
const leToBig = (b) => BigInt("0x" + hex(Uint8Array.from(b).reverse()));
const bigToLe = (n, len = 32) => {
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
        out[i] = Number(n & 0xffn);
        n >>= 8n;
    }
    if (n !== 0n) throw new Error("number does not fit");
    return out;
};
const mod = (a, m) => ((a % m) + m) % m;

/** Bytes that look random and are the same on every run. */
function labelledBytes(label, len) {
    const out = new Uint8Array(len);
    for (let i = 0, block = 0; i < len; block++) {
        const h = sha256(utf8(`${label} #${block}`));
        for (let j = 0; j < h.length && i < len; j++) out[i++] = h[j];
    }
    return out;
}

function assert(cond, what) {
    if (!cond) throw new Error("self-check failed: " + what);
}

/** SHA-512 blocks needed to hash R || A || message. */
const sha512Blocks = (messageLen) => Math.ceil((64 + messageLen + 17) / 128);

// ------------------------------------------- Solana's strict rule, in JS
//
// A line-for-line port of `verify_dalek` in solana-ed25519 0.2.4
// (src/ed_sigs/verification_key.rs, lines 391 to 428), the function that
// `Signature::verify` of solana-signature 3.6.0 calls. The Rust tool in
// crates/sig-oracle/ runs the real crate over the files this script writes and
// fails if one expected result here is wrong.
//
// `Point.fromBytes(bytes, true)` decodes the way curve25519 code does: y is
// taken modulo p, and a set sign bit with x = 0 is not an error.

function solanaStrictVerify(publicKey, signature, message) {
    let A, R;
    try {
        A = Point.fromBytes(publicKey, true);
    } catch {
        return false; // the key is not a point
    }
    if (A.isSmallOrder()) return false;
    const rBytes = signature.slice(0, 32);
    const sBytes = signature.slice(32, 64);
    try {
        R = Point.fromBytes(rBytes, true);
    } catch {
        return false; // R is not a point
    }
    if (R.isSmallOrder()) return false;
    const s = leToBig(sBytes);
    if (s >= L) return false;
    const h = mod(leToBig(sha512(cat(rBytes, publicKey, message))), L);
    const expected = Point.BASE.multiplyUnsafe(s).subtract(A.multiplyUnsafe(h));
    return same(expected.toBytes(), rBytes);
}

/** Does [S]B = R + [h]A hold as points, whatever the encodings and orders? */
function equationHolds(publicKey, signature, message) {
    try {
        const A = Point.fromBytes(publicKey, true);
        const R = Point.fromBytes(signature.slice(0, 32), true);
        const s = mod(leToBig(signature.slice(32, 64)), L);
        const h = mod(leToBig(sha512(cat(signature.slice(0, 32), publicKey, message))), L);
        return Point.BASE.multiplyUnsafe(s).equals(R.add(A.multiplyUnsafe(h)));
    } catch {
        return false;
    }
}

// ------------------------------------------------------------------ keys

// The labels still name the gas spike these vectors were first written for.
// They are kept, because changing a label changes every key and signature
// derived from it, and the measured gas with them.
const LABEL = "soda-devnet ed25519 gas spike";
const ownerSeed = sha256(utf8(`${LABEL} / throwaway owner key / never fund`));
const otherSeed = sha256(utf8(`${LABEL} / throwaway second key / never fund`));
const owner = Keypair.fromSeed(ownerSeed);
const other = Keypair.fromSeed(otherSeed);
const ownerKey = owner.publicKey.toBytes();
const otherKey = other.publicKey.toBytes();
assert(same(ownerKey, ed25519.getPublicKey(ownerSeed)), "web3.js and noble derive the same owner key");

/** The secret scalar behind a seed, as RFC 8032 section 5.1.5 derives it. */
const secretScalar = (seed) => ed25519.utils.getExtendedPublicKey(seed).scalar;

// ---------------------------------------------------- RFC 8032 vectors

function rfcVectors() {
    const input = JSON.parse(readFileSync(join(here, "ed25519-rfc8032-7.1.json"), "utf8"));
    const cases = input.cases.map((c) => {
        const publicKey = unhex(c.publicKey);
        const signature = unhex(c.signature);
        const message = unhex(c.message);
        assert(ed25519.verify(signature, message, publicKey, {zip215: false}), `noble accepts RFC ${c.name}`);
        assert(solanaStrictVerify(publicKey, signature, message), `strict rule accepts RFC ${c.name}`);
        return {
            name: c.name,
            publicKey: hex0x(publicKey),
            r: hex0x(signature.slice(0, 32)),
            s: hex0x(signature.slice(32)),
            message: hex0x(message),
            messageLength: message.length,
            sha512Blocks: sha512Blocks(message.length),
            solanaAccepts: true,
            verifierAccepts: verifierAccepts(publicKey, true),
        };
    });
    return {
        description:
            "The five Ed25519 test vectors of RFC 8032, section 7.1: public key, message and signature. " +
            "The secret keys printed in the RFC are left out.",
        source: input.url,
        generatedBy: "scripts/vectors/gen-ed25519.mjs",
        count: cases.length,
        cases,
    };
}

// ------------------------------------------------- strict-rule vectors

const SMALL_ORDER_ENCODINGS = [
    // The fourteen 32-byte strings that decode to a point of small order.
    // The six marked "other" are not the standard encoding of their point.
    ["0000000000000000000000000000000000000000000000000000000000000000", "order 4, standard"],
    ["0000000000000000000000000000000000000000000000000000000000000080", "order 4, standard"],
    ["0100000000000000000000000000000000000000000000000000000000000000", "identity, standard"],
    ["0100000000000000000000000000000000000000000000000000000000000080", "identity, other: sign bit set with x = 0"],
    ["26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", "order 8, standard"],
    ["26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85", "order 8, standard"],
    ["c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", "order 8, standard"],
    ["c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa", "order 8, standard"],
    ["ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "order 2, standard"],
    ["ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "order 2, other: sign bit set with x = 0"],
    ["edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "order 4, other: y = p"],
    ["edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "order 4, other: y = p"],
    ["eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "identity, other: y = p + 1"],
    ["eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "identity, other: y = p + 1, sign bit set"],
];

function strictVectors() {
    const cases = [];
    const add = (name, why, publicKey, signature, message, extra = {}) => {
        assert(signature.length === 64 && publicKey.length === 32, `${name}: sizes`);
        cases.push({
            name,
            why,
            publicKey: hex0x(publicKey),
            r: hex0x(signature.slice(0, 32)),
            s: hex0x(signature.slice(32)),
            message: hex0x(message),
            solanaAccepts: solanaStrictVerify(publicKey, signature, message),
            verifierAccepts: verifierAccepts(publicKey, solanaStrictVerify(publicKey, signature, message)),
            // True when [S]B = R + [h]A holds as points. A verifier that only
            // checks the equation accepts these, so a reject here proves that
            // one of the extra checks did the work.
            equationHolds: equationHolds(publicKey, signature, message),
            ...extra,
        });
        return cases[cases.length - 1];
    };
    const expect = (c, accepts, holds) => {
        assert(c.solanaAccepts === accepts, `${c.name}: strict result is ${c.solanaAccepts}`);
        if (holds !== undefined) assert(c.equationHolds === holds, `${c.name}: equation is ${c.equationHolds}`);
    };
    const flip = (bytes, index, bit) => {
        const out = Uint8Array.from(bytes);
        out[index] ^= 1 << bit;
        return out;
    };

    // A plain, valid signature. Every other case starts from it.
    const message = utf8("SODA ed25519 gas spike: base message for the strict-rule vectors");
    const sig = ed25519.sign(message, ownerSeed);
    assert(ed25519.verify(sig, message, ownerKey, {zip215: false}), "noble accepts the base signature");
    expect(add("valid", "A plain signature. Accept.", ownerKey, sig, message), true, true);

    // --- one changed bit
    expect(add("message-first-bit-flipped", "Bit 0 of the first message byte is changed.", ownerKey, sig, flip(message, 0, 0)), false);
    expect(
        add("message-last-bit-flipped", "Bit 7 of the last message byte is changed.", ownerKey, sig, flip(message, message.length - 1, 7)),
        false,
    );
    expect(add("message-truncated", "The last message byte is removed.", ownerKey, sig, message.slice(0, -1)), false);
    expect(add("message-extended", "One zero byte is added to the message.", ownerKey, sig, cat(message, [0])), false);
    expect(add("r-bit-flipped", "Bit 0 of the first byte of R is changed.", ownerKey, flip(sig, 0, 0), message), false);
    expect(add("r-sign-bit-flipped", "The sign bit of R (bit 7 of byte 31) is changed.", ownerKey, flip(sig, 31, 7), message), false);
    expect(add("s-bit-flipped", "Bit 0 of the first byte of S is changed.", ownerKey, flip(sig, 32, 0), message), false);
    expect(add("key-bit-flipped", "Bit 0 of the first byte of the public key is changed.", flip(ownerKey, 0, 0), sig, message), false);

    // --- S out of range. S + L gives the same point, so the equation still holds.
    const s = leToBig(sig.slice(32));
    const sPlusL = cat(sig.slice(0, 32), bigToLe(s + L));
    expect(add("s-plus-l", "S is replaced by S + L. The equation still holds; only the range check on S rejects it.", ownerKey, sPlusL, message), false, true);
    assert(ed25519.verify(sPlusL, message, ownerKey, {zip215: false}) === false, "noble rejects S + L");
    const sPlus2L = cat(sig.slice(0, 32), bigToLe(s + 2n * L));
    expect(add("s-plus-2l", "S is replaced by S + 2L.", ownerKey, sPlus2L, message), false, true);
    expect(add("s-equals-l", "S is exactly L.", ownerKey, cat(sig.slice(0, 32), bigToLe(L)), message), false);
    expect(add("s-high-bit-set", "Bit 255 of S is set.", ownerKey, flip(sig, 63, 7), message), false);
    expect(add("s-all-ones", "S is 2^256 - 1.", ownerKey, cat(sig.slice(0, 32), new Uint8Array(32).fill(0xff)), message), false);
    expect(add("s-zero", "S is zero. Not a valid signature for this message.", ownerKey, cat(sig.slice(0, 32), new Uint8Array(32)), message), false);

    // --- another key
    const otherSig = ed25519.sign(message, otherSeed);
    expect(add("signed-by-other-key", "A valid signature by a different key, checked against the owner.", ownerKey, otherSig, message), false);
    expect(add("other-key-valid", "The same signature against the key that made it. Accept.", otherKey, otherSig, message), true, true);

    // --- the key is not a point
    const offCurve = new PublicKey("9z5nJyQar1FUxVJxpBXzon6kHehbomeYiDaLi9WAMhCq").toBytes();
    let offCurveDecodes = true;
    try {
        Point.fromBytes(offCurve, true);
    } catch {
        offCurveDecodes = false;
    }
    assert(!offCurveDecodes, "the off-curve key does not decode");
    expect(
        add("key-not-on-curve", "The key is the off-curve value used by the test in solana-signature 3.6.0, src/lib.rs line 369.", offCurve, sig, message),
        false,
    );

    // --- R is not a point
    let rOff = null;
    for (let i = 0; rOff === null; i++) {
        const candidate = labelledBytes(`${LABEL} / R not on the curve / ${i}`, 32);
        candidate[31] &= 0x3f; // keep y below p
        try {
            Point.fromBytes(candidate, true);
        } catch {
            rOff = candidate;
        }
    }
    expect(add("r-not-on-curve", "R does not decode to a point.", ownerKey, cat(rOff, sig.slice(32)), message), false);

    // --- small-order keys: each of the fourteen encodings as the key
    SMALL_ORDER_ENCODINGS.forEach(([enc, kind], i) => {
        const key = unhex(enc);
        assert(Point.fromBytes(key, true).isSmallOrder(), `${enc} is of small order`);
        expect(add(`small-order-key-${i + 1}`, `The key is a small-order point (${kind}).`, key, sig, message), false);
    });

    // --- small-order R: each of the fourteen encodings as R
    SMALL_ORDER_ENCODINGS.forEach(([enc, kind], i) => {
        expect(add(`small-order-r-${i + 1}`, `R is a small-order point (${kind}).`, ownerKey, cat(unhex(enc), sig.slice(32)), message), false);
    });

    // --- a small-order key for which the equation holds: a forgery without any secret.
    // A has order 8. Take any S and R = [S]B. Then [S]B = R + [h]A holds whenever
    // 8 divides h, and h can be steered by trying messages.
    {
        const A = unhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a");
        const S = mod(leToBig(labelledBytes(`${LABEL} / forgery scalar`, 32)), L);
        const R = Point.BASE.multiplyUnsafe(S).toBytes();
        const forged = cat(R, bigToLe(S));
        for (let i = 0; ; i++) {
            const m = utf8(`SODA ed25519 gas spike: small-order key forgery, try ${i}`);
            if (equationHolds(A, forged, m)) {
                const c = add(
                    "small-order-key-forgery",
                    "The key has order 8 and the signature was made with no secret. The equation holds. " +
                        "Only the small-order check on the key rejects it.",
                    A,
                    forged,
                    m,
                );
                expect(c, false, true);
                break;
            }
        }
    }

    // --- R is the identity and the equation holds.
    // With R = identity, S = h * a makes [S]B = [h]A = R + [h]A.
    {
        const a = secretScalar(ownerSeed);
        const R = unhex("0100000000000000000000000000000000000000000000000000000000000000");
        const m = utf8("SODA ed25519 gas spike: R is the identity");
        const h = mod(leToBig(sha512(cat(R, ownerKey, m))), L);
        const forged = cat(R, bigToLe(mod(h * a, L)));
        const c = add(
            "small-order-r-equation-holds",
            "R is the identity and S = h * a, so the equation holds. Only the small-order check on R rejects it.",
            ownerKey,
            forged,
            m,
        );
        expect(c, false, true);
    }

    // --- a mixed-order key: A = [a]B + T with T of order 8. It is not of small
    // order, so the strict rule does not reject it for its form.
    {
        const a = secretScalar(otherSeed);
        const T = Point.fromBytes(unhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"), true);
        const Apoint = Point.BASE.multiplyUnsafe(a).add(T);
        assert(!Apoint.isSmallOrder() && !Apoint.isTorsionFree(), "the mixed-order key has mixed order");
        const A = Apoint.toBytes();
        const r = mod(leToBig(labelledBytes(`${LABEL} / mixed-order nonce`, 32)), L);
        const R = Point.BASE.multiplyUnsafe(r).toBytes();
        // [S]B - [h]A = R - [h]T, which is R only when 8 divides h. Three
        // messages are searched for, one for each kind of h.
        const wanted = [
            {
                name: "mixed-order-key-valid",
                pick: (h) => h % 8n === 0n,
                why:
                    "The key is [a]B plus a point of order 8, and 8 divides h, so the exact equation holds. " +
                    "The strict rule accepts it: the key is not of small order. Accept.",
                accepts: true,
            },
            {
                name: "mixed-order-key-h-is-l-mod-8",
                pick: (h) => h % 8n === L % 8n,
                why:
                    "The same key, and h = L mod 8. The exact equation does not hold, so the strict rule rejects. " +
                    "A verifier that computes [L - h]A in place of -[h]A gets R, because 8 divides L - h, and accepts.",
                accepts: false,
            },
            {
                name: "mixed-order-key-cofactor-only",
                pick: (h) => h % 8n !== 0n && h % 8n !== L % 8n,
                why:
                    "The same key, with another h. The equation holds only after multiplying by 8. " +
                    "The strict rule does not multiply by 8, so it rejects.",
                accepts: false,
            },
        ];
        for (let i = 0; wanted.some((w) => !w.done); i++) {
            const m = utf8(`SODA ed25519 gas spike: mixed-order key, try ${i}`);
            const h = mod(leToBig(sha512(cat(R, A, m))), L);
            const signature = cat(R, bigToLe(mod(r + h * a, L)));
            const w = wanted.find((w) => !w.done && w.pick(h));
            if (!w) continue;
            expect(add(w.name, w.why, A, signature, m), w.accepts, w.accepts);
            w.done = true;
        }
    }

    // --- y of p or more
    // A key whose y is written as p + k. Solana does not reject such a key for
    // its form; the signature here fails anyway. The verifier rejects the form.
    {
        let found = null;
        for (let k = 2n; k < 19n && found === null; k++) {
            const enc = bigToLe(P + k);
            try {
                const point = Point.fromBytes(enc, true);
                if (!point.isSmallOrder()) found = {k, enc};
            } catch {
                // y = k is not on the curve
            }
        }
        assert(found !== null, "a point with y below 19 exists");
        expect(
            add(
                "key-y-not-reduced",
                `The key's y is written as p + ${found.k}. It decodes to a point that is not of small order. ` +
                    "No secret is known for it, so no valid signature exists.",
                found.enc,
                sig,
                message,
                {keyFormStricterThanSolana: true},
            ),
            false,
        );
        expect(add("r-y-not-reduced", `R's y is written as p + ${found.k}.`, ownerKey, cat(found.enc, sig.slice(32)), message), false);
    }

    // --- [S]B - [h]A is the identity
    // With S = h * a the computed point is the identity, whatever R says. A
    // library that works in Weierstrass coordinates has no encoding for it and
    // returns something else. The second R value is what the curve code behind
    // the verifier computes in that case, so a verifier without its own check
    // would compare equal and accept.
    {
        const a = secretScalar(ownerSeed);
        const inv = (v) => Point.Fp.inv(mod(v, P));
        const MONTGOMERY_A = 486662n;
        // The library maps the engine's (0, 0) to y = (-A - 3) / (-A + 3), x = 0.
        const yFixed = mod((-MONTGOMERY_A - 3n) * inv(-MONTGOMERY_A + 3n), P);
        const variants = [
            ["result-is-identity-r-zero", new Uint8Array(32), "32 zero bytes"],
            [
                "result-is-identity-r-fixed-value",
                bigToLe(yFixed),
                "the value the curve code behind the verifier computes for the identity: y = (-A - 3) / (-A + 3) with A = 486662",
            ],
        ];
        for (const [name, R, what] of variants) {
            const m = utf8(`SODA ed25519 gas spike: ${name}`);
            const h = mod(leToBig(sha512(cat(R, ownerKey, m))), L);
            const signature = cat(R, bigToLe(mod(h * a, L)));
            assert(Point.BASE.multiplyUnsafe(mod(h * a, L)).subtract(Point.fromBytes(ownerKey).multiplyUnsafe(h)).is0(), `${name}: the result is the identity`);
            expect(add(name, `S = h * a, so [S]B - [h]A is the identity. R is ${what}.`, ownerKey, signature, m), false);
        }
    }

    // --- degenerate inputs
    expect(add("all-zero", "Key, R and S are all zero bytes.", new Uint8Array(32), new Uint8Array(64), message), false);
    expect(add("empty-message-wrong-signature", "A valid signature checked against the empty message.", ownerKey, sig, new Uint8Array(0)), false);
    const emptySig = ed25519.sign(new Uint8Array(0), ownerSeed);
    expect(add("empty-message-valid", "A valid signature over the empty message. Accept.", ownerKey, emptySig, new Uint8Array(0)), true, true);

    // --- a signature whose hash names the owner but whose scalar belongs to another key
    // h = SHA-512(R || owner || M), but S = r + h * a' for the other key's
    // secret a'. Solana rejects it for the owner. A verifier that took the
    // key's curve coordinates from its caller, next to the key bytes, would
    // accept it when given the other key's coordinates.
    {
        const aOther = secretScalar(otherSeed);
        const m = utf8("SODA ed25519 gas spike: coordinate substitution");
        const r = mod(leToBig(labelledBytes(`${LABEL} / coordinate substitution nonce`, 32)), L);
        const R = Point.BASE.multiplyUnsafe(r).toBytes();
        const h = mod(leToBig(sha512(cat(R, ownerKey, m))), L);
        const signature = cat(R, bigToLe(mod(r + h * aOther, L)));
        const c = add(
            "hash-names-owner-scalar-from-other-key",
            "The hash is taken over the owner's key bytes, and S is computed with another key's secret. Reject for the owner.",
            ownerKey,
            signature,
            m,
        );
        expect(c, false, false);
    }

    // --- keys with a publicly known secret
    // A = [k]B for small k and simple fractions. Solana accepts a correct
    // signature by such a key like any other. The verifier refuses ten of
    // these fourteen keys: see REFUSED below.
    const knownScalarKeys = [];
    {
        const fractions = [
            ["1", 1n],
            ["2", 2n],
            ["3", 3n],
            ["1/2", invL(2n)],
            ["3/2", mod(3n * invL(2n), L)],
            ["1/3", invL(3n)],
            ["2/3", mod(2n * invL(3n), L)],
        ];
        for (const [label, k] of fractions) {
            for (const [sign, a] of [["", k], ["-", mod(-k, L)]]) {
                const A = Point.BASE.multiplyUnsafe(a).toBytes();
                const m = utf8(`SODA ed25519 gas spike: key with secret ${sign}${label}`);
                const r = mod(leToBig(labelledBytes(`${LABEL} / known scalar nonce / ${sign}${label}`, 32)), L);
                const R = Point.BASE.multiplyUnsafe(r).toBytes();
                const h = mod(leToBig(sha512(cat(R, A, m))), L);
                const signature = cat(R, bigToLe(mod(r + h * a, L)));
                assert(solanaStrictVerify(A, signature, m), `known scalar ${sign}${label}: the strict rule accepts`);
                assert(ed25519.verify(signature, m, A, {zip215: false}), `known scalar ${sign}${label}: noble accepts`);
                knownScalarKeys.push({
                    name: `known-scalar-${sign === "-" ? "minus-" : ""}${label.replace("/", "-over-")}`,
                    why: `The key is [${sign}${label}]B. Anyone can sign for it. Solana accepts.`,
                    publicKey: hex0x(A),
                    r: hex0x(R),
                    s: hex0x(signature.slice(32)),
                    message: hex0x(m),
                    solanaAccepts: true,
                    verifierAccepts: verifierAccepts(A, true),
                    equationHolds: true,
                });
            }
        }
    }

    return {
        description:
            "Signatures that test each part of Solana's strict ed25519 rule. `solanaAccepts` is the result of " +
            "`Signature::verify` in solana-signature 3.6.0. `equationHolds` says whether [S]B = R + [h]A holds as points. " +
            "`knownScalarKeys` are valid signatures by keys whose secret is public. The verifier refuses ten of them. " +
            "`verifierAccepts` is what contracts/evm/src/sig/Ed25519.sol must answer: `solanaAccepts`, except false for a " +
            "refused key and for a key whose y is written as p or more.",
        rule: "solana-ed25519 0.2.4, src/ed_sigs/verification_key.rs, verify_dalek (lines 391 to 428)",
        generatedBy: "scripts/vectors/gen-ed25519.mjs",
        smallOrderEncodings: SMALL_ORDER_ENCODINGS.map(([enc]) => "0x" + enc),
        count: cases.length,
        cases,
        knownScalarKeyCount: knownScalarKeys.length,
        knownScalarKeys,
    };
}

// ------------------------------------------- synthetic Solana messages

const MEMO_PROGRAM_ID = new PublicKey("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr");
const BLOCKHASH = new PublicKey(sha256(utf8(`${LABEL} / made-up recent blockhash`))).toBase58();

// The values of the demo action, the same ones the draft approval note uses
// in its example A (branch docs/spec-approval-and-signature-checker).
const ACTION = {
    chainId: 84532n, // Base Sepolia
    account: "0x9c5b3a1f2e4d6c8b0a9f7e5d3c1b2a4f6e8d0c1b", // made up
    target: "0x0568130e794429d2eebc4dafe18f25ff1a1ed8b6",
    value: 100000000000000n,
    dataHash: "0x71525f147e95f7d170133de0782e5c235d8d63f7e6c18eb16ab877686f263641",
    nonce: 1n,
    deadline: 1796731800n,
    maxFee: 50000000000000n,
    source: "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG", // Solana devnet genesis hash
};

/** Today's memo: `approvalMemo` in apps/web/lib/alpenglow/shared.ts, lines 114 to 127. */
function memoV1(a) {
    return [
        "SODA cross-chain action v1",
        "action=aave-v3-deposit",
        `chain=${a.chainId}`,
        `account=${a.account}`,
        `target=${a.target}`,
        `value=${a.value}`,
        `data=${a.dataHash}`,
        `nonce=${a.nonce}`,
        `deadline=${a.deadline}`,
    ].join("|");
}

/**
 * The version 2 memo of the draft approval note: the version 1 fields plus
 * the owner, the approval type, the fee cap and the source network. The note
 * is a draft, so this layout stands in for the final one. Only its size
 * matters here.
 */
function memoV2(a, ownerBase58, type = "execute") {
    return [
        "SODA approval v2",
        `type=${type}`,
        `chain=${a.chainId}`,
        `account=${a.account}`,
        `owner=${ownerBase58}`,
        `target=${a.target}`,
        `value=${a.value}`,
        `datahash=${a.dataHash}`,
        `nonce=${a.nonce}`,
        `deadline=${a.deadline}`,
        `maxfee=${a.maxFee}`,
        `source=${a.source}`,
    ].join("|");
}

const U64_MAX = (1n << 64n) - 1n;
const U256_MAX = (1n << 256n) - 1n;
const ALL_FF_BASE58 = new PublicKey(new Uint8Array(32).fill(0xff)).toBase58();
const LARGEST = {
    chainId: U64_MAX,
    account: "0x" + "ff".repeat(20),
    target: "0x" + "ff".repeat(20),
    value: U256_MAX,
    dataHash: "0x" + "ff".repeat(32),
    nonce: U64_MAX,
    deadline: U64_MAX,
    maxFee: U256_MAX,
    source: ALL_FF_BASE58,
};

function memoInstruction(memo, signer) {
    // The same instruction as `memoInstruction` in apps/web/lib/alpenglow/server.ts.
    return new TransactionInstruction({
        programId: MEMO_PROGRAM_ID,
        keys: [{pubkey: signer, isSigner: true, isWritable: false}],
        data: Buffer.from(memo, "utf8"),
    });
}

/** A legacy transaction with one Memo instruction, the owner paying the fee. */
function legacyMemoTx(memo) {
    const tx = new Transaction({feePayer: owner.publicKey, blockhash: BLOCKHASH, lastValidBlockHeight: 0}).add(
        memoInstruction(memo, owner.publicKey),
    );
    tx.sign(owner);
    return new Uint8Array(tx.serialize());
}

/** A legacy transaction where the wallet also set a compute unit limit and price. */
function legacyMemoTxWithBudget(memo) {
    const tx = new Transaction({feePayer: owner.publicKey, blockhash: BLOCKHASH, lastValidBlockHeight: 0})
        .add(ComputeBudgetProgram.setComputeUnitLimit({units: 200_000}))
        .add(ComputeBudgetProgram.setComputeUnitPrice({microLamports: 1_000}))
        .add(memoInstruction(memo, owner.publicKey));
    tx.sign(owner);
    return new Uint8Array(tx.serialize());
}

/**
 * The largest shape the draft signature-checker rules are meant to allow: a
 * version 0 message, a separate fee payer, and one of each of the four
 * ComputeBudget instructions.
 */
function v0WorstShapeTx(memo) {
    const u32le = (n) => {
        const b = Buffer.alloc(4);
        b.writeUInt32LE(n);
        return b;
    };
    const setLoadedAccountsDataSizeLimit = new TransactionInstruction({
        programId: ComputeBudgetProgram.programId,
        keys: [],
        data: Buffer.concat([Buffer.from([4]), u32le(64 * 1024)]),
    });
    const message = new TransactionMessage({
        payerKey: other.publicKey,
        recentBlockhash: BLOCKHASH,
        instructions: [
            ComputeBudgetProgram.requestHeapFrame({bytes: 256 * 1024}),
            ComputeBudgetProgram.setComputeUnitLimit({units: 200_000}),
            ComputeBudgetProgram.setComputeUnitPrice({microLamports: 1_000}),
            setLoadedAccountsDataSizeLimit,
            new TransactionInstruction({
                programId: MEMO_PROGRAM_ID,
                keys: [
                    {pubkey: owner.publicKey, isSigner: true, isWritable: false},
                    {pubkey: other.publicKey, isSigner: true, isWritable: false},
                ],
                data: Buffer.from(memo, "utf8"),
            }),
        ],
    }).compileToV0Message();
    const tx = new VersionedTransaction(message);
    tx.sign([other, owner]);
    return new Uint8Array(tx.serialize());
}

/** Splits signed transaction bytes into the owner's signature and the signed message. */
function describeSignedTx(name, description, memo, raw) {
    const parsed = VersionedTransaction.deserialize(raw);
    const keys = parsed.message.staticAccountKeys;
    const ownerIndex = keys.findIndex((k) => k.equals(owner.publicKey));
    const signatureCount = parsed.signatures.length;
    assert(ownerIndex >= 0 && ownerIndex < signatureCount, `${name}: the owner is a signer`);
    const signature = parsed.signatures[ownerIndex];
    const messageOffset = 1 + 64 * signatureCount;
    const message = raw.slice(messageOffset);
    assert(same(message, parsed.message.serialize()), `${name}: the message is the tail of the transaction`);
    assert(ed25519.verify(signature, message, ownerKey, {zip215: false}), `${name}: noble accepts the signature`);
    assert(solanaStrictVerify(ownerKey, signature, message), `${name}: the strict rule accepts the signature`);
    const memoBytes = utf8(memo);
    const zeroBytes = raw.filter((b) => b === 0).length;
    return {
        name,
        description,
        memo,
        memoLength: memoBytes.length,
        memoHash: hex0x(keccak_256(memoBytes)),
        version: parsed.version === "legacy" ? "legacy" : "v0",
        signatureCount,
        ownerIndex,
        instructionCount: parsed.message.compiledInstructions.length,
        signedTx: hex0x(raw),
        signedTxLength: raw.length,
        signedTxZeroBytes: zeroBytes,
        signedTxNonZeroBytes: raw.length - zeroBytes,
        publicKey: hex0x(ownerKey),
        r: hex0x(signature.slice(0, 32)),
        s: hex0x(signature.slice(32)),
        message: hex0x(message),
        messageLength: message.length,
        sha512Blocks: sha512Blocks(message.length),
        solanaAccepts: true,
        verifierAccepts: verifierAccepts(ownerKey, true),
    };
}

function solanaVectors() {
    const ownerBase58 = owner.publicKey.toBase58();
    const v1 = memoV1(ACTION);
    const v2 = memoV2(ACTION, ownerBase58);
    const v2Id = hex0x(keccak_256(utf8(v2)));
    const hashOnly = `SODA approval v2|id=${v2Id}`;
    const hashOnlyShort = `SODA2|${v2Id.slice(2)}`;
    const v2Largest = memoV2(LARGEST, ALL_FF_BASE58);
    assert(utf8(v2Largest).length === 564, "the largest version 2 memo is 564 bytes");
    assert(utf8(hashOnlyShort).length === 70, "the short hash-only memo is 70 bytes");

    const cases = [
        describeSignedTx(
            "v1-memo-legacy",
            "Today's version 1 memo (apps/web/lib/alpenglow/shared.ts) in a legacy transaction with one Memo instruction.",
            v1,
            legacyMemoTx(v1),
        ),
        describeSignedTx(
            "v2-memo-legacy",
            "A version 2 memo for the same action, with the owner, the approval type, the fee cap and the source network. " +
                "Layout of the draft approval note; a stand-in until the format is frozen.",
            v2,
            legacyMemoTx(v2),
        ),
        describeSignedTx(
            "hash-only-memo-legacy",
            "A hash-only memo: a prefix and the approval id as hex. A stand-in: no hash-only format is defined.",
            hashOnly,
            legacyMemoTx(hashOnly),
        ),
        describeSignedTx(
            "hash-only-short-memo-legacy",
            "The longest hash-only memo that still fits two SHA-512 blocks: a 6-byte prefix and 64 hex digits, 70 bytes.",
            hashOnlyShort,
            legacyMemoTx(hashOnlyShort),
        ),
        describeSignedTx(
            "v2-memo-legacy-budget",
            "The version 2 memo with SetComputeUnitLimit and SetComputeUnitPrice instructions, as a wallet might add.",
            v2,
            legacyMemoTxWithBudget(v2),
        ),
        describeSignedTx(
            "v2-largest-memo-legacy",
            "The largest version 2 memo, 564 bytes: every number at its maximum.",
            v2Largest,
            legacyMemoTx(v2Largest),
        ),
        describeSignedTx(
            "v2-largest-memo-v0-worst-shape",
            "The largest version 2 memo in a version 0 transaction with a separate fee payer and all four " +
                "ComputeBudget instructions. The owner is key 1 and signs second.",
            v2Largest,
            v0WorstShapeTx(v2Largest),
        ),
    ];
    for (const c of cases) assert(c.signedTxLength <= 964, `${c.name}: at most 964 bytes`);
    return {
        description:
            "SYNTHETIC Solana transactions for gas measurement. Built and signed by the generator script with " +
            "@solana/web3.js and a throwaway key. Not signed by a wallet, never sent to a network, made-up blockhash.",
        warning: "Not wallet captures. A real wallet capture needs the owner. Never send funds to the key below.",
        generatedBy: "scripts/vectors/gen-ed25519.mjs",
        ownerKeyBase58: ownerBase58,
        ownerKeyDerivation: `Keypair.fromSeed(sha256("${LABEL} / throwaway owner key / never fund"))`,
        recentBlockhash: BLOCKHASH,
        count: cases.length,
        cases,
    };
}

// --------------------------------------------------- message-size sweep

function sweepVectors() {
    const cases = [];
    const samplesPerSize = 4;
    // Nine blocks is one more than the largest message the signature checker
    // accepts (899 bytes, eight blocks). It is here for the gas measurement.
    for (let blocks = 1; blocks <= 9; blocks++) {
        // The longest message that hashes in `blocks` blocks.
        const messageLength = 128 * blocks - 81;
        assert(sha512Blocks(messageLength) === blocks && sha512Blocks(messageLength + 1) === blocks + 1, "block boundary");
        for (let sample = 0; sample < samplesPerSize; sample++) {
            const message = labelledBytes(`${LABEL} / sweep / ${blocks} blocks / sample ${sample}`, messageLength);
            const signature = ed25519.sign(message, ownerSeed);
            assert(solanaStrictVerify(ownerKey, signature, message), "the strict rule accepts a sweep signature");
            cases.push({
                name: `blocks-${blocks}-sample-${sample}`,
                sha512Blocks: blocks,
                messageLength,
                publicKey: hex0x(ownerKey),
                r: hex0x(signature.slice(0, 32)),
                s: hex0x(signature.slice(32)),
                message: hex0x(message),
                solanaAccepts: true,
                verifierAccepts: verifierAccepts(ownerKey, true),
            });
        }
    }
    // Sixteen keys, one message size: shows how much the cost moves with the key and the scalars.
    const spread = [];
    for (let i = 0; i < 16; i++) {
        const seed = sha256(utf8(`${LABEL} / spread key ${i} / never fund`));
        const publicKey = ed25519.getPublicKey(seed);
        const message = labelledBytes(`${LABEL} / spread message ${i}`, 128 * 5 - 81);
        const signature = ed25519.sign(message, seed);
        assert(solanaStrictVerify(publicKey, signature, message), "the strict rule accepts a spread signature");
        spread.push({
            name: `spread-${i}`,
            sha512Blocks: 5,
            messageLength: message.length,
            publicKey: hex0x(publicKey),
            r: hex0x(signature.slice(0, 32)),
            s: hex0x(signature.slice(32)),
            message: hex0x(message),
            solanaAccepts: true,
            verifierAccepts: verifierAccepts(publicKey, true),
        });
    }
    return {
        description:
            "Valid signatures over made-up messages. `cases`: for each SHA-512 block count from 1 to 9, four messages of " +
            "the longest length that fits, all under one key. `spread`: sixteen keys with one five-block message each.",
        generatedBy: "scripts/vectors/gen-ed25519.mjs",
        count: cases.length,
        cases,
        spreadCount: spread.length,
        spread,
    };
}

// ------------------------------------- special cases of the multiplication
//
// The vectors above never reach the rare branches of a verifier's curve
// arithmetic. These are built to reach them.
//
// The curve engine behind contracts/evm/src/sig/Ed25519.sol computes
// [u]G + [v]Q with a table of the fifteen points iG + jQ (i, j from 0 to 3)
// and a running sum: for each pair of 2-bit digits of u and v, from the top,
// the sum is doubled twice and the table entry of the pair is added. The
// verifier gives it Q = -A, u = S and v = h. Two things need care there:
//
//   - the running sum equals the entry it is about to add, or its opposite;
//   - two points coincide or cancel while the table is built ("degenerate").
//
// The models below follow the algorithm with exact point arithmetic. They are
// used to pick the cases; the expected result of every case is still the
// answer of Solana's rule.

const digitOf = (x, i) => Number((x >> BigInt(2 * i)) & 3n);
const topDigit = (x) => {
    let i = 127;
    while (i >= 0 && digitOf(x, i) === 0) i--;
    return i;
};
const TORSION_8 = Point.fromBytes(unhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"), true);
const TORSION = Array.from({length: 8}, (_, k) => (k === 0 ? Point.ZERO : TORSION_8.multiplyUnsafe(BigInt(k))));
const ORDER_2 = TORSION[4];
const ORDER_4 = TORSION[2];
assert(ORDER_2.toHex() === "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "4 T8 is the point of order 2");
const mulBase = (k) => (mod(k, L) === 0n ? Point.ZERO : Point.BASE.multiplyUnsafe(mod(k, L)));
const mulAny = (point, k) => (k === 0n || point.is0() ? Point.ZERO : point.multiplyUnsafe(k));
const invL = (v) => Point.Fn.inv(mod(v, L));

/** True if two points coincide or cancel while the table of iG + jQ is built. */
function tableIsDegenerate(Q) {
    const G = Point.BASE;
    const meets = (m, n) => m.is0() || m.equals(n) || m.equals(n.negate());
    if (Q.is0() || Q.equals(ORDER_2)) return true;
    const twoQ = Q.double();
    const chains = [
        [Q, G, G, G], // Q + G, Q + 2G, Q + 3G
        [twoQ, G, G, G], // 2Q + G, 2Q + 2G, 2Q + 3G
        [twoQ, Q, G, G, G], // 3Q, 3Q + G, 3Q + 2G, 3Q + 3G
    ];
    for (const [start, ...steps] of chains) {
        let sum = start;
        for (const step of steps) {
            if (meets(sum, step)) return true;
            sum = sum.add(step);
        }
    }
    return false;
}

// The keys for which the table is degenerate when the engine is given -A.
// There are fourteen: [k]B for ten values of k, and four of those with the
// point of order 2 added. `Ed25519.refusesKey` must name exactly these.
const REFUSED_SCALARS = new Map([
    ["1", 1n],
    ["-1", mod(-1n, L)],
    ["2", 2n],
    ["3", 3n],
    ["1/2", invL(2n)],
    ["-1/2", mod(-invL(2n), L)],
    ["3/2", mod(3n * invL(2n), L)],
    ["1/3", invL(3n)],
    ["-1/3", mod(-invL(3n), L)],
    ["2/3", mod(2n * invL(3n), L)],
]);
const REFUSED = [
    ...[...REFUSED_SCALARS].map(([label, k]) => [`[${label}]B`, k, Point.ZERO]),
    ...["1", "1/2", "-1/2", "3/2"].map((label) => [`[${label}]B + T2`, REFUSED_SCALARS.get(label), ORDER_2]),
];
const REFUSED_HEX = new Set(REFUSED.map(([, k, T]) => mulBase(k).add(T).toHex()));
for (const [label, k, T] of REFUSED) {
    assert(tableIsDegenerate(mulBase(k).add(T).negate()), `${label}: the table is degenerate when given -A`);
}
// No other key of this family has a degenerate table: [n/d]B + T for n from
// -4 to 4, d from 1 to 4, and each of the eight points T of small order.
{
    let seen = 0;
    for (let nn = -4n; nn <= 4n; nn++) {
        for (let dd = 1n; dd <= 4n; dd++) {
            for (const T of TORSION) {
                if (nn === 0n) continue;
                const key = mulBase(mod(nn * invL(dd), L)).add(T);
                const degenerate = tableIsDegenerate(key.negate());
                assert(degenerate === REFUSED_HEX.has(key.toHex()), `[${nn}/${dd}]B + T: degenerate table is ${degenerate}`);
                if (degenerate) seen++;
            }
        }
    }
    assert(seen >= REFUSED_HEX.size && REFUSED_HEX.size === 14, "every listed key was visited");
}

/**
 * What `Ed25519.verify` must answer: Solana's answer, except that it is
 * false for the fourteen refused keys and for a key whose y is written as p
 * or more. These are the two places where the verifier is stricter.
 */
function verifierAccepts(publicKey, solanaAccepts) {
    if (REFUSED_HEX.has(hex(publicKey))) return false;
    if ((leToBig(publicKey) & ((1n << 255n) - 1n)) >= P) return false;
    return solanaAccepts;
}

/**
 * Follows the running sum of [u]G + [v]Q and reports where it meets the
 * table entry it adds: "equal" or "opposite", with the digit position.
 */
function walk(Q, u, v, positions = 128) {
    const G = Point.BASE;
    const entry = (i, j) => mulAny(G, BigInt(i)).add(mulAny(Q, BigInt(j)));
    const events = [];
    let sum = Point.ZERO;
    const first = Math.max(topDigit(u), topDigit(v));
    for (let i = first; i >= 0 && i > first - positions; i--) {
        if (i !== first) sum = sum.double().double();
        const du = digitOf(u, i);
        const dv = digitOf(v, i);
        if (du === 0 && dv === 0) continue;
        const t = entry(du, dv);
        if (!sum.is0() && sum.equals(t)) events.push(["equal", i]);
        else if (!sum.is0() && sum.equals(t.negate())) events.push(["opposite", i]);
        sum = sum.add(t);
    }
    return {events, sum};
}

/** The same for Q = [c]G, on numbers modulo L instead of points. Fast enough to search with. */
function walkScalars(c, u, v, positions) {
    const events = [];
    let sum = null; // null is the point at infinity
    const first = Math.max(topDigit(u), topDigit(v));
    for (let i = first; i >= 0 && i > first - positions; i--) {
        if (sum !== null) sum = mod(4n * sum, L);
        const du = digitOf(u, i);
        const dv = digitOf(v, i);
        if (du === 0 && dv === 0) continue;
        const t = mod(BigInt(du) + c * BigInt(dv), L);
        if (sum === null) sum = t;
        else if (sum === t) (events.push(["equal", i]), (sum = mod(2n * t, L)));
        else if (mod(sum + t, L) === 0n) (events.push(["opposite", i]), (sum = null));
        else sum = mod(sum + t, L);
    }
    return events;
}

function edgeVectors() {
    const cases = [];
    const refused = [];
    const challenge = (R, A, m) => mod(leToBig(sha512(cat(R, A, m))), L);
    const nonce = (label) => mod(leToBig(labelledBytes(`${LABEL} / edge / ${label}`, 32)), L);
    // Sixteen nonces to take turns with. S = r + h a is not independent of h
    // when a is small, so with one fixed nonce a wanted pair of digit
    // patterns can be out of reach.
    const noncePool = (label) =>
        Array.from({length: 16}, (_, k) => {
            const r = nonce(`${label} / nonce ${k}`);
            return {r, R: mulBase(r).toBytes()};
        });
    const record = (list, name, why, A, R, S, m, extra = {}) => {
        const signature = cat(R, bigToLe(S));
        const solanaAccepts = solanaStrictVerify(A, signature, m);
        const c = {
            name,
            why,
            publicKey: hex0x(A),
            r: hex0x(R),
            s: hex0x(signature.slice(32)),
            message: hex0x(m),
            solanaAccepts,
            verifierAccepts: verifierAccepts(A, solanaAccepts),
            ...extra,
        };
        list.push(c);
        return c;
    };

    // --- 1. The running sum meets the table entry it adds, or its opposite.
    // Keys [a]B with a chosen so that the point given to the multiplication is
    // [6]G or [-6]G. With the digits (3, 0) and then (0, 2) the sum is 3G, then
    // 12G, and the entry to add is 2Q = 12G or -12G. Both parities of the digit
    // position are wanted.
    for (const [kind, c] of [["equal", 6n], ["opposite", mod(-6n, L)]]) {
        const a = mod(-c, L);
        const Apoint = mulBase(a);
        const A = Apoint.toBytes();
        assert(same(Apoint.negate().toBytes(), mulBase(c).toBytes()), "the multiplication is given [c]G");
        assert(!tableIsDegenerate(Apoint.negate()), `key for ${kind}: the table is fine`);
        const pool = noncePool(`sum meets entry / -A / ${kind}`);
        const wanted = {0: false, 1: false};
        for (let i = 0; !(wanted[0] && wanted[1]); i++) {
            const {r, R} = pool[i % pool.length];
            const m = utf8(`SODA ed25519 gas spike: sum meets ${kind} entry, given -A, try ${i}`);
            const h = challenge(R, A, m);
            const S = mod(r + h * a, L);
            const found = walkScalars(c, S, h, 6);
            if (found.length !== 1 || found[0][0] !== kind || wanted[found[0][1] % 2]) continue;
            const full = walk(mulBase(c), S, h);
            assert(full.events.length === 1 && full.events[0][0] === kind, `${kind}: the point model agrees`);
            assert(full.sum.equals(mulBase(S).add(mulBase(c * h))), "the model computes [u]G + [v]Q");
            const position = found[0][1];
            wanted[position % 2] = true;
            const c0 = record(
                cases,
                `sum-meets-${kind}-entry-given-minus-a-${position % 2 ? "odd" : "even"}-digit`,
                `A valid signature by the key [${kind === "equal" ? "-6" : "6"}]B. ` +
                    `A multiplication that is given -A meets ${kind === "equal" ? "the table entry it is about to add" : "the opposite of the table entry it is about to add"} ` +
                    `at digit position ${position}. Accept.`,
                A,
                R,
                S,
                m,
            );
            assert(c0.solanaAccepts, "a valid signature");
        }
    }

    // --- 2. Recorded signatures. This script does not build them. It checks
    // what the input file says about each one and copies it.
    {
        const input = JSON.parse(readFileSync(join(here, "ed25519-recorded.json"), "utf8"));
        for (const c of input.cases) {
            const A = unhex(c.publicKey.slice(2));
            const signature = cat(unhex(c.r.slice(2)), unhex(c.s.slice(2)));
            const m = unhex(c.message.slice(2));
            const Apoint = Point.fromBytes(A);
            assert(!Apoint.isSmallOrder(), `${c.name}: the key is not of small order`);
            assert(Apoint.isTorsionFree() === !c.keyHasMixedOrder, `${c.name}: mixed order is ${c.keyHasMixedOrder}`);
            assert(equationHolds(A, signature, m) === c.solanaAccepts, `${c.name}: the exact equation`);
            const out = record(cases, c.name, c.why, A, signature.slice(0, 32), leToBig(signature.slice(32)), m, {recorded: true});
            assert(out.solanaAccepts === c.solanaAccepts, `${c.name}: the strict rule says ${out.solanaAccepts}`);
        }
    }

    // --- 3. Keys of mixed order, with a part of order 2 and of order 4.
    // strict-rules.json has the part of order 8.
    {
        const a = secretScalar(otherSeed);
        for (const [order, T] of [[2n, ORDER_2], [4n, ORDER_4]]) {
            const Apoint = mulBase(a).add(T);
            const A = Apoint.toBytes();
            assert(!Apoint.isSmallOrder() && !Apoint.isTorsionFree(), "the key has mixed order");
            const r = nonce(`mixed order ${order}`);
            const R = mulBase(r).toBytes();
            const done = {valid: false, rejected: false};
            for (let i = 0; !(done.valid && done.rejected); i++) {
                const m = utf8(`SODA ed25519 gas spike: key with a part of order ${order}, try ${i}`);
                const h = challenge(R, A, m);
                const kind = h % order === 0n ? "valid" : "rejected";
                if (done[kind]) continue;
                done[kind] = true;
                const c = record(
                    cases,
                    `mixed-order-${order}-key-${kind}`,
                    kind === "valid"
                        ? `The key is [a]B plus a point of order ${order}, and ${order} divides h, so the exact equation holds. Accept.`
                        : `The same key, and ${order} does not divide h. The exact equation does not hold. Reject.`,
                    A,
                    R,
                    mod(r + h * a, L),
                    m,
                );
                assert(c.solanaAccepts === (kind === "valid"), `mixed order ${order}: ${kind}`);
            }
        }
        // R of mixed order too: R = [r]B - [g]T8 with g = h mod 8. Then
        // [S]B - [h]A = R holds exactly for S = r + h a, for every g.
        const Apoint = mulBase(a).add(TORSION_8);
        const A = Apoint.toBytes();
        const r = nonce("mixed order R");
        for (let g = 1n; g < 8n; g++) {
            const R = mulBase(r).subtract(mulAny(TORSION_8, g)).toBytes();
            for (let i = 0; ; i++) {
                const m = utf8(`SODA ed25519 gas spike: key and R of mixed order, h = ${g} mod 8, try ${i}`);
                const h = challenge(R, A, m);
                if (h % 8n !== g) continue;
                const c = record(
                    cases,
                    `mixed-order-key-and-r-h-is-${g}-mod-8`,
                    `The key is [a]B plus a point T of order 8, h = ${g} mod 8, and R = [r]B - [${g}]T. The exact equation holds. Accept.`,
                    A,
                    R,
                    mod(r + h * a, L),
                    m,
                );
                assert(c.solanaAccepts, "a valid signature");
                break;
            }
        }
    }

    // --- 4. Valid signatures by keys whose secret is public.
    // A = [a]B + T with a a simple fraction and T of small order, and
    // `divisor` the order of T, so that the exact equation holds.
    const pinned = (list, name, why, Apoint, a, divisor) => {
        const A = Apoint.toBytes();
        const r = nonce(`stricter / ${name}`);
        const R = mulBase(r).toBytes();
        for (let i = 0; ; i++) {
            const m = utf8(`SODA ed25519 gas spike: ${name}, try ${i}`);
            const h = challenge(R, A, m);
            if (h % divisor !== 0n) continue;
            const c = record(list, name, why, A, R, mod(r + h * a, L), m);
            assert(c.solanaAccepts, `${name}: Solana accepts`);
            return c;
        }
    };
    // The four refused keys with the point of order 2. Solana accepts these
    // signatures and the verifier does not. The ten refused keys without it
    // are `knownScalarKeys` in strict-rules.json.
    for (const [label, k, T] of REFUSED.slice(10)) {
        const slug = label.replace("[", "").replace("]B + T2", "").replace("/", "-over-").replace("-", "minus-").replace("minus-over", "-over");
        const c = pinned(
            refused,
            `degenerate-table-key-${slug}-plus-order-2`,
            `The key is ${label}, where T2 is the point of order 2, and h is even. Solana accepts. The verifier refuses the key.`,
            mulBase(k).add(T),
            k,
            2n,
        );
        assert(!c.verifierAccepts, `${c.name}: the verifier refuses the key`);
    }
    // Other keys of the same kind, which the verifier accepts.
    const others = [
        ["1/8", invL(8n)],
        ["-1/8", mod(-invL(8n), L)],
        ["1/4", invL(4n)],
        ["3/8", mod(3n * invL(8n), L)],
        ["3/4", mod(3n * invL(4n), L)],
        ["-3/4", mod(-3n * invL(4n), L)],
        ["1/16", invL(16n)],
        ["-1/16", mod(-invL(16n), L)],
        ["3/16", mod(3n * invL(16n), L)],
        ["1/24", invL(24n)],
        ["-1/24", mod(-invL(24n), L)],
        ["1/12", invL(12n)],
    ];
    for (const [label, k] of others) {
        assert(!tableIsDegenerate(mulBase(k).negate()), `[${label}]B: the table is fine`);
        pinned(
            cases,
            `known-scalar-key-${label.replace("-", "minus-").replace("/", "-over-")}`,
            `The key is [${label}]B. Anyone can sign for it. Accept.`,
            mulBase(k),
            k,
            1n,
        );
    }
    assert(!tableIsDegenerate(mulBase(invL(8n)).add(TORSION_8).negate()), "[1/8]B + T8: the table is fine");
    pinned(
        cases,
        "known-scalar-key-1-over-8-plus-order-8",
        "The key is [1/8]B plus a point of order 8, and 8 divides h. Accept.",
        mulBase(invL(8n)).add(TORSION_8),
        invL(8n),
        8n,
    );
    // R is the opposite of the key.
    {
        const a = secretScalar(ownerSeed);
        const R = Point.fromBytes(ownerKey).negate().toBytes(); // R = -[1]A, for h = 1 mod 8
        for (let i = 0; ; i++) {
            const m = utf8(`SODA ed25519 gas spike: R is minus the key, try ${i}`);
            const h = challenge(R, ownerKey, m);
            if (h % 8n !== 1n) continue;
            const c = record(
                cases,
                "r-is-minus-the-key",
                "R = -A, h = 1 mod 8 and S = (h - 1) a, so [S]B - [h]A = -A exactly. Accept. No signer makes this: " +
                    "the nonce would be minus the secret.",
                ownerKey,
                R,
                mod((h - 1n) * a, L),
                m,
            );
            assert(c.solanaAccepts, "r-is-minus-the-key: Solana accepts");
            break;
        }
    }

    for (const c of cases) assert(c.verifierAccepts === c.solanaAccepts, `${c.name}: the verifier answers what Solana answers`);
    return {
        description:
            "Signatures aimed at the special cases of a verifier's curve arithmetic. `cases`: the verifier must answer " +
            "`solanaAccepts`. The cases marked `recorded` come from scripts/vectors/ed25519-recorded.json and are not built " +
            "by the script. `refused`: valid signatures by four of the fourteen keys the verifier refuses; Solana accepts " +
            "them and the verifier does not. `keysWithDegenerateTable` is the list of the fourteen.",
        rule: "solana-ed25519 0.2.4, src/ed_sigs/verification_key.rs, verify_dalek (lines 391 to 428)",
        generatedBy: "scripts/vectors/gen-ed25519.mjs",
        keysWithDegenerateTable: REFUSED.map(([, k, T]) => hex0x(mulBase(k).add(T).toBytes())),
        count: cases.length,
        cases,
        refusedCount: refused.length,
        refused,
    };
}

// ------------------------------------------------------------------ main

const files = {
    "rfc8032.json": rfcVectors(),
    "strict-rules.json": strictVectors(),
    "solana-synthetic.json": solanaVectors(),
    "sweep.json": sweepVectors(),
    "edge-cases.json": edgeVectors(),
};

let stale = 0;
if (!check) mkdirSync(outDir, {recursive: true});
for (const [name, value] of Object.entries(files)) {
    const text = JSON.stringify(value, null, 2) + "\n";
    const path = join(outDir, name);
    if (check) {
        let committed = null;
        try {
            committed = readFileSync(path, "utf8");
        } catch {
            // missing file
        }
        const ok = committed === text;
        if (!ok) stale++;
        console.log(`${ok ? "same     " : "DIFFERENT"} vectors/ed25519/${name}`);
    } else {
        writeFileSync(path, text);
        console.log(`wrote vectors/ed25519/${name} (${value.count} cases)`);
    }
}

for (const c of files["solana-synthetic.json"].cases) {
    console.log(
        `  ${c.name.padEnd(32)} memo ${String(c.memoLength).padStart(3)}  signed tx ${String(c.signedTxLength).padStart(3)}  ` +
            `message ${String(c.messageLength).padStart(3)}  SHA-512 blocks ${c.sha512Blocks}`,
    );
}
if (stale > 0) {
    console.error(`${stale} file(s) differ from what this script writes. Run it without --check and commit.`);
    process.exit(1);
}
