# Signature checker

Status: **Draft**. Not frozen. The decisions made and the decisions still open
are listed in [README.md](README.md). Section 11 marks the rules that are
pending.

The signature checker is a contract on the destination chain. It answers one
question: did this Solana key sign this Solana transaction, and what is the
hash of the memo in it? It has no storage, no owner and no settings. Its
address is part of every account address, so its rules cannot change after
release.

```solidity
interface ISignatureChecker {
    /// Reverts unless `signedTx` is a Solana transaction this note accepts
    /// and `owner` signed it.
    /// @param owner     The owner's 32-byte Solana public key.
    /// @param signedTx  The signed transaction, exactly as the wallet
    ///                  returned it.
    /// @return memoHash keccak256 of the data of the one Memo instruction.
    /// @return txHash   keccak256 of all of `signedTx`.
    function check(bytes32 owner, bytes calldata signedTx)
        external
        view
        returns (bytes32 memoHash, bytes32 txHash);
}
```

Code that follows this note: `SolanaSigChecker` and `SolanaMessage` in
`contracts/evm/src/sig/`, and the Rust reference in `crates/sig-oracle/`.
The memo text itself is defined in [approval.md](approval.md).

Every Solana rule below was read from source on this machine. Section 12
lists the files. Line numbers refer to those exact versions.

## 1. Wire layout

A signed transaction is the signatures followed by the message. The owner's
wallet signs the message bytes. Nothing in the layout is aligned or padded.

### Lengths: compact-u16

Solana writes array lengths as a compact-u16: 7 bits per byte, low bits first,
and the top bit of a byte says another byte follows
(`solana-short-vec-3.3.0/src/lib.rs`, lines 27 to 33).

| Value | Bytes |
|---|---|
| 0 to 127 | one byte: the value |
| 128 to 16383 | two bytes: `0x80 \| (value & 0x7f)`, then `value >> 7` |
| 16384 to 65535 | three bytes |

Solana rejects a length that is not written in its shortest form: a zero byte
after the first byte is an error, and so is a third byte with its top bit set
(`solana-short-vec-3.3.0/src/lib.rs`, lines 104 to 118). So `0x81 0x00` is not
a valid way to write 1.

The validator's own parser never reads a third byte, because nothing in a
1232-byte packet is that long (`agave-transaction-view-10.1.0/src/bytes.rs`,
lines 110 to 132). It also reads three counts as a single byte and rejects
them if the top bit is set: the signature count (`signature_frame.rs`, lines
23 to 28), the account key count (`static_account_keys_frame.rs`, lines 32 to
37) and the address table lookup count (`address_table_lookup_frame.rs`,
lines 76 to 79).

**The checker's rule is the validator's rule:**

- The signature count, the key count and the lookup count are one byte each.
  The top bit must be clear.
- Every other length is one or two bytes. If the first byte has its top bit
  set, the second byte must be from `0x01` to `0x7f`, and the value is
  `(first & 0x7f) | (second << 7)`.
- Anything else is rejected. No length in a 964-byte transaction needs three
  bytes.

### Legacy transaction

`n` is the signature count and `k` the key count. `m = 1 + 64n` is where the
message starts.

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | Signature count `n`, from 1 to 127 |
| 1 | 64n | Signatures. Signature `i` is at `1 + 64i`. |
| m | 1 | `num_required_signatures`. The top bit is clear. |
| m + 1 | 1 | `num_readonly_signed_accounts` |
| m + 2 | 1 | `num_readonly_unsigned_accounts` |
| m + 3 | 1 | Key count `k` |
| m + 4 | 32k | Account keys. Key `j` is at `m + 4 + 32j`. |
| m + 4 + 32k | 32 | Recent blockhash |
| m + 36 + 32k | 1 or 2 | Instruction count, compact-u16 |
| after it | varies | The instructions, one after another |

The transaction ends with the last instruction.

### Version 0 transaction

The same, with one byte in front of the message and a list after the
instructions.

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | Signature count `n`, from 1 to 127 |
| 1 | 64n | Signatures |
| m | 1 | Version byte, `0x80` |
| m + 1 | 1 | `num_required_signatures` |
| m + 2 | 1 | `num_readonly_signed_accounts` |
| m + 3 | 1 | `num_readonly_unsigned_accounts` |
| m + 4 | 1 | Key count `k` |
| m + 5 | 32k | Account keys. Key `j` is at `m + 5 + 32j`. |
| m + 5 + 32k | 32 | Recent blockhash |
| m + 37 + 32k | 1 or 2 | Instruction count, compact-u16 |
| after it | varies | The instructions |
| after them | 1 | Address table lookup count |
| after it | varies | The lookups |

One lookup is: a 32-byte table address, a compact-u16 count and that many
one-byte writable indexes, then a compact-u16 count and that many one-byte
read-only indexes.

### Instruction

The same in both versions.

| Size | Field |
|---|---|
| 1 | `program_id_index`: which account key is the program |
| 1 or 2 | Number of account indexes, compact-u16 |
| that many | Account indexes, one byte each |
| 1 or 2 | Data length, compact-u16 |
| that many | Data |

### Telling the versions apart

- The first byte of the transaction is the signature count. If its top bit is
  set, the bytes are not a legacy or version 0 transaction. A Transaction V1
  starts with `0x81` there.
- The first byte of the message decides the message version. Top bit clear:
  legacy, and the byte is `num_required_signatures`. Exactly `0x80`: version
  0. Any other value with the top bit set is not accepted here.

### The signed bytes

The owner signs the message: `signedTx[m .. end]`. For version 0 that includes
the `0x80` byte. The signatures and the signature count are not signed.

### Where each part comes from

| Part | Solana source |
|---|---|
| Transaction = signatures, then message | `solana-transaction-6.0.0/src/versioned/mod.rs`, lines 80 to 90 (struct), 431 to 440 (write), 471 to 492 (read) |
| Signature is 64 bytes | `solana-signature-3.6.0/src/lib.rs`, lines 31 and 55 to 57 |
| Version byte, `0x80` mask | `solana-message-6.0.0/src/versions/mod.rs`, line 40 and lines 421 to 457 |
| Three-byte header | `solana-message-6.0.0/src/lib.rs`, lines 139 to 153 |
| Legacy message fields and order | `solana-message-6.0.0/src/legacy.rs`, lines 110 to 132 |
| Version 0 message fields and order | `solana-message-6.0.0/src/versions/v0/mod.rs`, lines 84 to 120 |
| Address table lookup | `solana-message-6.0.0/src/versions/v0/mod.rs`, lines 56 to 67 |
| Instruction | `solana-message-6.0.0/src/compiled_instruction.rs`, lines 35 to 46 |
| The validator's parser, field by field | `agave-transaction-view-10.1.0/src/transaction_frame.rs`, lines 26 to 55; `message_frame.rs`, lines 60 to 91; `message_header_frame.rs`, lines 30 to 63; `instructions_frame.rs`, lines 55 to 112 |
| Signed bytes are the message range | `agave-transaction-view-10.1.0/src/message_view.rs`, lines 395 to 401 |

## 2. Worked example

This is example A of [approval.md](approval.md), signed. The owner is the
RFC 8032 section 7.1 test key 1, a published test key. The recent blockhash
is thirty-two `0x07` bytes, so the transaction was never valid on any
network. It is a legacy transaction, 564 bytes.

| Offset | Bytes (hex) | Field |
|---|---|---|
| 0 | `01` | Signature count: 1 |
| 1 to 64 | `deac76f3ad66fb3a32c173c97d62b655a5f88748f78e7c88fc79676fc56cbfc6` `18dbd89e9064a4697421eca90a261974449b03129f4d7ab866feea72fd617b04` | Signature 0: `R`, then `S` |
| 65 | `01` | `num_required_signatures`: 1. The message starts here. |
| 66 | `00` | `num_readonly_signed_accounts`: 0 |
| 67 | `01` | `num_readonly_unsigned_accounts`: 1 |
| 68 | `02` | Key count: 2 |
| 69 to 100 | `d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a` | Key 0: the owner |
| 101 to 132 | `054a535a992921064d24e87160da387c7c35b5ddbc92bb81e41fa8404105448d` | Key 1: the Memo program |
| 133 to 164 | `07` repeated 32 times | Recent blockhash |
| 165 | `01` | Instruction count: 1 |
| 166 | `01` | `program_id_index`: 1, the Memo program |
| 167 | `01` | One account index follows |
| 168 | `00` | Account index 0, the owner |
| 169 to 170 | `89 03` | Data length: `(0x89 & 0x7f) \| (0x03 << 7)` = 9 + 384 = 393 |
| 171 to 563 | the 393 ASCII bytes of the memo of example A | Memo |

Results:

- The owner is key 0 and key 0 is a signer, so the owner's signature is
  signature 0.
- The signed bytes are bytes 65 to 563, 499 bytes.
- `memoHash` = `0x5562e690e48b453a00754a64b39b5229e26706d42648d1c66c8ad6a9772ff216`,
  the approval id of example A.
- `txHash` = `0x1259749cca2df0b6c79eed3266efbe1f874c7d24b2ce1a0856fa9d199e719ba8`

The same approval as a version 0 transaction is 566 bytes. Byte 65 is `0x80`,
every later field moves up by one, the memo is at 172 to 564, and byte 565 is
`00`, the lookup count. The signed bytes are 65 to 565, so the signature
differs:

```
3d513babc4bb5fa73845c4eeab9da40e87dbc7060d894508fb7e95c650a7d220
261ab439790525720950913c1fc0cb957ca188b2e7a6c6b527bb6170631d5a03
```

`memoHash` is unchanged. `txHash` =
`0xdb8307fe36c42e745e7284e8b923cb7ce383b9d4716578be0ffb4fec727e0299`.

How this was made and checked: built and signed with `@solana/web3.js` 1.99.0;
hashes from `@noble/hashes` 1.8.2 and again from `cast keccak` (Foundry
1.10.0). Both transactions were then given to Solana's own code:
`SanitizedTransactionView::try_new_sanitized` from `agave-transaction-view`
10.1.0 parses them, and `Signature::verify` from `solana-signature` 3.6.0
accepts the signature. Ed25519 signing is deterministic, so signing again
with the same key gives the same bytes.

## 3. The ed25519 rule

### What Solana does

A validator checks each signature with `Signature::verify(pubkey_bytes,
message_bytes)` (`solana-signature-3.6.0/src/lib.rs`, lines 121 to 123). It is
called for incoming transactions in `perf/src/sigverify.rs`, lines 34 to 42 of
the Agave fork, and for transactions in blocks being replayed in
`entry/src/entry.rs`, lines 256 to 274. Signature `i` is always checked
against account key `i`.

`verify` builds the key with `VerificationKey::try_from` and then calls
`verify_dalek` (`solana-signature-3.6.0/src/lib.rs`, lines 89 to 98). Both are
in `solana-ed25519-0.2.4/src/ed_sigs/verification_key.rs`, at lines 205 to 220
and 391 to 428. The source states that `verify_dalek` accepts and rejects
exactly what `verify_strict` of `ed25519-dalek` does (lines 371 to 375).

Names: `A` is the 32-byte public key. The signature is `R` (its first 32
bytes) then `S` (its last 32 bytes). `M` is the signed message. `B` is the
ed25519 base point. `p = 2^255 - 19`. `L = 2^252 +
27742317777372353535851937790883648493` is the order of `B`.

To decode 32 bytes as a point: read them as a little-endian number; bit 255 is
the sign of `x`; the low 255 bits are `y`, taken modulo `p`. Compute
`x^2 = (y^2 - 1) / (d*y^2 + 1)`. If that is not a square there is no point.
Otherwise take the root whose lowest bit equals the sign bit. A `y` of `p` or
more is not an error here, and neither is a set sign bit when `x` is zero
(`solana-ed25519-0.2.4/src/edwards.rs`, lines 210 to 256;
`src/backend/serial/u64/field.rs`, lines 322 to 334).

The signature is accepted only if all of these hold. Solana tests them in
this order.

1. `A` decodes to a point (`verification_key.rs`, lines 211 to 213).
2. `A` is not of small order: `[8]A` is not the identity (lines 406 to 408;
   `edwards.rs`, lines 1425 to 1427).
3. `R` decodes to a point (lines 410 to 412).
4. `R` is not of small order: `[8]R` is not the identity (lines 413 to 415).
5. `S` is less than `L`. In particular bit 255 of `S` is clear (lines 417 to
   418; `scalar.rs`, lines 235 to 239).
6. Let `h = SHA-512(R || A || M)`, read as a 64-byte little-endian number and
   reduced modulo `L`. `R` and `A` go into the hash as the bytes that were
   given, not re-encoded (lines 271 to 278; `ed_sigs.rs`, lines 26 to 40).
   Compute `R' = [S]B - [h]A` and encode `R'` in the one standard way (`y`
   below `p`, the sign bit of `x`). Those 32 bytes must equal the signature's
   `R` bytes (lines 420 to 427).

What follows from the rule:

- The equation is checked without multiplying by 8. This is the stricter of
  the two forms RFC 8032 allows.
- An `R` that is not in standard form is rejected by step 6, whatever point it
  decodes to.
- `S + L` is rejected by step 5, so nobody can turn one valid signature into
  another.
- Fourteen 32-byte strings decode to a small-order point. All fourteen are
  rejected as `A`. They are listed below.
- This is not the ZIP-215 rule. The same crate has `verify_non_strict`
  (`solana-signature-3.6.0/src/lib.rs`, lines 132 to 135), which accepts more.
  Transactions do not use it today.

The fourteen encodings of small-order points, as hex. Eight are the standard
encodings; the six marked `*` are other encodings of the same points. They
were listed with `solana-ed25519` 0.2.4 by decoding every candidate and
testing `is_small_order`.

```
0000000000000000000000000000000000000000000000000000000000000000
0000000000000000000000000000000000000000000000000000000000000080
0100000000000000000000000000000000000000000000000000000000000000
0100000000000000000000000000000000000000000000000000000000000080 *
26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05
26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85
c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a
c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa
ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f
ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff *
edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f *
edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff *
eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f *
eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff *
```

### What the checker must do

1. **Never accept a signature that the rule above rejects.** This is the
   safety requirement. It has no exceptions.
2. Accept every signature the rule accepts, with two exceptions that are
   listed in section 9: an `owner` whose `y` is written as `p` or more, and
   fourteen named keys. The checker implements the six conditions, with
   `A = owner` and `M = signedTx[m .. end]`.
3. The small-order test on `A` is the test `[8]A = identity`, or a comparison
   against all fourteen strings above. A list of only the eight standard
   encodings is wrong.
4. The public key point is computed on the chain from the 32 `owner` bytes.
   The caller never supplies coordinates.

### Test vectors for the strict conditions

A vector for condition 2 or 4 must carry a signature for which the plain
equation `[S]B = R + [h]A` holds. Otherwise condition 6 rejects it on any
implementation, and the vector does not show that the small-order test is
there. Each one is made like this:

- **Small-order `A`** (`small-order-key-1` to `-14`). Put the string at key 0.
  Set `R` to the base point,
  `5866666666666666666666666666666666666666666666666666666666666666`, and
  `S` to 1. Change the recent blockhash until `h` is a multiple of the order
  of `A`, which is 1, 2, 4 or 8. Then `[h]A` is the identity and
  `[1]B = B + [h]A`. Only condition 2 rejects this signature. No secret key
  is needed to make it.
- **Small-order `R`** (`small-order-r-identity`). Use a real key with secret
  scalar `a`. Set `R` to the identity, `01` then 31 zero bytes, compute `h`
  over those bytes, and set `S = h * a mod L`. Then `[S]B = [h]A`. Only
  condition 4 rejects this signature.
- **`R` not in standard form** (`non-canonical-r`). The same, with `R` written
  `ee ff ... ff 7f`, which is the identity with `y = p + 1`. Conditions 4 and
  6 both reject it. No vector can separate them. A string that decodes to a
  point but is not in standard form is one of two kinds. Either `x` is zero
  and the sign bit is set, which is a small-order point. Or `y` is written as
  `p` or more, which means `y` from 0 to 18, and nobody knows a discrete
  logarithm for the ones among those that are not of small order.

- **Small-order `R` that is not the identity** (`extra-small-order-r-holds-1`
  to `-7`). The key is `A' = A + T`, where `A = [a]B` is the owner's key of
  section 2 and `T` is a point of order 8. `A'` is not of small order, so it
  passes condition 2. Set `R` to one of the seven standard small-order
  strings other than the identity, compute `h`, and set `S = h * a mod L`.
  Then `[S]B - [h]A' = -[h]T`, a small-order point. Change the recent
  blockhash until that point is the `R` that was set. Then the plain equation
  holds and `R` is in standard form, so only condition 4 rejects this
  signature. Only the holder of `a` can make it.
- **The computed point is `-R`** (`extra-computed-point-is-minus-r`). Take
  `R = [r]B` and `S = h * a - r mod L`. Then `[S]B - [h]A = -R`. The standard
  encodings of `R` and `-R` differ in one bit, the sign of `x`. Condition 6
  rejects it. A checker that compared `y` alone would accept.

The first sixteen were built and run in review. `Signature::verify` rejects
every one. `Signature::verify_non_strict` accepts every one. So for each of
the fourteen keys, a checker without condition 2 accepts a signature that
anyone can make.

The last eight were added on 2026-12-08 by the review of the checker's code.
`Signature::verify` rejects every one; `verify_non_strict` was not run on
them. Why they were needed: the checker's code refuses the identity as the
computed point (section 9), so it rejects `small-order-r-identity` a second
way, and that vector alone does not show that the test of `R` is there. With
that test removed from the code, no earlier vector failed. All seven of
`extra-small-order-r-holds-1` to `-7` do.

The checker is stricter than Solana in two places, both on the `owner` key.
Section 9 lists them, says why, and says how they are pinned. Section 9 also
covers SIMD-0376, a pending change to Solana's rule.

## 4. Finding the owner's signature

Only the first `num_required_signatures` account keys are signers, and
signature `i` belongs to key `i`.

1. Compare `owner` with keys `0` to `num_required_signatures - 1`, in order,
   as 32 raw bytes.
2. Let `i` be the first index that matches. If none matches, reject.
3. The owner's signature is the 64 bytes at `1 + 64i`.

The owner does not have to be key 0. Key 0 pays the Solana fee, and someone
else may pay it. An `owner` that appears only among the later, non-signer keys
did not sign and is rejected. The caller passes no index. The checker finds
it.

## 5. Finding the memo

The Memo program is

```
MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr
0x054a535a992921064d24e87160da387c7c35b5ddbc92bb81e41fa8404105448d
```

(`spl-memo-interface-2.1.0/src/lib.rs`, lines 15 to 17, and
`apps/web/lib/alpenglow/shared.ts`, line 91).

A Memo instruction is an instruction whose program key equals those 32 bytes.
The program key is `keys[program_id_index]`. The checker walks the
instructions by their length fields and looks at each one's
`program_id_index`. It never searches the bytes for a pattern. Bytes that look
like a Memo instruction inside some instruction's data are data.

The comparison is on the 32 key bytes, and it is made for every instruction.
It is not a comparison of indexes. The checker does not reject repeated
account keys (section 8), so the Memo program key can sit at two positions in
the key list. An instruction that names either position is a Memo
instruction, and one of each breaks rule 15. A checker that finds "the" index
of the Memo key once and then compares indexes would miss the second memo.

There must be exactly one Memo instruction. The memo is all of its data, from
the first byte to the last. The checker does not look at the instruction's
account indexes beyond the range check in rule 13.

The older Memo program `Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo` and the
newer `Memo4c2pN8afCj432Lb7RMVKi9PbQnnW7ewFFaV3oAH` (lines 10 to 12 and 20 to
22 of the same file) are different programs. An instruction for either is not
a Memo instruction here. Rule 14a rejects it.

## 6. Checks and errors

The checker reads the bytes once, left to right, and makes each check at the
point given below. The first check that fails decides the error. Rule 2 can
fire at any point after rule 1.

Four more rules fix the order where the table alone does not. Without them
two correct implementations can return different errors for the same bytes.

- Where two rules fall at the same point, the rule with the lower number is
  checked first.
- A list is checked for length before any of its bytes are looked at. If the
  signatures, the keys, an instruction's account indexes or its data would
  run past the end, that is rule 2, whatever the bytes that are present
  contain.
- The transaction is read in this order. A field is read, with rule 2 for
  all of it, before the rules named after it are checked.
  1. Rule 1, on the length alone.
  2. Byte 0, the signature count: rule 2, then rule 3, then rule 4.
  3. The signatures: rule 2 for the whole list.
  4. Message byte 0: rule 2, then rule 5.
  5. The header. It is one field of three bytes, after the `0x80` byte in
     version 0: rule 2 for all three, then rule 6, then rule 7.
  6. The key count: rule 2, then rules 8, 9 and 10.
  7. The keys: rule 2 for the whole list.
  8. The recent blockhash: rule 2.
  9. The instruction count: rule 2, then rule 11.
  10. Each instruction in turn, as the next point says.
  11. Rule 16.
  12. Version 0 only, the address table lookup count: rule 2, then rule 17.
      Any value but zero is rule 17, also one with its top bit set. The
      lookups themselves are never read.
  13. Rule 18.
  14. Rule 19, then rule 20.

  So a transaction that ends inside the header is rule 2, whatever its first
  header byte says. A key count below `num_required_signatures` is rule 9,
  whether or not the keys are there. A transaction with no Memo instruction
  is rule 16, whatever follows the instructions.
- One instruction is read in this order:
  1. `program_id_index`: rule 2, then rule 12.
  2. The number of account indexes: rule 2, then rule 11.
  3. The account indexes: rule 2 for the whole list, then rule 13 for each
     index in turn.
  4. The data length: rule 2, then rule 11.
  5. The data: rule 2.
  6. Rule 14a, then 14b, then 14c, then rule 15.

  So an instruction that is malformed and also not allowed gets the error for
  its form. Rules 14 and 15 are never checked on an instruction that has not
  been read to its end. A ComputeBudget instruction with an account index of
  `k` or more fails rule 13, not rule 14b.

Each error is a Solidity custom error with no arguments.

| # | When | Reject if | Error |
|---|---|---|---|
| 1 | First | `signedTx.length > 964` | `TxTooLarge` |
| 2 | Any read | A field would run past the end of `signedTx`. This covers empty input. | `TxTruncated` |
| 3 | Byte 0 | The top bit is set | `UnsupportedVersion` |
| 4 | Byte 0 | It is zero | `NoSignatures` |
| 5 | Message byte 0 | The top bit is set and the byte is not `0x80` | `UnsupportedVersion` |
| 6 | Header | `num_required_signatures` differs from the signature count | `SignatureCountMismatch` |
| 7 | Header | `num_readonly_signed_accounts >= num_required_signatures` | `BadHeader` |
| 8 | Key count | It is zero, or its top bit is set | `BadKeyCount` |
| 9 | Key count | `k < num_required_signatures` | `BadHeader` |
| 10 | Key count | `num_readonly_unsigned_accounts > k - num_required_signatures` | `BadHeader` |
| 11 | Each length | A compact-u16 breaks the rule of section 1 | `BadCompactU16` |
| 12 | Each instruction | `program_id_index` is 0, or is `k` or more | `BadProgramIndex` |
| 13 | Each instruction | An account index is `k` or more | `BadAccountIndex` |
| 14a | Each instruction | Its program is neither the Memo program nor the ComputeBudget program | `InstructionNotAllowed` |
| 14b | Each ComputeBudget instruction | It is not exactly one of the four forms below | `BadComputeBudget` |
| 14c | Each ComputeBudget instruction | An earlier instruction of this transaction has the same kind | `DuplicateComputeBudget` |
| 15 | Each instruction | It is a second Memo instruction | `MultipleMemos` |
| 16 | After the instructions | There was no Memo instruction | `NoMemo` |
| 17 | Version 0 only | The address table lookup count is not zero. **Pending**, section 11. | `LookupsNotAllowed` |
| 18 | After the message | Bytes remain | `TrailingBytes` |
| 19 | After parsing | `owner` is not among the first `num_required_signatures` keys | `OwnerNotSigner` |
| 20 | Last | The owner's signature fails the rule of section 3 | `BadSignature` |

### Rule 14: what may stand beside the Memo instruction

Decided by the owner on 2026-12-08. It is still subject to the wallet
capture: see section 11.

Beside the one Memo instruction, a transaction may carry ComputeBudget
instructions and nothing else. The ComputeBudget program is

```
ComputeBudget111111111111111111111111111111
0x0306466fe5211732ffecadba72c39be7bc8ce5bbc5f7126b2c439b3a40000000
```

(`solana-sdk-ids-3.1.0/src/lib.rs`, lines 20 to 22). A ComputeBudget
instruction is an instruction whose program key equals those 32 bytes. As for
the Memo program in section 5, the comparison is on the key bytes and is made
for every instruction. It is not a comparison of indexes.

A ComputeBudget instruction has one of four kinds. The first data byte names
the kind. The rest of the data is one number, least significant byte first.

| Kind | First data byte | Data length | The number |
|---|---|---|---|
| `RequestHeapFrame` | `0x01` | 5 | `u32` |
| `SetComputeUnitLimit` | `0x02` | 5 | `u32` |
| `SetComputeUnitPrice` | `0x03` | 9 | `u64` |
| `SetLoadedAccountsDataSizeLimit` | `0x04` | 5 | `u32` |

(`solana-compute-budget-interface-3.1.0/src/lib.rs`: the enum at lines 24 to
38, the four builders at lines 55 to 79, which write the bytes 1, 2, 3 and 4
and no accounts, and the test at lines 87 to 91.)

The three parts of rule 14 are checked in this order, once the instruction has
been read to its end:

- **14a.** The program key is neither the Memo program nor the ComputeBudget
  program: `InstructionNotAllowed`.
- **14b.** The instruction is for the ComputeBudget program and any of these
  holds: `BadComputeBudget`.
  - Its number of account indexes is not zero.
  - Its data is empty.
  - Its first data byte is not `0x01`, `0x02`, `0x03` or `0x04`. This
    includes `0x00`, a value Solana reserves and rejects.
  - Its data length is not the length of its kind in the table. One byte
    more is rejected like one byte less.
- **14c.** The instruction passed 14b and an earlier instruction of the same
  transaction has the same first data byte: `DuplicateComputeBudget`.

All four cases of 14b give the same error, so their order among themselves
does not matter. 14b comes before 14c: a second `SetComputeUnitLimit` with six
bytes of data is `BadComputeBudget`.

So a transaction carries at most four ComputeBudget instructions, one of each
kind, in any order and at any position relative to the Memo instruction. With
the ComputeBudget program key they add at most 32 + 8 + 8 + 12 + 8 = 68 bytes.

The checker does not read the four numbers. Any value passes. Kinds are
counted over the whole transaction by key bytes: if the ComputeBudget key
sits at two positions in the key list, an instruction through either position
counts.

What Solana does with the same instructions, read in the Agave fork,
`compute-budget-instruction/src/compute_budget_instruction_details.rs`, lines
155 to 189, and run on the vectors of this section:

- A second instruction of one kind fails the transaction with
  `DuplicateInstruction` (lines 162 to 164, 168 to 170, 174 to 176 and 180 to
  182). Rule 14c is the same rule.
- An unknown first byte, the byte `0x00`, empty data or data that is too
  short fails it with `InvalidInstructionData` (lines 160 and 185).
- Data that is too long is accepted. The decoder reads the kind and the
  number and ignores the rest (`solana-borsh-3.0.2/src/macros.rs`, lines 77 to
  81). Here rule 14b is stricter than Solana.
- Listed accounts are ignored. Here rule 14b is stricter than Solana.
- Some numbers fail later: a heap size that is not a multiple of 1024 or is
  out of range, and a loaded-accounts limit of zero (lines 105 to 119 and 136
  to 145). The checker does not look.

These failures come from the code that reads a transaction's compute budget,
not from the packet parser. So by the test definition of section 7, Solana
"accepts" the bytes of every vector of rules 14b and 14c.

Notes on single rules:

- Rule 1. Solana allows 1232 bytes (`solana-packet-4.5.0/src/lib.rs`, line
  44). The lower limit is ours. See [approval.md](approval.md), section 6,
  for where 964 comes from and for the size budget.
- Rule 3. A Transaction V1 starts with `0x81` and is rejected here. A legacy
  or version 0 transaction with 128 or more signatures cannot exist: the
  validator's parser refuses it too.
- Rule 8. A key count that is too large for the bytes present fails rule 2.
  At most 26 keys fit in 964 bytes.
- Rule 13. With no lookups, every account index must point at one of the `k`
  keys. If rule 17 is ever relaxed, the bound becomes `k` plus the number of
  looked-up addresses, and it must stay at most 256 in total.
- Rule 20 covers every way the signature can fail: `owner` is not a point,
  `owner` or `R` is of small order, `R` is not a point or not in standard
  form, `S` is `L` or more, or the equation does not hold. It also covers the
  two refusals of section 9: an `owner` whose `y` is written as `p` or more,
  and the fourteen keys listed there.

### The Solana rule behind each check

"Ours" means Solana accepts the transaction and the checker does not.

| # | Solana's rule | Source |
|---|---|---|
| 1 | Ours. Solana's limit is 1232. | `agave-transaction-view-10.1.0/src/sanitize.rs`, lines 41 to 46 |
| 2 | Same | `bytes.rs`, lines 13 to 19 and 31 to 40 |
| 3 | Ours for `0x81`: Solana parses it as Transaction V1. Same for every other value. | `transaction_frame.rs`, lines 38 to 44 and 73 to 81 |
| 4 | Same | `signature_frame.rs`, lines 23 to 28 |
| 5 | Same | `message_header_frame.rs`, lines 40 to 51 |
| 6 | Same | `sanitize.rs`, lines 95 to 102; `solana-transaction-6.0.0/src/versioned/mod.rs`, lines 334 to 343 |
| 7 | Same | `sanitize.rs`, lines 75 to 77 |
| 8 | Same. Solana also rejects more than 38 keys. | `static_account_keys_frame.rs`, lines 32 to 37 |
| 9 | Same | `sanitize.rs`, lines 107 to 115 |
| 10 | Same | `sanitize.rs`, lines 82 to 88 |
| 11 | Same | `bytes.rs`, lines 110 to 132 |
| 12 | Same | `sanitize.rs`, lines 150 to 157 |
| 13 | Same while there are no lookups | `sanitize.rs`, lines 160 to 164 |
| 14a | Ours | |
| 14b | Ours for the parser. Solana's compute budget code rejects some of these forms and accepts others: see "Rule 14" above. | `compute-budget-instruction/src/compute_budget_instruction_details.rs` in the Agave fork, lines 155 to 189 |
| 14c | Ours for the parser. Solana's compute budget code has the same rule. | The same file, lines 162 to 182 |
| 15 | Ours | |
| 16 | Ours | |
| 17 | Ours. Solana allows up to 31 lookups, each with at least one index. | `address_table_lookup_frame.rs`, lines 48 to 50 and 76 to 79; `sanitize.rs`, lines 171 to 182 |
| 18 | Same | `transaction_frame.rs`, lines 26 to 33 |
| 19 | Ours. Solana has no notion of an owner. | |
| 20 | Same rule, applied to one signature. Solana checks them all. Ours for the two refusals of section 9. | Section 3 |

Where a path gives no crate, it is inside `agave-transaction-view-10.1.0/src/`.
The SDK's message types carry the same header and index rules:
`solana-message-6.0.0/src/legacy.rs`, lines 167 to 199, and
`src/versions/v0/mod.rs`, lines 124 to 205.

### Test vectors

Every rule has at least one vector. They are in `vectors/signed-tx.json`,
written by `scripts/vectors/gen-signed-tx.mjs` on branch `feat/sig-checker`,
each with its expected result: accept with the two hashes, or the named
error. `vectors/README.md` there describes the file. The file and this
section name the same vectors: 144 on 2026-12-08. A vector is added to both
or to neither. Real wallet transactions go in `vectors/wallet/`. None is
recorded yet.

"A" is the legacy transaction of section 2 and "A0" its version 0 form. A
vector marked `[run]` has been built once and run through Solana's parser and
signature check, during the writing or the review of this note. Section 7
gives the result. The vectors of rule 14 were also run through the Agave
fork's compute budget code. Those bytes were not committed. The committed
bytes are the ones in `vectors/signed-tx.json`. They were built again and
run again: see the end of section 7.

| Rule | Vector | How it is made |
|---|---|---|
| accept | `a-legacy` `[run]`, `a-v0` `[run]` | Section 2 |
| accept | `a-budget-two` `[run]`, `a-budget-four` `[run]`, `a-separate-payer` `[run]` | A with `SetComputeUnitLimit` and `SetComputeUnitPrice`; A with one instruction of each of the four ComputeBudget kinds, 632 bytes; A with another fee payer, so the owner is key 1 and signature 1 |
| accept | `e-largest-shape` `[run]` | The largest memo, example E of [approval.md](approval.md), as a version 0 transaction with a separate fee payer and one instruction of each of the four ComputeBudget kinds. 902 bytes, a message of 773 bytes. `memoHash` is the approval id of example E. |
| accept | `memo-contains-instruction-bytes` `[run]` | The memo data itself contains the bytes of a whole Memo instruction. `memoHash` is the hash of all the data. |
| accept | `size-964` `[run]` | A whose Memo instruction lists the owner's index 400 times in place of once. Exactly 964 bytes, a message of 899 bytes. |
| accept | `unused-keys-12` `[run]` | A with twelve more account keys that no instruction uses. 948 bytes, a message of 883 bytes. |
| accept | `memo-793-bytes` `[run]` | The shape of A with a memo of 793 bytes that is not an approval. Exactly 964 bytes. `memoHash` is the hash of those 793 bytes. |
| accept | `other-signature-bad` `[run]` | `a-separate-payer` with one bit changed in the fee payer's signature. The owner's signature is intact, so the checker accepts. See section 8. |
| 1 | `too-large-965` `[run]` | `size-964` with the index listed 401 times. A valid signed transaction of 965 bytes. |
| 2 | `truncated-last-byte` `[run]`, `empty` `[run]` | A without its last byte; zero bytes |
| 3 | `first-byte-0x81` `[run]` | A with `81 00` in place of the first byte |
| 4 | `signature-count-zero` `[run]` | The message of A after a single `00` |
| 5 | `message-version-0x81` `[run]`, `message-version-0x82` `[run]` | A0 with byte 65 changed |
| 6 | `required-signatures-2` `[run]` | A with byte 65 set to `02` |
| 7 | `readonly-signed-1` `[run]` | A with byte 66 set to `01` |
| 8 | `key-count-zero` `[run]`, `key-count-two-bytes` `[run]` | A with byte 68 set to `00`; A with `82 00` in its place |
| 9 | `keys-fewer-than-signers` `[run]` | Two signatures, `num_required_signatures` 2, one key |
| 10 | `readonly-unsigned-2` `[run]` | A with byte 67 set to `02` |
| 11 | `instruction-count-alias` `[run]`, `data-length-three-bytes` `[run]`, `data-length-alias` `[run]` | A with `81 00` in place of byte 165; A with `89 83 00` in place of bytes 169 to 170; a ComputeBudget instruction whose 5-byte data has its length written `85 00` |
| 12 | `program-index-0` `[run]`, `program-index-2` `[run]` | A with byte 166 changed |
| 13 | `account-index-2` `[run]` | A with byte 168 set to `02` |
| 14a | `system-transfer-added` `[run]`, `memo-v1-program` `[run]` | A valid signed transaction with a System transfer as well; one whose only instruction is for the old Memo program |
| 14b | `budget-with-account` `[run]`, `budget-empty-data` `[run]` | A with a `SetComputeUnitLimit` instruction in front that lists account index 0; A with a ComputeBudget instruction in front that has no data |
| 14b | `budget-kind-0` `[run]`, `budget-kind-5` `[run]` | A with a ComputeBudget instruction in front whose five data bytes start with `00`; the same starting with `05` |
| 14b | `budget-heap-short` `[run]`, `budget-limit-short` `[run]`, `budget-price-short` `[run]`, `budget-loaded-short` `[run]` | A with one ComputeBudget instruction in front, of each kind in turn, without its last data byte: 4, 4, 8 and 4 bytes |
| 14b | `budget-heap-long` `[run]`, `budget-limit-long` `[run]`, `budget-price-long` `[run]`, `budget-loaded-long` `[run]` | The same with a `00` byte added to the data: 6, 6, 10 and 6 bytes |
| 14b | `budget-price-5-bytes` `[run]` | A with a ComputeBudget instruction in front whose data is `03 01 00 00 00`: the kind of a price with the length of a limit |
| 14b | `budget-data-contains-memo` `[run]` | A with a ComputeBudget instruction in front, whose data is the bytes of a whole Memo instruction for a different memo. Those bytes start with `02` and are longer than 5. Before rule 14b the checker accepted this transaction. |
| 14c | `budget-heap-twice` `[run]`, `budget-limit-twice` `[run]`, `budget-price-twice` `[run]`, `budget-loaded-twice` `[run]` | A with two ComputeBudget instructions of one kind in front, of each kind in turn. The two carry different numbers. |
| 14c | `budget-price-twice-two-key-indexes` `[run]` | The ComputeBudget program key is both key 1 and key 2, with one `SetComputeUnitPrice` instruction for each |
| 15 | `two-memos` `[run]`, `two-memos-two-key-indexes` `[run]` | A valid signed transaction with two Memo instructions; one where the Memo program key is both key 1 and key 2, with one Memo instruction for each |
| 16 | `no-memo` `[run]`, `no-instructions` `[run]` | A valid signed transaction with only a ComputeBudget instruction; one with an instruction count of zero |
| 17 | `v0-one-lookup` `[run]` | A valid signed version 0 transaction with one address table lookup. No instruction uses the looked-up account. If the Memo instruction listed it, its index would be `k` and rule 13 would fire first. |
| 18 | `trailing-byte` `[run]`, `trailing-byte-v0` `[run]` | A and A0 with `00` added |
| 19 | `owner-absent` `[run]`, `owner-not-a-signer` `[run]` | `check` called with another key; a transaction where the owner is a read-only, non-signer key |
| 20 | `memo-bit-flipped` `[run]`, `r-bit-flipped` `[run]`, `s-bit-flipped` `[run]`, `s-plus-l` `[run]`, `signed-by-other-key` `[run]`, `owner-index-1-signature-0` `[run]` | A with one bit changed in the memo, in `R`, in `S`; `S` replaced by `S + L`; a valid signature from a different key; the owner at key 1 with its valid signature placed at index 0 |
| 20 | `small-order-key-1` to `-14` `[run]` | Each string of section 3 as `owner` and as key 0, with a forged signature for which the plain equation holds. Section 3 says how it is built. |
| 20 | `small-order-r-identity` `[run]`, `non-canonical-r` `[run]` | `R` is the identity, written `01 00 ... 00` and written `ee ff ... ff 7f`, with the `S` that makes the plain equation hold. Section 3 says how. |
| 20 | `small-order-r-other-1` to `-7` `[run]` | The other seven standard small-order strings as `R`, with the `S` of A. The plain equation does not hold for them, so condition 6 rejects them too. They do not show that condition 4 is there: `extra-small-order-r-holds-1` to `-7` below do. |
| 20 | `refused-key-1` to `-14` `[run]` | Each key of the list in section 9 as `owner` and as key 0, in the shape of A, with a valid signature. Solana accepts all fourteen. The secret scalar of each key is public, so anyone can make these. |

Vectors that break two rules at once. They pin the order of checks. Each has
one expected error, and a checker that tests in another order returns a
different one.

| Expected | Vector | How it is made | The other rule it breaks |
|---|---|---|---|
| 6 `SignatureCountMismatch` | `order-count-before-readonly` `[run]` | A with byte 65 set to `02` and byte 66 set to `05` | 7 |
| 2 `TxTruncated` | `order-account-list-cut` `[run]` | One instruction that says five account indexes follow. Only two bytes follow, `09 00`, and the input ends. | 13 |
| 13 `BadAccountIndex` | `order-system-bad-index` `[run]` | A signed transaction whose first instruction is for the System program and has the one account index `09` | 14a |
| 13 `BadAccountIndex` | `order-second-memo-bad-index` `[run]` | A signed transaction with two Memo instructions. The second has the one account index `09`. | 15 |
| 2 `TxTruncated` | `order-second-memo-cut` `[run]` | A signed transaction with two Memo instructions, without its last byte | 15 |
| 13 `BadAccountIndex` | `order-budget-bad-index` `[run]` | A with a `SetComputeUnitLimit` instruction in front that has the one account index `09` | 14b |
| 14b `BadComputeBudget` | `order-budget-long-and-duplicate` `[run]` | A with two `SetComputeUnitLimit` instructions in front. The second has a `00` byte added to its data. | 14c |
| 2 `TxTruncated` | `order-budget-cut` `[run]` | A with a `SetComputeUnitLimit` instruction after the Memo instruction, with a `00` byte added to its data, without the last byte of the transaction | 14b |
| 1 `TxTooLarge` | `order-too-large-first` `[run]` | 965 bytes, each `81` | 3 |
| 3 `UnsupportedVersion` | `order-version-byte-alone` `[run]` | The single byte `81`. No signature follows. | 2 |
| 4 `NoSignatures` | `order-no-signatures-alone` `[run]` | The single byte `00`. No message follows. | 2 |
| 5 `UnsupportedVersion` | `order-message-version-cut` `[run]` | One signature of zero bytes, then the byte `81`, and the input ends before the header | 2 |
| 2 `TxTruncated` | `order-header-cut-count` `[run]` | One signature of zero bytes, then the byte `02`, and the input ends inside the header | 6 |
| 2 `TxTruncated` | `order-header-cut-readonly` `[run]` | One signature of zero bytes, then the bytes `01 05`, and the input ends inside the header | 7 |
| 9 `BadHeader` | `order-key-count-before-keys` `[run]` | Two signatures of zero bytes, the header `02 00 00` and the key count `01`. The input ends before the key. | 2 |
| 12 `BadProgramIndex` | `order-program-index-before-count` `[run]` | A with `00 81 00` in place of bytes 166 to 167: the program index `00`, then the number of account indexes written `81 00` | 11 |
| 13 `BadAccountIndex` | `order-bad-index-before-data-length` `[run]` | A with `09 85 00` in place of bytes 168 to 170: the account index `09`, then the data length written `85 00` | 11 |
| 13 `BadAccountIndex` | `order-lookup-index-before-lookups` `[run]` | A valid signed version 0 transaction with one address table lookup, whose Memo instruction lists index `02`, the looked-up account. Solana accepts it. | 17 |
| 16 `NoMemo` | `order-no-memo-before-lookups` `[run]` | A valid signed version 0 transaction with only a `SetComputeUnitLimit` instruction and one address table lookup. Solana accepts it. | 17 |
| 16 `NoMemo` | `order-no-memo-before-trailing` `[run]` | `no-memo` with `00` added | 18 |
| 18 `TrailingBytes` | `order-trailing-before-owner` `[run]` | A with `00` added, checked with a key that is not in the transaction | 19 |

Vectors added on 2026-12-08, when the code was built and when it was
reviewed. Their names start with `extra-`. Eleven pin statements of sections
4, 5 and 8 that had no vector, and two of the transactions the gas of section
10 is measured on. Nine were added by the review of the code:
`extra-most-gas`, the seven `extra-small-order-r-holds` and
`extra-computed-point-is-minus-r`. Each was run through Solana's parser and
signature check by `crates/sig-oracle`; the last column is its answer, in the
words of section 7. None was run through the Agave fork's compute budget
code.

| Rule | Vector | How it is made | Solana |
|---|---|---|---|
| accept | `extra-empty-memo` | The shape of A with a memo of zero bytes. 170 bytes. `memoHash` is the hash of the empty string. | Accepts |
| accept | `extra-memo-no-accounts` | A whose Memo instruction lists no account. 563 bytes. | Accepts |
| accept | `extra-budget-after-memo` | A with a `SetComputeUnitPrice` instruction after the Memo instruction, and the ComputeBudget key after the Memo key. 608 bytes. | Accepts |
| accept | `extra-owner-third-signer` | Three signers. The owner is key 2, marked read-only, and its signature is signature 2. 758 bytes. | Accepts |
| accept | `extra-owner-key-twice-first-valid` | The owner's key is both key 0 and key 1. Signature 0 is valid and signature 1 is not. The first position counts (section 4). | Accepts. A validator drops it: signature 1 does not verify. |
| 20 | `extra-owner-key-twice-second-valid` | The same with signature 1 valid and signature 0 not | The owner's signature fails |
| accept | `extra-most-account-indexes` | The shape of A with an empty memo and the owner's index listed 794 times, the most that fits. Exactly 964 bytes. | Accepts |
| accept | `extra-most-parser-work` | One instruction of each of the four ComputeBudget kinds, and a Memo instruction with an empty memo that lists the owner's index 726 times, the most that then fits. Exactly 964 bytes. | Accepts |
| accept | `extra-most-gas` | `extra-most-parser-work` as a version 0 transaction, with 724 account indexes, and with a recent blockhash chosen so that the signature check costs the most. Exactly 964 bytes. The accepted transaction with the most gas found: section 10. | Accepts |
| 13 | `extra-account-index-0x80`, `extra-account-index-0xff` | A with byte 168, the account index, set to `80`; set to `ff` | The parser rejects |
| 17 | `extra-lookup-count-0x80` | A0 with its last byte, the lookup count, set to `80` | The parser rejects |
| 20 | `extra-small-order-r-holds-1` to `-7` | Each of the seven standard small-order strings other than the identity as `R`, with a key and an `S` for which the plain equation holds. Section 3 says how. Only condition 4 rejects. | The owner's signature fails |
| 20 | `extra-computed-point-is-minus-r` | The message of A with `R = [r]B` and `S = h * a - r`, so that the computed point is `-R`. Section 3 says how. | The owner's signature fails |

## 7. How the checker relates to Solana's own check

For tests, "Solana accepts" means both of these hold for the same bytes:

1. `SanitizedTransactionView::try_new_sanitized(bytes)` succeeds
   (`agave-transaction-view` 10.1.0). This is what the validator runs on an
   incoming packet (`perf/src/sigverify.rs`, lines 16 to 30).
2. `owner` is one of the first `num_required_signatures` keys, and
   `Signature::verify` succeeds for its signature against the message bytes
   (`solana-signature` 3.6.0). If `owner` is at several of those positions,
   the first counts, as in section 4.

**Required: whenever the checker accepts, Solana accepts.** The reverse does
not hold, and the complete list of reasons is: the rules marked "Ours" in
section 6 that concern the bytes, 1, 3 (for `0x81`), 14a, 14b, 14c, 15, 16
and 17; rule 13 in a version 0 transaction with lookups; and the two refusals
under rule 20 that section 9 lists.

Two notes on that list:

- Rule 13 is Solana's rule only while there are no lookups. With lookups,
  Solana allows an index up to the number of keys plus the number of
  looked-up accounts. The checker meets the index before it meets the lookup
  count, so it answers `BadAccountIndex` where Solana accepts. Vector
  `order-lookup-index-before-lookups`.
- Rule 19 is ours too, but it is not on the list. Solana has no notion of an
  owner. When `owner` is not a signer key there is no signature of the owner
  for Solana to verify, so by the definition above Solana does not "accept",
  and nothing has to be explained. A tool that reports Solana's answer must
  report this case apart from a signature that fails.

The definition leaves out one later step on purpose. When the validator
builds its own form of a transaction for execution, it also reads the
ComputeBudget instructions (`runtime-transaction/src/transaction_meta.rs`,
lines 162 to 168, in the Agave fork), and that step fails a repeated kind and
some malformed data. The checker never relies on that step.

Two cautions for the reference in `crates/sig-oracle/`:

- Do not use the SDK's deserializer alone to decide whether bytes parse.
  `wincode::deserialize::<VersionedTransaction>` accepted A with a trailing
  byte and accepted a transaction with zero signatures. The validator's parser
  rejected both.
- The checker verifies one signature. The validator verifies all of them. The
  reference must compare like with like: the owner's signature only.

What the runs showed, for the vectors marked `[run]`:

- **Solana accepts** (parses, and the owner's signature verifies): `a-legacy`,
  `a-v0`, `a-budget-two`, `a-budget-four`, `a-separate-payer`,
  `e-largest-shape`, `memo-contains-instruction-bytes`, `size-964`,
  `unused-keys-12` and `memo-793-bytes`. So do the vectors of the rules marked
  "Ours": `too-large-965`, `system-transfer-added`, `memo-v1-program`, every
  vector of rules 14b and 14c, `order-budget-long-and-duplicate`, `two-memos`,
  `two-memos-two-key-indexes`, `no-memo`, `no-instructions`, `v0-one-lookup`,
  `order-lookup-index-before-lookups`, `order-no-memo-before-lookups` and
  `refused-key-1` to `-14`.
- **What the fork's compute budget code says** for the vectors of rules 14b
  and 14c, all of which parse. It fails the five `-twice` vectors and
  `order-budget-long-and-duplicate` with `DuplicateInstruction`. It fails
  `budget-empty-data`, `budget-kind-0`, `budget-kind-5`, the four `-short`
  vectors and `budget-price-5-bytes` with `InvalidInstructionData`. It passes
  `budget-with-account`, the four `-long` vectors and
  `budget-data-contains-memo`. It passes every vector the checker accepts.
- **`other-signature-bad`** parses and the owner's signature verifies. The
  fee payer's does not, so a validator drops the transaction.
- **`owner-not-a-signer`** parses and every signature in it verifies. The
  owner's key is not among the signer keys. **`owner-absent`** parses too,
  and the key it is checked with is not in it at all.
- **Parses, and the owner's signature fails:** every rule 20 vector marked
  `[run]`, except `refused-key-1` to `-14`, which Solana accepts.
- **Rejected by the validator's parser:** every other `[run]` vector. That
  includes every order vector but three, which Solana accepts:
  `order-budget-long-and-duplicate`, `order-lookup-index-before-lookups` and
  `order-no-memo-before-lookups`.

A reference checker written from this note alone gave the expected result
for every `[run]` vector, and never accepted bytes that Solana rejects. It
was run again on 2026-12-08 with rule 14 as it now stands and with the two
refusals of section 9.

Later on 2026-12-08 the vectors were built again as committed bytes, in
`vectors/signed-tx.json` on branch `feat/sig-checker`, and every one was run:
through Solana's parser and signature check by `crates/sig-oracle`, through
two more checkers written from this note, in JavaScript and in Rust, and
through the contract. All four gave the result this note states, for the 124
vectors named here at that time. That run added the thirteen order vectors
from `order-too-large-first` on, and it is the first run of `owner-absent`
and of `small-order-r-other-1` to `-7`. The ComputeBudget code of the Agave
fork was not run again.

The twenty `extra-` vectors were added to the same file after that. All 144
were run on 2026-12-08 through `crates/sig-oracle`, through its rules written
in Rust and through the contract: 0 results differ from this note. The
checker accepts 19 of the 144 and Solana accepts every one of those. The
checker rejects 44 that Solana accepts, each under a rule of the list above.

The order of checks was tested a second time on the same day, apart from the
vectors: 12,054 transactions, each with one or two faults put into one of
four valid shapes, with at least one transaction for every pair of the 22
rules. A checker written from this section alone and the contract gave the
same answer for every one. Those transactions are not in the repository.

## 8. What the checker returns, and what it does not check

On success it returns:

- `memoHash = keccak256(memo)`, where `memo` is the data of the one Memo
  instruction. The account compares it with the approval id it built.
- `txHash = keccak256(signedTx)`, over every byte of the input. The account
  passes it, with `signedTx.length`, to the publication verifier.

It returns nothing else and emits no event. It reads no storage. The same
input always gives the same result.

It deliberately does not check:

- **That the transaction was sent, included, executed or finalized.** A
  correctly signed transaction that never reached Solana passes. Proving
  inclusion in a finalized block is the publication verifier's job.
- **That the transaction would succeed on Solana.** The Memo program fails a
  transaction if an account it lists did not sign, and a transaction with an
  old blockhash is dropped. The checker sees neither.
- **The recent blockhash.** Any 32 bytes pass.
- **The other signatures.** Only the owner's is verified. A transaction with a
  bad signature from another signer passes the checker and can never be in a
  block.
- **Repeated account keys.** Solana rejects them later, when it locks
  accounts (`agave-transaction-view-10.1.0/src/sanitize.rs`, lines 130 to
  132).
- **What the memo says, or how long it is.** It may be any bytes, of any
  length that fits in 964 bytes. It need not be text or an approval. The
  account decides by comparing hashes.
- **Which accounts the Memo instruction lists**, how many, and whether the
  owner is one of them. An index may be listed many times. The owner's
  signature covers the whole message, memo included.
- **Account keys that no instruction uses.** Any number that fits may be
  present.
- **The numbers in a ComputeBudget instruction.** Rule 14 fixes the form of
  these instructions and allows one of each kind. It does not read the
  values. A compute unit price sets the Solana fee the fee payer pays, and
  the checker puts no limit on it.
- **Who pays the Solana fee**, and whether the owner's key is marked
  read-only.
- **Which Solana network.** The bytes do not name one. The approval's `source`
  field and the publication verifier do that.

Three consequences:

- A long memo, a long account list or unused keys can fill a transaction up
  to the 964-byte limit. That raises the cost of rule 20. Section 10 has the
  numbers.
- `txHash` does not identify an approval. The owner can sign the same memo in
  two transactions. And anyone can change another signer's signature bytes,
  which changes `txHash` and leaves the owner's signature valid. Use
  `memoHash`, the approval id, to name an approval.
- Under the defaults of [approval.md](approval.md), `cancel` and
  `set-verifier` rest on this check alone. For those two types a signed
  transaction is enough, whether or not it was ever sent.

## 9. The ed25519 implementation

Section 3 is the rule. This section names the code that carries it out, the
compiler settings it is built with, and the two places where that code is
stricter than the rule.

The choices below were made by the owner on 2026-12-08, after the ed25519 gas
experiment. The experiment is on branch `spike/ed25519-gas`. Its report is
`docs/results/2026-12-08-ed25519-gas.md`, its code is in
`contracts/evm/spikes/ed25519/` and its vectors are in `vectors/ed25519/`.
The branch is not merged. Its report and its vectors are meant to reach
`main` in a pull request of their own. They are not there yet.

### The invariant

**The checker never accepts a signature that Solana's `Signature::verify`
rejects.** `Signature::verify` means the function of `solana-signature`
3.6.0, which section 3 describes. No library choice, compiler setting or gas
saving may weaken this.

The other direction is allowed in listed cases only. Every signature that
Solana accepts and the checker refuses must fall under "Known differences"
below. Each case there is pinned by a test, so a change of library or wrapper
that moves the set fails a test.

### Library

Decision S5 of [README.md](README.md), the library half.

| Part | Taken from | Commit |
|---|---|---|
| Curve arithmetic: the multiplication `[u]B + [v]Q` and the change between the two forms of the curve the library uses | SmoothCryptoLib, `get-smooth/crypto-lib`, as it was before its rewrite of November 2026 | `d714e9824e2e2e44be3c8fd498e0de651ddc9425`, of 2024-12-14 |
| SHA-512 | The same library, version 0.2.1 | `5d261bd33446a6eb974f4478e36ff7dacf924120`, of 2026-11-17 |
| Everything else in the rule of section 3 | Our own strict wrapper | In the experiment: `Ed25519Strict.sol`, `SclPreOptStrictVerifier.sol` and `SclHybridStrictVerifier.sol`. In the checker: `contracts/evm/src/sig/Ed25519.sol` on branch `feat/sig-checker`. |

The library is under the MIT licence. Its repository has no release tags, so
both parts are pinned by commit.

Why this mix:

- The curve engine of version 0.2.1 was published on 2026-11-17, three weeks
  before this decision. No audit covers it. The experiment found a defect in
  its multiplication. The defect is being reported to the library's
  maintainers, and this note does not describe it before they have been
  told. The project does not use that engine. The older multiplication does
  not have that defect.
- The older curve code dates from the library's 2024 review by Veridise,
  which covered its ed25519 verification. That the pinned commit is exactly
  the reviewed code could not be shown: the commits the review report names
  are not in the repository's public history. The statement rests on dates
  and on the history of the files. The experiment's report has the details.
- SHA-512 is taken from version 0.2.1 because it is the larger part of the
  saving and the part that is easy to check. It has one right answer for
  every input, so it can be compared with a reference implementation on as
  many inputs as wanted. It is not audited either, and the experiment did not
  read its assembly. The checker's tests must compare it with a reference for
  every input length the checker can reach: the 64 bytes of `R` and `A` plus
  a message of up to 899 bytes.
- The cost of the choice. For the typical version 2 memo the mix measured
  425,864 gas. Version 0.2.1 as a whole measured 380,021, which is 45,843
  less. The older code with its own SHA-512 measured 1,601,166.

What the wrapper must do, whatever the library offers:

1. Never call the library's own entry point, `Verify_LE`. It takes the
   key's curve coordinates from the caller, and it does not apply the rule
   of section 3.
2. Compute the key's point on the chain from the 32 `owner` bytes. This is
   requirement 4 of section 3.
3. Reject, before the library's curve code is called: an `owner` or an `R`
   whose `y` is written as `p` or more; an `owner` or an `R` of small order;
   an `S` of `L` or more; and the fourteen keys listed below.
4. Compute `[S]B - [h]A` by negating the point `A`, not the scalar `h`.
   Solana accepts keys whose order is not `L`, and for such a key the two
   are not the same point.
5. Treat a result that is the point at infinity as a reject. The identity is
   of small order, so it is never a valid `R`.
6. Leave the free memory pointer as it found it, and every byte below it.
   The older multiplication ends by setting the pointer to a fixed value,
   and it writes six words at a fixed address, `0x880`, whatever the caller
   holds there.

The wrapper of the experiment is where the checker's code starts, not the
checker. It returns a boolean where the checker reverts with `BadSignature`,
and nobody outside the project has reviewed it.

The checker's own copy is `Ed25519.sol`, named in the table above. By the
report of the experiment it makes the same checks in the same order, and it
differs in one thing: the experiment's wrapper restored the pointer only,
and the checker's copy also saves and restores the six words. That costs 88
gas for each check. Its list of refused keys is the list below, key for key.
The two files were not compared line by line for this note. Nobody outside
the project has reviewed the copy either.

### Compiler settings

Decision C1 of [README.md](README.md). The checker and the ed25519 code it
uses are compiled with:

| Setting | Value | Same as the rest of the project |
|---|---|---|
| `solc` | `0.8.28`, exact | Yes |
| `evm_version` | `prague` | Yes |
| `optimizer` | on, 200 runs | Yes |
| `via_ir` | `false` | **No.** The rest uses `true`. |
| `bytecode_hash` | `none` | Yes (decision C2) |
| `cbor_metadata` | `false` | Yes (decision C2) |

With `via_ir = true` the chosen curve code does not compile. solc 0.8.28
stops with "too deep in the stack by 36 slots" in
`src/elliptic/SCL_mulmuladdX_fullgenW.sol`. No candidate library of the
experiment could be used with `via_ir = true`.

The checker's bytecode depends on these settings, and the checker's address is
part of every account address. So this table decides addresses, like the
rules of section 6.

These are the settings the figures of section 10 were measured with. With
1,000,000 optimizer runs the typical check measured 410,947 gas, 14,917 less.
The decision keeps 200.

Done on branch `feat/sig-checker`, not on `main` yet:
`contracts/evm/foundry.toml` there builds everything under
`contracts/evm/src/sig/` and the two library copies with `via_ir = false`,
through forge's `compilation_restrictions`, and the rest with `true`. A file
of the other side that imports from `src/sig/` stops the build.
`test/CompilerSettings.t.sol` reads the build output and fails if either side
was built the other way. Built with these settings the checker is 10,735
bytes of runtime code.

### Known differences from Solana

There are two. Both are on the strict side: the checker refuses and Solana
accepts. Both concern the `owner` key only, and both give `BadSignature`.

**1. An `owner` whose `y` is written as `p` or more.** `Signature::verify`
3.6.0 reduces such a `y` and goes on (section 3). The checker refuses the
key. These encodings stand for `y` from 0 to 18. Nobody is known to hold a
secret for a point with such a `y`, so no valid signature is lost.

For the same reason no vector can show this difference: it would take a
valid signature by such a key. The pin is a test of the key decoding alone,
which must refuse the encoding. The experiment's vector `key-y-not-reduced`
has the key `f0ff...ff7f`, which is `y = p + 3`.

This refusal is not optional. See "A pending change to Solana's rule" below.

**2. Fourteen keys.** The chosen curve code does not handle these fourteen
keys correctly, so the wrapper refuses them before that code is called.
Solana accepts a valid signature by each of them.

```
5866666666666666666666666666666666666666666666666666666666666666
58666666666666666666666666666666666666666666666666666666666666e6
c9a3f86aae465f0e56513864510f3997561fa2c9e85ea21dc2292309f3cd6022
d4b4f5784868c3020403246717ec169ff79e26608ea126a1ab69ee77d1b16712
ac1999070321b2c6309cc8e31aa89a8b3baa75b5f8febf47855555a3e744bcf0
ac1999070321b2c6309cc8e31aa89a8b3baa75b5f8febf47855555a3e744bc70
cb4269bd5ec3fbfb90bd3d1a992a667eb6976a8b72c0006df95ffd03a12cdfb5
a57766449a934461866051263c8785663857640e5a32d702f21e085bc31a0283
a57766449a934461866051263c8785663857640e5a32d702f21e085bc31a0203
1647882d2be18721a0953ecee003dc765fbd1b0bf0a5370ba29a1599c952cf56
9599999999999999999999999999999999999999999999999999999999999999
41e666f8fcde4d39cf63371ce5576574c4558a4a070140b87aaaaa5c18bb430f
41e666f8fcde4d39cf63371ce5576574c4558a4a070140b87aaaaa5c18bb438f
22bd9642a13c04046f42c2e566d59981496895748d3fff9206a002fc5ed3204a
```

The secret scalar of each of these keys is public. The first is the base
point itself, whose secret scalar is 1. Anyone can sign for such a key, so no
owner can hold one safely, and refusing them takes nothing from a real owner.
The chance that a key made the ordinary way is one of the fourteen is
negligible.

The list is part of the checker's rule. Every implementation and the Rust
reference must refuse exactly these fourteen. The vectors `refused-key-1` to
`-14` of section 6 pin the answer: fourteen valid signed transactions that
Solana accepts and the checker must answer with `BadSignature`. In the
experiment the tests `test_knownScalarKeys` and
`test_validSignaturesTheWrapperRejects` pin the same keys on the wrapper, and
its generator checks the list. The fourteen keys were also computed again,
independently, when the vectors were built for this note. They agree.

Those fourteen vectors do not show that the refusal is in the code. Tried on
2026-12-08: with the refusal taken out of the checker's code, all 144 vectors
still give their expected result, because the curve code does not verify
these fourteen signatures either. What fails then is on branch
`feat/sig-checker`: the tests of `Ed25519.sol` in
`contracts/evm/test/sig/Ed25519.t.sol`, which compare the refused list with
the list the vector script derives, and one recorded signature in
`vectors/ed25519/edge-cases.json`, by one of the fourteen keys.

The same holds for the first difference, for the refusal of the identity as
the computed point, and for condition 1 of section 3. No signed transaction
among the 144 isolates one of them, and tests of the ed25519 code alone pin
them.

**What is known about the other direction.** No input is known that the
chosen wrapper accepts and Solana rejects. The evidence is the experiment's
175 expected results, all checked against `solana-signature` 3.6.0, its three
fuzz tests, and a one-off run of 1,776 more signatures on the wrapper that
shares this curve code. That is testing. It is not a proof, and it is not a
review. The outside review of section 11 is still wanted.

### A pending change to Solana's rule: SIMD-0376

Solana's rule is set to change. Two sources describe the change, and they do
not say the same thing.

- The source of `solana-signature` 3.6.0 says `Signature::verify` "will
  switch to the zebra (ZIP-215) path as part of the SIMD-0376 cleanup"
  (`src/lib.rs`, lines 119 to 120; also lines 87 to 88). The ZIP-215 rule
  multiplies the equation by 8 and accepts small-order points and encodings
  that are not in standard form. It is what `verify_non_strict` does today.
- The proposal itself, SIMD-0376 "Relaxing Transaction Signature
  Verification", does not adopt ZIP-215 as it is. Its rule: `A` and `R` must
  be in standard form, `S` must be less than `L`, `A` and `R` must be on the
  curve and not of small order, and the equation is checked multiplied by 8:
  `[8][S]B = [8]R + [8][h]A`. It was read on 2026-12-08 in
  `solana-foundation/solana-improvement-documents`, file
  `proposals/0376-verify-strict.md`, at commit `4b643ca`, with status
  "Review".

Which of the two ships, and when, is not known. The Agave fork read for this
note does not mention the proposal.

What it means for this checker:

1. **The invariant holds under both.** The checker accepts only if the six
   conditions of section 3 hold and the `owner` is written with `y` below
   `p`. Then `A` and `R` are in standard form and not of small order, `S` is
   less than `L`, and the plain equation holds. (The one other form that is
   not standard, a set sign bit where `x` is zero, is a small-order point.)
   Multiplying the equation by 8 gives the new equation. So every signature
   the checker accepts passes the proposal's rule, and ZIP-215 accepts more
   than that. The proposal gives the same argument in its section on
   backwards compatibility.
2. **The first known difference becomes necessary.** The proposal rejects an
   `A` that is not in standard form. `Signature::verify` 3.6.0 accepts one. A
   checker that followed today's Solana exactly on this point would then
   accept a key that Solana rejects. No signature by such a key is known, so
   this is a matter of the rule and not of a known attack. This checker
   refuses those keys already, so nothing has to change. The refusal must
   stay, whatever library is used.
3. **The list of what the checker refuses and Solana accepts grows.** After
   the change Solana accepts a signature whose `A` or `R` has a small-order
   part, where only the equation multiplied by 8 holds. The checker rejects
   it with `BadSignature`. The proposal gives three such signatures. They
   were run through `solana-signature` 3.6.0 for this note: `verify` rejects
   all three and `verify_non_strict` accepts all three. A wallet that signs
   the way RFC 8032 says never makes such a signature, so nothing changes
   for users. An approval signed that way would be valid on Solana and
   refused here. The owner signs again.
4. **The checker does not follow the change.** It cannot: its rules are
   fixed at deployment. It does not need to.
5. **Tests must name the rule they compare with.** `Signature::verify` of a
   later crate version may be the new rule. The reference in
   `crates/sig-oracle/` must pin `solana-signature` at 3.6.0. Against a newer
   Solana only one direction can be tested: whenever the checker accepts,
   Solana accepts.

## 10. Cost

### What was measured

One number per check: the gas used inside one call of the experiment's
wrapper for the chosen library, `SclHybridStrictVerifier.verify(publicKey, r,
s, message)`, from its first opcode to its return. `message` is the signed
bytes of section 1.

- Measured on forge 1.10.0's local EVM. **Not on a real chain.**
- Compiled with the settings of section 9: solc 0.8.28, EVM `prague`,
  optimizer on with 200 runs, `via_ir = false`, no metadata.
- The values are in
  `contracts/evm/spikes/ed25519/snapshots/scl-hybrid-legacy-200.json` on the
  experiment's branch. Every gas figure below is from that file or is
  arithmetic on it. The byte counts are from the experiment's vectors.

What the figures leave out: rules 1 to 19 (reading the transaction), the two
`keccak256` hashes, the call into the checker (2,600 gas for the first touch
of its address), the calldata, the 21,000 gas of a transaction, everything
else `submit` does, and on a rollup the fee for posting the data. The wrapper
is experiment code.

The checker's own ed25519 code was measured when it existed. It costs exactly
88 gas more than the experiment's wrapper for every one of the 62 inputs both
were measured on: the cost of the memory guard of section 9. So the typical
version 2 memo is 425,952 there, not 425,864. The two tables below keep the
experiment's figures, because the decisions of 2026-12-08 were made on them.
The checker's figures are in `contracts/evm/snapshots/ed25519.json` on branch
`feat/sig-checker`.

### By SHA-512 block count

The ed25519 check hashes `R`, `A` and the message, so 64 + n bytes for a
message of n bytes. SHA-512 works in 128-byte blocks and adds at least 17
bytes of padding. The number of blocks is `ceil((64 + n + 17) / 128)`.

Four valid signatures were measured at each block count, all by one key, over
the longest message that fits that count.

| Blocks | Message bytes measured | Lowest | Highest | Fitted line |
|---:|---:|---:|---:|---:|
| 1 | 47 | 253,808 | 257,438 | 255,578 |
| 2 | 175 | 297,769 | 298,979 | 297,823 |
| 3 | 303 | 339,310 | 341,125 | 340,068 |
| 4 | 431 | 380,086 | 382,667 | 382,313 |
| 5 | 559 | 422,999 | 425,419 | 424,558 |
| 6 | 687 | 465,146 | 468,171 | 466,803 |
| 7 | 815 | 506,689 | 510,924 | 509,048 |
| 8 | 943 | 550,652 | 552,467 | 551,293 |

The fitted line is the least-squares line through those 32 measurements:
**213,333 + 42,245 x blocks**. No measurement is further than 2,359 gas from
it. The 213,333 is the curve arithmetic, the key decoding and the call
overhead. The 42,245 is one more block: the hash function alone measured
44,713 gas for its first block and 42,122 to 42,124 for each further one.

These are four signatures at each size, taken as they come. They are not the
most a check of that size can cost: see "The whole `check`" below.

The 8-block row was measured on messages of 943 bytes. The longest message
the checker accepts is 899 bytes, which is also 8 blocks.

The cost also moves a little with the key and with the two scalars of the
signature. Sixteen keys, each signing one 5-block message, measured from
422,253 to 426,580 gas, a spread of 4,327.

### By transaction

Seven signed Solana transactions that the experiment built. They are
synthetic: a script made and signed them, with a key derived from a public
label. No wallet was involved.

| Transaction | What | Memo bytes | Signed bytes | Message bytes | Blocks | Gas, Prague | Gas, Osaka |
|---|---|---:|---:|---:|---:|---:|---:|
| `v1-memo-legacy` | Version 1 memo of the prototype, legacy | 284 | 455 | 390 | 4 | 379,562 | 395,790 |
| `v2-memo-legacy` | Typical version 2 memo, legacy | 393 | 564 | 499 | 5 | 425,864 | 442,092 |
| `v2-memo-legacy-budget` | The same with `SetComputeUnitLimit` and `SetComputeUnitPrice` | 393 | 616 | 551 | 5 | 424,209 | 440,437 |
| `v2-largest-memo-legacy` | Largest version 2 memo, legacy | 564 | 735 | 670 | 6 | 466,881 | 483,109 |
| `v2-largest-memo-v0-worst-shape` | Largest memo, version 0, separate fee payer, four ComputeBudget instructions | 564 | 902 | 773 | 7 | 508,424 | 524,652 |
| `hash-only-memo-legacy` | Hash-only stand-in with a readable prefix, legacy | 86 | 256 | 191 | 3 | 337,780 | 354,008 |
| `hash-only-short-memo-legacy` | Hash-only stand-in, shortest, legacy | 70 | 240 | 175 | 2 | 296,559 | 312,787 |

The last two rows are what decision A1 was weighed against. The readable
version 2 memo costs 425,864 - 337,780 = 88,084 gas more than the first and
425,864 - 296,559 = 129,305 more than the second. No hash-only format is
defined anywhere; the two memos are stand-ins.

### The whole `check`

Measured on 2026-12-08, once the checker existed. The code is on branch
`feat/sig-checker`, the figures are in
`contracts/evm/snapshots/sig-checker.json` there, and
`docs/results/2026-12-08-sig-checker-gas.md` has the method and every row.

One number per transaction: the gas used inside one call of
`SolanaSigChecker.check`, from its first opcode to its return. Rules 1 to 20
and the two hashes are in it. The EVM and the compiler settings are those
above. It still leaves out the call into the checker, the calldata, the
21,000 gas of a transaction and everything else `submit` does.

| Transaction | Signed bytes | Blocks | `check`, Prague | Of which rules 1 to 19 and the two hashes | `check`, Osaka |
|---|---:|---:|---:|---:|---:|
| `v1-memo-legacy` | 455 | 4 | 388,824 | 8,763 | 405,052 |
| `v2-memo-legacy` | 564 | 5 | 435,189 | 8,835 | 451,417 |
| `v2-memo-legacy-budget` | 616 | 5 | 439,328 | 14,635 | 455,556 |
| `v2-largest-memo-legacy` | 735 | 6 | 476,296 | 8,941 | 492,524 |
| `v2-largest-memo-v0-worst-shape` | 902 | 7 | 530,503 | 21,623 | 546,731 |
| `hash-only-memo-legacy` | 256 | 3 | 346,622 | 8,322 | 362,850 |
| `hash-only-short-memo-legacy` | 240 | 2 | 305,401 | 8,322 | 321,629 |
| `extra-most-parser-work`, the transaction with the most work for the parser | 964 | 8 | 584,344 | 33,836 | 600,572 |
| `extra-most-gas`, the most expensive accepted transaction found | 964 | 8 | 590,124 | 34,171 | 606,352 |

The fifth column was measured as a call of its own, on a test contract that
runs the same code without rule 20. The whole check is that figure, plus the
signature check of the checker's own code, plus 361 to 432 gas. Why the whole
is more than its two parts by that much was not looked into.

Reading the transaction costs about 8,800 gas with one Memo instruction and
about 2,900 more for each ComputeBudget instruction. A list of account
indexes costs about 600 gas for every 32 indexes. The memo's length hardly
matters here: it is hashed once with `keccak256`.

The last two rows are transactions built to cost as much as the rules
allow. Three things set the cost.

- The message length. 899 bytes, 8 SHA-512 blocks, for any one-signer
  transaction of 964 bytes.
- The work for the parser. `extra-most-parser-work` has one instruction of
  each of the four ComputeBudget kinds, and a Memo instruction with an empty
  memo that lists 726 account indexes. As a version 0 transaction it costs
  the parser 335 gas more and has room for 724 indexes.
- The two numbers of the signature. The chosen curve code multiplies with
  `S` and `h` two bits of each at a time, at 126 places, and skips one
  addition wherever all four bits are zero. With a recent blockhash taken as
  it comes, about 8 places are skipped. An owner can search for a blockhash
  where none is. The search is free and takes about a second.

`extra-most-gas` has all three: version 0, 724 indexes, and a recent
blockhash with no place skipped. Its signature check measured 555,592 gas on
the checker's own code, where the four 8-block messages of the table by block
count reached 552,555. **Allow about 591,000 gas on Prague and 607,000 on
Osaka for the most expensive transaction the checker accepts.** A gas ceiling
must come from this figure, not from the signature check alone, and not from
a transaction whose blockhash was taken as it came. The owner set the
ceiling at 620,000 gas on 2026-12-09 (decision S5 in [README.md](README.md)).

The first version of this section said 587,000 and 603,000, from
`extra-most-parser-work` alone. The review of the code found the third point
and the costlier transaction. Its report,
`docs/results/2026-12-08-sig-checker-gas.md` on branch `feat/sig-checker`,
has what it measured outside the repository: eight more keys with no place
skipped, from 589,891 to 590,124 gas, and 400 transactions with blockhashes
taken as they came, of which 38 cost more than 587,000.

591,000 is not a proven maximum. The parser shape was found by reasoning
about what costs gas, and the blockhash by a search under one key. One case
is left out because nobody can make it: an `S` or an `h` of 2^252 or more
adds one more place.

### Prague and Osaka

The Osaka column is the same bytecode run with the EVM set to `osaka`. Osaka
prices the modexp precompile higher (EIP-7883), and the check calls it
several times. The difference is 16,228 gas for every one of the seven
transactions, and for every whole check of the table above.

Whether Base and BNB Smart Chain charge the Prague or the Osaka price today
was not confirmed. Budget for the higher one.

### The largest message the checker can be asked to hash

By the block formula, a message of up to 815 bytes needs at most 7 blocks. A
message of 816 to 943 bytes needs 8.

Rule 1 allows 964 bytes. Rule 4 demands at least one signature, and the
signature count with one signature is 65 bytes that are not part of the
message. So the largest message the checker can accept is 964 - 65 = **899
bytes, 8 blocks**. Nothing else bounds it. With two signatures the largest
message is 964 - 129 = 835 bytes, still 8 blocks. With three it is 771 bytes,
7 blocks.

Every way to make a message longer, and whether the rules stop it:

| Route | Stopped? | Numbers |
|---|---|---|
| Data of ComputeBudget instructions | **Yes, by rule 14.** | At most four instructions of fixed length: 68 bytes with the program key. Before rule 14b a single such instruction could carry any amount of data. |
| A long memo | No | The checker does not read the memo. In the shape of example A, a memo of 793 bytes gives a transaction of 964 bytes. Vector `memo-793-bytes`. The account then refuses it, because no approval memo is longer than 564 bytes, but the check has been paid for. |
| The account list of the Memo instruction | No | One byte for each index, any number, repeats allowed. Example A with the owner's index listed 400 times is 964 bytes. Vector `size-964`. 317 indexes are enough to reach 8 blocks around example A, and 146 around the largest memo. |
| Account keys that no instruction uses | No | 32 bytes each. Ten more keys around example A give a message of 819 bytes, 8 blocks, and twelve fit. Vector `unused-keys-12`, 948 bytes. Around the largest memo five more keys give 830 bytes, and seven fit. |
| More signers | Not alone | Each further signer puts 32 bytes in the message and 64 outside it, or 33 if the Memo instruction lists it. The largest memo with three signers is 929 bytes with a message of 736 bytes, 7 blocks. A fourth does not fit. |
| Version 0 | No route | It adds two bytes: the version byte and the lookup count, which rule 17 holds at zero. |
| Lengths written in a longer form | No route | Rule 11. |
| Header and recent blockhash | No route | Fixed size. |

So the worst case is unchanged in size: **a message of 899 bytes, 8 SHA-512
blocks, measured at 550,652 to 552,467 gas for signatures taken as they come,
and 16,228 more at the Osaka price.** With a recent blockhash chosen to cost
the most, the signature check of such a message measured 555,592 gas on the
checker's own code: "The whole `check`" above. Rule 14 closed one of the four
routes to it. Three remain, and two of them work around a real approval: the
`size-964` and `unused-keys-12` vectors carry the memo of example A, so their
`memoHash` is a valid approval id.

Without those three routes, no transaction around a version 2 memo needs more
than 7 blocks. The longest message is then the 773 bytes of the 902-byte
shape in the table above.

Who can do this: only the owner, because the owner's signature covers the
whole message. Who pays: whoever calls `submit`. A relayer must simulate
before it sends.

Whether Solana would execute a transaction filled in one of these ways was
not checked. The checker does not ask (section 8).

If rule 1 becomes 900 bytes (decision S4), the largest message is 835 bytes.
That is still 8 blocks.

### A rule that would close it: proposed, not adopted

One rule would hold every transaction to 7 blocks, whatever the route:

> Reject if the message is longer than 815 bytes, that is, if
> `signedTx.length - 1 - 64n > 815`.

It leaves 42 bytes above the largest shape the page builds (773). It would
sit right after rule 4, where `n` is known, and it needs a new error. The
alternative is one rule for each open route: a limit on the memo length, a
limit on the account list, and a rule that every key is used. That is three
rules and more to get wrong.

The owner decided on 2026-12-09 not to adopt it (decision S7 in
[README.md](README.md)). It would save about 42,245 gas only on transactions
padded on purpose, and it would add a reject rule and an error to an
immutable contract. The 8-block case is measured and inside the ceiling of
decision S5.

## 11. Open points

**Other instructions (rule 14). Decided, and still subject to a real wallet
capture.** The owner decided rule 14 on 2026-12-08: besides the one Memo
instruction, only ComputeBudget instructions, at most one of each of the four
kinds, each in its exact form. The reason not to allow anything else: the
owner's one signature would then also approve whatever else the transaction
does on Solana, and a wallet prompt for a transfer may not show the memo at
all. What is still missing: no transaction signed by a real wallet has been
recorded, so it is not known what Phantom or another wallet adds before
signing. Only the owner can make that capture. If a wallet adds an
instruction that rule 14 rejects, or a ComputeBudget instruction in a form
that rule 14b rejects, the rule must widen before it freezes, or that wallet
cannot be used. This is decision S1 in [README.md](README.md).

**Address table lookups (rule 17). Pending the same capture.** The default
rejects any lookup. Under rule 14 a lookup has no use, because neither
allowed program reads accounts from a table. If rule 14 widens, this rule is
decided with it.

**Transaction V1 (rule 3).** Rejected. Solana's SDK and the validator's parser
already read it (`solana-message-6.0.0/src/versions/v1/`). If wallets move to
it, approvals stop working until a new checker ships, and a new checker means
new account addresses. Whether to parse it now is an owner decision.

**The gas ceiling (S5). Decided for `check`.** 620,000 gas for one call,
decided by the owner on 2026-12-09. The most expensive accepted transaction
found costs 590,124 gas on Prague and 606,352 at the Osaka price (section 10).
That is the highest found, not a proven maximum; if a costlier one is found,
the ceiling is raised and the checker does not change. Still not measured: the
rest of `submit`, gas on a real chain, and the data fee on a rollup.

**A limit on the message length (S7). Not adopted.** Section 10.

**An outside review of the ed25519 code. An open risk. Not budgeted.** The
wrapper is our own code and has had no review from outside the project. The
SHA-512 it uses is not audited. That the pinned curve code is the code the
2024 review covered could not be shown commit by commit. Testing found
defects in this library that its audits and its own tests had not, which
says more may be there. A review before the frozen deployment is
recommended. Nobody has decided to pay for one.

**The report to the library's maintainers. Pending.** The defect found in
the multiplication of version 0.2.1 is being reported to them privately.
Until they have been told, nothing in this repository describes how it
works. This note says only that a defect was found and that the project does
not use that engine.

**SIMD-0376.** Which rule Solana moves to, and when, is not known. Section 9
shows that the checker is safe under both descriptions. Read the proposal
again before this note freezes.

**The 964-byte limit (rule 1).** It assumes a data shred carries 963 bytes. A
resigned data shred carries 899. `publication-proof.md` must confirm the
number before this note freezes.

## 12. Sources read

All paths are on the build machine. The registry crates are under
`~/.cargo/registry/src/index.crates.io-*/`. The Agave fork is the checkout
used for the local Alpenglow node, commit `91ed2dc`; its `Cargo.toml` pins the
crate versions below (lines 222, 380, 396, 407, 445, 455, 486, 498, 500, 530
and 551).

| Crate or tree | Version | Read for |
|---|---|---|
| `solana-transaction` | 6.0.0 | Transaction layout, signature count rule, the SDK's verify loop (`src/lib.rs`, lines 157 to 171) |
| `solana-message` | 6.0.0 | Header, legacy and version 0 messages, instructions, lookups, sanitize rules |
| `solana-signature` | 3.6.0 | `Signature::verify` and what it calls |
| `solana-ed25519` | 0.2.4 | `verify_dalek`, point decoding, the small-order test, the scalar range test |
| `solana-short-vec` | 3.3.0 | The compact-u16 rule |
| `solana-packet` | 4.5.0 | The 1232-byte packet limit |
| `agave-transaction-view` | 10.1.0 | The parser and sanitize rules the validator runs |
| `spl-memo-interface` | 2.1.0 | Memo program ids |
| `solana-sdk-ids` | 3.1.0 | ComputeBudget program id |
| `solana-compute-budget-interface` | 3.1.0 | The four ComputeBudget kinds, their first data byte and their data length |
| `solana-borsh` | 3.0.2 | How the ComputeBudget data is decoded: bytes after the number are ignored |
| Agave fork | commit `91ed2dc` | `perf/src/sigverify.rs`, `entry/src/entry.rs`, `shred/wire-format/src/constants.rs`, `compute-budget-instruction/src/compute_budget_instruction_details.rs`, `runtime-transaction/src/transaction_meta.rs` |

Read from the network on 2026-12-08, not from the build machine:

| Source | Version | Read for |
|---|---|---|
| `solana-foundation/solana-improvement-documents`, `proposals/0376-verify-strict.md` | commit `4b643ca` | The rule SIMD-0376 proposes, its status and its vectors |

From the ed25519 gas experiment, branch `spike/ed25519-gas` at commit
`cb100f9`:

| File | Read for |
|---|---|
| `docs/results/2026-12-08-ed25519-gas.md` | The library comparison, the compiler failures, the known differences, the evidence |
| `contracts/evm/spikes/ed25519/snapshots/scl-hybrid-legacy-200.json` | Every gas figure of section 10 for the chosen library |
| `contracts/evm/spikes/ed25519/snapshots/scl-legacy-200.json`, `scl-pre-opt-legacy-200.json`, `scl-hybrid-legacy-1m.json` | The three comparison figures of section 9 |
| `contracts/evm/spikes/ed25519/src/` | What the wrapper checks, and the list of fourteen keys |

From the checker's branch, `feat/sig-checker`, as it stood on 2026-12-08:

| File | Read for |
|---|---|
| `contracts/evm/snapshots/sig-checker.json` | Every gas figure of the whole `check` in section 10, and the 555,592 of the signature check of `extra-most-gas` |
| `contracts/evm/snapshots/ed25519.json` | The signature check of the checker's own code: the 88 gas and the 552,555 |
| `vectors/signed-tx.json` | The 144 vectors of section 6, by name, rule and expected result |
| `docs/results/2026-12-08-sig-checker-gas.md` | What the review of the code measured outside the repository |

How rule 14 and the new vectors were checked on 2026-12-08: each vector was
built by a script, then given to `SanitizedTransactionView::try_new_sanitized`
(`agave-transaction-view` 10.1.0), to `Signature::verify` (`solana-signature`
3.6.0, which uses `solana-ed25519` 0.2.4) and to
`process_compute_budget_instructions` of the Agave fork, built from its
source. The tools are not in the repository.
