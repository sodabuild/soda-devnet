# Signature checker

Status: **Draft**. Not frozen. The open decisions are listed in
[README.md](README.md). Section 9 marks the rules that are pending.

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

Every Solana rule below was read from source on this machine. Section 10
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
2. Accept every signature the rule accepts. The checker implements the six
   conditions, with `A = owner` and `M = signedTx[m .. end]`.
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

All sixteen were built and run in review. `Signature::verify` rejects every
one. `Signature::verify_non_strict` accepts every one. So for each of the
fourteen keys, a checker without condition 2 accepts a signature that anyone
can make.

One place where the checker may be stricter than Solana: an `owner` whose `y`
is written as `p` or more. Solana does not reject such a key for its form.
Those encodings stand for `y` from 0 to 18 only. No private key is known for
a point with such a `y`, so there is no valid signature to lose. If the
implementation rejects these keys, list that as a known difference in the
test report.

A pending Solana change, SIMD-0376, would move transaction checks to the
ZIP-215 rule. The source marks this (`solana-signature-3.6.0/src/lib.rs`,
lines 87 to 88 and 119 to 120). The checker keeps the strict rule. Signatures
from an honest wallet pass both rules, so nothing breaks for users. The
checker would then reject some odd signatures that Solana accepts, which is
the safe direction.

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

Three more rules fix the order where the table alone does not. Without them
two correct implementations can return different errors for the same bytes.

- Where two rules fall at the same point, the rule with the lower number is
  checked first.
- A list is checked for length before any of its bytes are looked at. If the
  signatures, the keys, an instruction's account indexes or its data would
  run past the end, that is rule 2, whatever the bytes that are present
  contain.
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

Every rule has at least one vector. They will live in `vectors/signed-tx.json`,
added with the parser, each with its expected result: accept with the two
hashes, or the named error. The file gets its row in `vectors/README.md` in
the same pull request. Real wallet transactions go in `vectors/wallet/`.

"A" is the legacy transaction of section 2 and "A0" its version 0 form. A
vector marked `[run]` has been built once and run through Solana's parser and
signature check, during the writing or the review of this note. Section 7
gives the result. The vectors of rule 14 were also run through the Agave
fork's compute budget code. Those bytes are not committed. The committed
bytes arrive with `vectors/signed-tx.json` and are run again then.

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
| 20 | `refused-key-1` to `-14` `[run]` | Each key of the list in section 9 as `owner` and as key 0, in the shape of A, with a valid signature. Solana accepts all fourteen. The secret scalar of each key is public, so anyone can make these. |
| 17 | `v0-one-lookup` `[run]` | A valid signed version 0 transaction with one address table lookup. No instruction uses the looked-up account. If the Memo instruction listed it, its index would be `k` and rule 13 would fire first. |
| 18 | `trailing-byte` `[run]`, `trailing-byte-v0` `[run]` | A and A0 with `00` added |
| 19 | `owner-absent`, `owner-not-a-signer` `[run]` | `check` called with another key; a transaction where the owner is a read-only, non-signer key |
| 20 | `memo-bit-flipped` `[run]`, `r-bit-flipped` `[run]`, `s-bit-flipped` `[run]`, `s-plus-l` `[run]`, `signed-by-other-key` `[run]`, `owner-index-1-signature-0` `[run]` | A with one bit changed in the memo, in `R`, in `S`; `S` replaced by `S + L`; a valid signature from a different key; the owner at key 1 with its valid signature placed at index 0 |
| 20 | `small-order-key-1` to `-14` `[run]` | Each string of section 3 as `owner` and as key 0, with a forged signature for which the plain equation holds. Section 3 says how it is built. |
| 20 | `small-order-r-identity` `[run]`, `non-canonical-r` `[run]` | `R` is the identity, written `01 00 ... 00` and written `ee ff ... ff 7f`, with the `S` that makes the plain equation hold. Section 3 says how. |
| 20 | `small-order-r-other-1` to `-7` | The other seven standard small-order strings as `R`, with the `S` of A |

Vectors that break two rules at once. They pin the order of checks. Each has
one expected error, and a checker that tests in another order returns a
different one.

| 13 `BadAccountIndex` | `order-budget-bad-index` `[run]` | A with a `SetComputeUnitLimit` instruction in front that has the one account index `09` | 14b |
| 14b `BadComputeBudget` | `order-budget-long-and-duplicate` `[run]` | A with two `SetComputeUnitLimit` instructions in front. The second has a `00` byte added to its data. | 14c |
| 2 `TxTruncated` | `order-budget-cut` `[run]` | A with a `SetComputeUnitLimit` instruction after the Memo instruction, with a `00` byte added to its data, without the last byte of the transaction | 14b |
| Expected | Vector | How it is made | The other rule it breaks |
|---|---|---|---|
| 6 `SignatureCountMismatch` | `order-count-before-readonly` `[run]` | A with byte 65 set to `02` and byte 66 set to `05` | 7 |
| 2 `TxTruncated` | `order-account-list-cut` `[run]` | One instruction that says five account indexes follow. Only two bytes follow, `09 00`, and the input ends. | 13 |
| 13 `BadAccountIndex` | `order-system-bad-index` `[run]` | A signed transaction whose first instruction is for the System program and has the one account index `09` | 14a |
| 13 `BadAccountIndex` | `order-second-memo-bad-index` `[run]` | A signed transaction with two Memo instructions. The second has the one account index `09`. | 15 |
| 2 `TxTruncated` | `order-second-memo-cut` `[run]` | A signed transaction with two Memo instructions, without its last byte | 15 |

## 7. How the checker relates to Solana's own check

For tests, "Solana accepts" means both of these hold for the same bytes:

1. `SanitizedTransactionView::try_new_sanitized(bytes)` succeeds
   (`agave-transaction-view` 10.1.0). This is what the validator runs on an
   incoming packet (`perf/src/sigverify.rs`, lines 16 to 30).
2. `Signature::verify` succeeds for the owner's signature against the message
   bytes (`solana-signature` 3.6.0).

**Required: whenever the checker accepts, Solana accepts.** The reverse does
not hold, and the complete list of reasons is the rules marked "Ours" in
section 6: 1, 3 (for `0x81`), 14a, 14b, 14c, 15, 16, 17 and 19, and the two
refusals under rule 20 that section 9 lists.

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
  `two-memos-two-key-indexes`, `no-memo`, `no-instructions`, `v0-one-lookup`
  and `refused-key-1` to `-14`.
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
  owner's key is not among the signer keys.
- **Parses, and the owner's signature fails:** every rule 20 vector marked
  `[run]`, except `refused-key-1` to `-14`, which Solana accepts.
- **Rejected by the validator's parser:** every other `[run]` vector,
  including seven of the eight order vectors.

A reference checker written from this note alone gave the expected result
for every `[run]` vector, and never accepted bytes that Solana rejects. It
was run again on 2026-12-08 with rule 14 as it now stands and with the two
refusals of section 9.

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
- A long memo, a long account list or unused keys can fill a transaction up
  to the 964-byte limit. That raises the cost of rule 20. Section 10 has the
  numbers.
- **Who pays the Solana fee**, and whether the owner's key is marked
  read-only.
- **Which Solana network.** The bytes do not name one. The approval's `source`
  field and the publication verifier do that.

Three consequences:

- `txHash` does not identify an approval. The owner can sign the same memo in
  two transactions. And anyone can change another signer's signature bytes,
  which changes `txHash` and leaves the owner's signature valid. Use
  `memoHash`, the approval id, to name an approval.
- Under the defaults of [approval.md](approval.md), `cancel` and
  `set-verifier` rest on this check alone. For those two types a signed
  transaction is enough, whether or not it was ever sent.

## 9. Open points

**Other instructions (rule 14). Pending a real wallet capture.** The default
is: besides the one Memo instruction, only ComputeBudget instructions may
appear. No transaction signed by a real wallet has been recorded yet, so it is
not known what Phantom or another wallet adds before signing. The choices are
to allow nothing else, to allow a named list of programs, or to allow
anything. The reason not to allow anything: the owner's one signature would
then also approve whatever else the transaction does on Solana, and a wallet
prompt for a transfer may not show the memo at all. Rule 14 freezes after the
capture, with the list of programs the wallets were seen to add.

**Address table lookups (rule 17). Pending the same capture.** The default
rejects any lookup. Under the default of rule 14 a lookup has no use, because
neither allowed program reads accounts from a table. If rule 14 widens, this
rule is decided with it.

**Transaction V1 (rule 3).** Rejected. Solana's SDK and the validator's parser
already read it (`solana-message-6.0.0/src/versions/v1/`). If wallets move to
it, approvals stop working until a new checker ships, and a new checker means
new account addresses. Whether to parse it now is an owner decision.

**Gas.** The cost of rule 20 is not measured. It grows with the message
length: see the block counts in [approval.md](approval.md), section 6. The
largest message the checker accepts is 899 bytes, a 964-byte transaction with
one signature. That is 8 SHA-512 blocks, and the measurement must include it.
The rules here do not depend on the result. The memo shape might.

**The 964-byte limit (rule 1).** It assumes a data shred carries 963 bytes. A
resigned data shred carries 899. `publication-proof.md` must confirm the
number before this note freezes.

## 10. Sources read

All paths are on the build machine. The registry crates are under
`~/.cargo/registry/src/index.crates.io-*/`. The Agave fork is the checkout
used for the local Alpenglow node, commit `91ed2dc`; its `Cargo.toml` pins the
crate versions below (lines 222, 407, 445, 455, 498, 500 and 530).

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
| Agave fork | commit `91ed2dc` | `perf/src/sigverify.rs`, `entry/src/entry.rs`, `shred/wire-format/src/constants.rs` |
