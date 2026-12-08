# Approval format, version 2

Status: **Draft**. Not frozen. The decisions made and the decisions still open
are listed in [README.md](README.md).

An approval is one action that the owner of a SODA account allows. The owner
approves it by signing an ordinary Solana transaction that carries one Memo
instruction. The memo is a line of text that states the approval. The account
on the destination chain rebuilds that text from the approval's fields and
accepts the approval only if the text it built is the text the owner signed.

This note defines the fields, the three approval types, the memo text and the
approval id. It decides account addresses, because the account code contains
the memo builder.

Parts that follow this note: `ApprovalLib` in `contracts/evm/src/account/`,
the approval builder in `packages/sdk/`, the relayer, and the vector file
`vectors/approval.json`.

Related notes:

- [signature-checker.md](signature-checker.md) says which signed Solana
  transactions are accepted and how the memo bytes are found.
- `account.md` (not written) will define `submit`, the fee rule and the
  deadline window. Where this note states one of those rules it marks it as a
  default.

## 1. Fields

An approval has eleven fields. The order below is the order in the memo and
in the Solidity struct. **Default, not confirmed:** this order, with the type
first. The struct order is part of the ABI of `submit`, so it freezes with
this note.

| # | Field | Solidity type | Memo label | Text encoding | Meaning |
|---|---|---|---|---|---|
| 1 | `approvalType` | `ApprovalType` (`uint8`) | `type` | one of three words | What is approved. See section 2. |
| 2 | `chainId` | `uint64` | `chain` | decimal | Chain id of the destination chain. |
| 3 | `account` | `address` | `account` | hex, 20 bytes | The SODA account that acts. |
| 4 | `owner` | `bytes32` | `owner` | base58, 32 bytes | The owner's Solana public key. |
| 5 | `target` | `address` | `target` | hex, 20 bytes | The contract the account calls. Meaning depends on the type. |
| 6 | `value` | `uint256` | `value` | decimal | Native coin sent with the call, in wei. |
| 7 | `dataHash` | `bytes32` | `datahash` | hex, 32 bytes | `keccak256` of the calldata. |
| 8 | `nonce` | `uint64` | `nonce` | decimal | The account's nonce this approval uses. |
| 9 | `deadline` | `uint64` | `deadline` | decimal | Last second the approval can be used. Unix time. |
| 10 | `maxFee` | `uint256` | `maxfee` | decimal | Most the relayer may be paid, in wei of the native coin. |
| 11 | `sourceNetwork` | `bytes32` | `source` | base58, 32 bytes | Genesis hash of the Solana network the approval is signed on. |

```solidity
enum ApprovalType {
    Execute,     // 0
    Cancel,      // 1
    SetVerifier  // 2
}

struct Approval {
    ApprovalType approvalType;
    uint64 chainId;
    address account;
    bytes32 owner;
    address target;
    uint256 value;
    bytes32 dataHash;
    uint64 nonce;
    uint64 deadline;
    uint256 maxFee;
    bytes32 sourceNetwork;
}
```

Every member is a static type. The ABI encoding of an `Approval` is eleven
32-byte words, 352 bytes, with the tuple type
`(uint8,uint64,address,bytes32,address,uint256,bytes32,uint64,uint64,uint256,bytes32)`.
If the first word is not 0, 1 or 2, the Solidity decoder reverts.

`chainId` is `uint64`, not `uint256`. This bounds the memo size. Chain ids in
use are far below 2^64. `block.chainid` is compared after widening.

`maxFee` is a cap, not the fee. **Default, not confirmed:** the fee is paid in
the destination chain's native coin to the `feeRecipient` that the caller of
`submit` names. The amount is the smaller of the `fee` the caller asks for and
`maxFee`. It is paid only when the approval is accepted, and for all three
types. `account.md` owns this rule.

### Text encodings

**Decimal.** ASCII digits `0` to `9`. No sign, no leading zero, no separator,
no exponent. Zero is the single character `0`. A `uint64` is 1 to 20
characters. A `uint256` is 1 to 78 characters.

**Hex.** The two characters `0x`, then two hex digits for each byte, most
significant byte first. Digits `a` to `f` are lower case. The length is fixed:
42 characters for an address, 66 for a 32-byte value. Leading zero bytes are
written. Mixed-case (EIP-55) addresses are not valid memo text.

**Base58.** The encoding Solana uses for addresses and hashes. Alphabet:

```
123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz
```

To encode 32 bytes:

1. Count the leading zero bytes. Call the count `z`.
2. Read all 32 bytes as one big-endian integer `n`.
3. Write `n` in base 58, most significant digit first, using the alphabet.
   If `n` is zero, this step writes nothing.
4. The result is `z` copies of the character `1`, then the digits from step 3.

The result is 32 to 44 characters. Thirty-two zero bytes encode as thirty-two
`1` characters. Each 32-byte value has exactly one base58 text.

The two Solana values use base58 because that is how a user sees them: the
owner is the wallet address the user knows, and the source network is the
genesis hash that explorers and `getGenesisHash` print. The two EVM addresses
and the hash use hex for the same reason. **Default, not confirmed:** base58
for `owner` and `source`. Hex would make every memo at least 44 bytes
longer and remove the on-chain base58 encoder.

## 2. Approval types

| Value | Memo word | The account does |
|---|---|---|
| 0 | `execute` | Calls `target` with `value` and the calldata. |
| 1 | `cancel` | Makes no call. Uses up the nonce, so an earlier approval for that nonce can no longer run. |
| 2 | `set-verifier` | Makes no call. Replaces the account's publication verifier with `target`. |

Field rules by type. "Any" means any value of the type.

| Field | `execute` | `cancel` | `set-verifier` |
|---|---|---|---|
| `chainId` | the destination chain | same | same |
| `account` | the account | same | same |
| `owner` | the account's owner | same | same |
| `target` | any: the contract to call | the zero address | the new verifier |
| `value` | any | `0` | `0` |
| `dataHash` | `keccak256(data)` | 32 zero bytes | 32 zero bytes |
| calldata passed to `submit` | any, may be empty | must be empty | must be empty |
| `nonce` | the account's current nonce | same | same |
| `deadline` | see section 7 | same | same |
| `maxFee` | any | any | any |
| `sourceNetwork` | must equal the verifier's `sourceNetwork()` | signed, see below | signed, see below |

Notes:

- For `execute` with empty calldata, `dataHash` is the hash of the empty
  string,
  `0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470`. It is
  never zero. A zero `dataHash` appears only in `cancel` and `set-verifier`.
- An approval that breaks a rule in its column is not valid. The account
  reverts. A builder must refuse to produce it.
- No field is optional. A `cancel` still carries a `target`, a `value` and a
  `datahash` in its memo, all zero.
- **Default, not confirmed:** `cancel` and `set-verifier` are accepted on the
  owner's signature alone, with no publication proof. A stalled or broken
  verifier then cannot block its own replacement or a cancel. Under this
  default the account has nothing to compare `sourceNetwork` with for these
  two types. The field is still in the signed text. `account.md` decides
  whether `set-verifier` should also require
  `IPublicationVerifier(target).sourceNetwork() == sourceNetwork`, and whether
  the zero address is allowed as a new verifier.

## 3. Memo layout

The memo is ASCII text. It is the complete data of the Memo instruction: no
length prefix of its own, no terminator, no newline, no padding.

**Decided by the owner on 2026-12-08** (decision A1 in
[README.md](README.md)): the memo is this readable text. It is not a bare
hash. Section 6 gives the measured cost of that choice.

```
SODA approval v2|type=<type>|chain=<chainId>|account=<account>|owner=<owner>|target=<target>|value=<value>|datahash=<dataHash>|nonce=<nonce>|deadline=<deadline>|maxfee=<maxFee>|source=<sourceNetwork>
```

Grammar, in ABNF (RFC 5234, with the case-sensitive strings of RFC 7405).

```abnf
memo       = prefix
             sep %s"type="     type
             sep %s"chain="    uint64
             sep %s"account="  hex20
             sep %s"owner="    base58
             sep %s"target="   hex20
             sep %s"value="    uint256
             sep %s"datahash=" hex32
             sep %s"nonce="    uint64
             sep %s"deadline=" uint64
             sep %s"maxfee="   uint256
             sep %s"source="   base58

prefix     = %s"SODA approval v2"         ; 16 bytes, one space between words
sep        = "|"                          ; %x7C
type       = %s"execute" / %s"cancel" / %s"set-verifier"

uint64     = decimal                      ; value at most 2^64 - 1
uint256    = decimal                      ; value at most 2^256 - 1
decimal    = "0" / ( nonzero *DIGIT )
nonzero    = %x31-39

hex20      = %s"0x" 40lowhex
hex32      = %s"0x" 64lowhex
lowhex     = DIGIT / %x61-66              ; 0-9 and a-f, lower case only

base58     = 32*44b58                     ; decodes to exactly 32 bytes
b58        = %x31-39 / %x41-48 / %x4A-4E / %x50-5A / %x61-6B / %x6D-7A
```

`DIGIT` is the core rule of RFC 5234, `%x30-39`. The hex rule is named
`lowhex` on purpose. ABNF rule names are not case-sensitive, so a rule named
`hexdig` would be the core rule `HEXDIG`, which also allows `A` to `F`.

Rules the grammar cannot express:

- The version is part of the prefix. `v2` is the only version this note
  defines. A different format gets a different prefix, so two versions can
  never produce the same text.
- The twelve parts appear once each, in this order. There are no other parts.
- A `base58` value is valid only if it is the text that section 1 produces
  for some 32-byte value. `1111` is not valid, and neither is a 44-character
  string that decodes to 33 bytes.
- The field rules of section 2 apply on top of the grammar.

### One text for each approval

The builder is a function: each field has one encoding, the order is fixed,
and nothing is optional. So an approval has exactly one memo.

The reverse also holds. No value can contain `|` or `=`, so the text splits
back into its twelve parts in one way, and each part decodes to one value.
Two different approvals never share a memo.

The account never parses memo text. It builds text and compares. Code off the
chain that does parse (the page, the SDK, the relayer) must reject any text
that is not canonical. The safe way: decode the fields, build the memo again
from them, and require the same bytes.

## 4. Approval id

```
approvalId = keccak256(memo bytes)
```

The input is the memo text as ASCII bytes, exactly as it sits in the Memo
instruction. This is the same value the signature checker returns as
`memoHash`. The account's events carry it, and the relayer and the page use it
to name an approval.

The id is not unique per signed transaction. If the owner signs the same
approval twice, with two recent blockhashes, both transactions have the same
id. Only one of them can be used, because they share a nonce.

## 5. How the account rebuilds and compares

`submit(Approval a, bytes data, bytes signedTx, bytes proof, address
feeRecipient, uint256 fee)` uses the approval like this. `account.md` will
give the full order of checks, the fee payment and the events.

1. Check the fields against the account's own state: `a.chainId ==
   block.chainid`, `a.account == address(this)`, `a.owner` is the account's
   owner, `a.nonce` is the current nonce, and the deadline rule of section 7.
2. Check the type rules of section 2. For `execute` this includes
   `a.dataHash == keccak256(data)` and `a.sourceNetwork` equal to the
   verifier's `sourceNetwork()`. For the other two types it includes
   `data.length == 0`.
3. Build the memo bytes from `a` with the layout of section 3.
4. `approvalId = keccak256(memo)`.
5. Call the signature checker: `(memoHash, txHash) = check(a.owner,
   signedTx)`. It reverts unless the owner signed `signedTx`. It returns the
   hash of the bytes in the transaction's one Memo instruction.
6. Require `memoHash == approvalId`.

Step 6 compares two hashes, not two byte strings. Equal `keccak256` values
mean equal bytes unless the hash is broken, so the owner signed exactly the
text the account built. Changing any field after signing changes the text the
account builds, and the comparison fails.

## 6. Size budget

The signature checker rejects a signed transaction longer than 964 bytes. The
memo must leave room for the rest of the transaction.

### Memo size

| Part | Smallest | Largest |
|---|---|---|
| `SODA approval v2` | 16 | 16 |
| `\|type=` and the word | 12 | 18 |
| `\|chain=` and a `uint64` | 8 | 27 |
| `\|account=` and an address | 51 | 51 |
| `\|owner=` and a base58 value | 39 | 51 |
| `\|target=` and an address | 50 | 50 |
| `\|value=` and a `uint256` | 8 | 85 |
| `\|datahash=` and a hash | 76 | 76 |
| `\|nonce=` and a `uint64` | 8 | 27 |
| `\|deadline=` and a `uint64` | 11 | 30 |
| `\|maxfee=` and a `uint256` | 9 | 86 |
| `\|source=` and a base58 value | 40 | 52 |

The largest memo is an `execute` with every number at its maximum: 16 + 13 +
27 + 51 + 51 + 50 + 85 + 76 + 27 + 30 + 86 + 52 = **564 bytes**. (The longest
type word, `set-verifier`, forces `value` to `0`, so that type cannot reach
the largest size.) The smallest memo is a `cancel` with every number zero and
both base58 values all `1`: 328 bytes. A realistic memo is about 390 bytes.

### Transaction size

A legacy transaction with one signer, where the owner pays the Solana fee and
the Memo instruction lists the owner as its one account:

| Bytes | Part |
|---|---|
| 1 | signature count |
| 64 | the owner's signature |
| 3 | message header |
| 1 | account key count |
| 64 | two account keys: the owner and the Memo program |
| 32 | recent blockhash |
| 1 | instruction count |
| 1 | program id index of the Memo instruction |
| 2 | account index count, and one index |
| 2 | memo length (two bytes for any length from 128 to 16383) |
| M | the memo |

Total: **171 + M**. With the largest memo that is 735 bytes.

What other shapes add:

| Addition | Extra bytes |
|---|---|
| Version 0 message (version byte, and a zero count of address table lookups) | 2 |
| A separate fee payer (signature 64, key 32, and 1 more if the Memo instruction lists it as an account) | 97 |
| The ComputeBudget program key, needed once if any of the next four is present | 32 |
| `SetComputeUnitLimit` instruction | 8 |
| `SetComputeUnitPrice` instruction | 12 |
| `RequestHeapFrame` instruction | 8 |
| `SetLoadedAccountsDataSizeLimit` instruction | 8 |

The four ComputeBudget sizes are exact. Rule 14 of
[signature-checker.md](signature-checker.md), decided by the owner on
2026-12-08, accepts such an instruction only with no account indexes and with
exactly 5 data bytes, or 9 for `SetComputeUnitPrice`. That is 1 + 1 + 1 + 5 =
8 bytes, or 12.

The largest shape the page should build is: version 0, a separate fee payer,
and one of each of the four ComputeBudget instructions. The signature checker
rejects a transaction that repeats one of them (rule 14c), and so does Solana
(`compute-budget-instruction/src/compute_budget_instruction_details.rs`,
lines 155 to 190, in the Agave fork). That shape is 171 + 2 + 97 + 32 + 36 =
338 bytes around the memo. With the largest memo: 338 + 564 = **902 bytes**.
That is 62 bytes under the limit. Nothing has to shrink.

The limit is on the whole transaction, not on the memo. A transaction with
more signers uses the same 964 bytes. Each further signer costs 96 bytes, or
97 if the Memo instruction lists it. A wallet cannot add instructions of its
own: rule 14 rejects everything but the Memo instruction and the four
ComputeBudget instructions, which the table above already counts. Whether
real wallets stay inside that is not known yet. See section 8.

Sizes of real signed transactions built around two memos of section 9:
example A (393 bytes) and example E, the largest (564 bytes).

| Shape | Signed bytes, example A | Signed bytes, example E |
|---|---|---|
| Legacy, owner pays, memo only | 564 | 735 |
| Legacy, owner pays, limit and price instructions | 616 | 787 |
| Version 0, owner pays, memo only | 566 | 737 |
| Version 0, owner pays, limit and price instructions | 618 | 789 |
| Version 0, separate fee payer, all four ComputeBudget instructions | 731 | 902 |

These were built and signed with `@solana/web3.js` 1.99.0 and agree with the
arithmetic above. All ten were then accepted by Solana's own parser and
signature check (`agave-transaction-view` 10.1.0, `solana-signature` 3.6.0).

On 2026-12-08 the ten were built again, byte by byte, and checked against
rule 14 as decided. A reference checker written from
[signature-checker.md](signature-checker.md) accepts all ten, and so does the
compute budget code of the Agave fork.

### Hashing cost

The ed25519 check hashes 64 bytes and then the whole message with SHA-512.
SHA-512 works in 128-byte blocks and needs 17 more bytes for its padding, so
the number of blocks is `ceil((64 + messageLength + 17) / 128)`. The message
of the one-signer legacy shape is `106 + M` bytes.

The gas column is the signature check alone, measured in the ed25519 gas
experiment with the library the owner chose on 2026-12-08. It was measured on
forge's local EVM at the Prague price of the modexp precompile, not on a real
chain. [signature-checker.md](signature-checker.md), section 10, says exactly
what was measured and what the figure leaves out. Where the modexp precompile
has the Osaka price, add 16,228 gas to every row.

| Memo | Message bytes | SHA-512 blocks | Gas for the signature check |
|---|---:|---:|---|
| Version 1 memo for the same action (284) | 390 | 4 | 379,562, measured on a transaction of this size |
| Smallest version 2 memo (328) | 434 | 5 | Not measured at this size. Other 5-block messages: 422,253 to 426,580. |
| Typical version 2 `execute` (393) | 499 | 5 | 425,864, measured on a transaction of this size |
| Largest version 2 memo (564) | 670 | 6 | 466,881, measured on a transaction of this size |
| Largest memo, version 0, separate payer, four ComputeBudget instructions | 773 | 7 | 508,424, measured on a transaction of this size |
| Any one-signer transaction of 964 bytes, the checker's limit | 899 | 8 | 550,652 to 552,467, measured on four 8-block messages of 943 bytes with signatures taken as they come. Up to 555,592 with a recent blockhash chosen to cost the most. |

One more block costs about 42,245 gas. The check as a whole is close to
213,333 + 42,245 x blocks.

So every version 2 approval needs at least 5 blocks, one more than version 1.
That one block is 425,864 - 379,562 = 46,302 gas for the demo action. The
largest shape a page should build needs 7.

The checker itself can be asked for 8. Under rule 14 as decided on 2026-12-08
it does not accept a ComputeBudget instruction with extra data, or two of one
kind, so a transaction cannot be filled that way. Three other ways remain.
The checker does not read the memo, so a memo that is no approval can be any
length. It does not limit how many account indexes the Memo instruction
lists. And it does not look for account keys that no instruction uses. Each
of these can fill a signed transaction up to 964 bytes, and the last two work
around a valid memo. Only the owner can sign such a transaction, and whoever
calls `submit` pays for the check. A relayer must simulate before it sends.

A gas ceiling for the checker must come from the most expensive whole check
found, not from the signature check alone: 590,124 gas, and 606,352 where
modexp has the Osaka price, on a transaction of 964 bytes built to cost the
most. Allow about 591,000 and 607,000.
[signature-checker.md](signature-checker.md), section 10, says how that
transaction is made and what the figure leaves out. The ceiling is not set
yet: decision S5 in [README.md](README.md). A rule that would hold every
transaction to 7 blocks is proposed and not adopted: decision S7 there, and
section 10 of [signature-checker.md](signature-checker.md).

A memo of 325 bytes or less would fit 4 blocks in the one-signer legacy
shape. Version 2 cannot reach that without dropping a field or shortening
labels. This note does not do so: the readable memo with all eleven fields is
the design, and the owner confirmed it on 2026-12-08, after the cost was
measured. Against the two hash-only memos the experiment tried, a readable
memo of 393 bytes, the size of example A, costs 88,084 and 129,305 gas more
per approval. Those two were stand-ins of 86 and 70 bytes. No hash-only
format was ever defined.

Where 964 comes from: it is one more than the 963 data bytes a Merkle data
shred carries (`shred/wire-format/src/constants.rs:129` in the Agave fork), so
a transaction of that size touches at most two such shreds. The publication
proof depends on that; `publication-proof.md` will own the argument. One point
for that note: a resigned data shred carries 899 bytes (`constants.rs:130`).
The same argument with 899 gives a limit of 900 bytes. Of the five shapes in
the table of signed sizes above, four stay under 900 with the largest memo.
The last one, at 902, does not.

## 7. Replay protection

Each row is one way an approval could be used where the owner did not mean
it, and the field that stops it.

| Misuse | Stopped by | Checked where |
|---|---|---|
| Used twice on the same account | `nonce`. The account accepts only its current nonce and then adds one. | Account |
| Used on another account of the same owner | `account` must be `address(this)`. | Account |
| Used on another EVM chain where the account has the same address | `chainId` must be `block.chainid`. | Account |
| Used by a different owner's account | `owner` must be the account's owner, and the signature is checked against that key. | Account and signature checker |
| Used long after signing | `deadline`. | Account |
| An approval signed on one Solana network, proven on another | `sourceNetwork` must equal the verifier's `sourceNetwork()`. | Account, for `execute` |
| Text of another format version read as this one | The prefix `SODA approval v2`. | Memo comparison |
| A superseded approval run later | A `cancel` for the same nonce, once accepted, uses the nonce up. | Account |

Deadline rule. **Default, not confirmed:** the account requires

```
block.timestamp <= deadline <= block.timestamp + MAX_DEADLINE_WINDOW
```

with `MAX_DEADLINE_WINDOW = 3600` seconds. Both ends are allowed. The page
sets `deadline` to ten minutes after it builds the approval. The window is a
constant in account code, so changing it moves account addresses.

Limits to know:

- The window bounds how far ahead a deadline may be when the approval is
  used. It does not bound how long ago the approval was signed. An approval
  with a deadline further ahead than the window cannot be used at first and
  becomes usable in its last hour.
- **Default, not confirmed:** a failed target call reverts the whole `submit`
  and does not use the nonce. The same approval can then be tried again until
  its deadline. Only a `cancel` or another accepted approval for that nonce
  ends it.
- A signed approval that has not been used can be submitted by anyone who
  holds the signed transaction, until its deadline.
- Nonces are used in order. An approval for nonce 5 cannot run before nonce 4
  is used.

## 8. What the wallet shows the user

What the format guarantees:

- The memo text is inside the message the wallet signs. The wallet cannot
  sign one text and send another.
- The text is plain ASCII with a label on every value. Anyone can read it in
  a wallet prompt that prints instruction data, and afterwards on a Solana
  explorer, as with today's version 1 memo.
- The first two parts name the format and the action: `SODA approval v2` and
  `type=execute`, `type=cancel` or `type=set-verifier`.

What it does not guarantee:

- **Which of this a wallet displays is not known yet.** No wallet prompt has
  been captured for this format. The signature checker plan records real
  Phantom transactions and one other wallet first. Until then, do not tell
  users that their wallet shows the memo.
- `datahash` is a hash. The memo does not say what the call does. A user who
  reads only the memo sees the contract and the amount, not the function.
- `value` and `maxfee` are in wei. `target` is lower-case hex, not the
  mixed-case form block explorers print.

What the page must do because of that:

- Show the exact memo text before the wallet opens, so the user can compare
  it with the wallet prompt character by character.
- Show each field in human terms next to it: the chain name, the amounts in
  whole coins, the deadline as a local time, the decoded call for `execute`,
  the new verifier's address for `set-verifier`.
- Show the calldata the hash was computed from. The page computes `datahash`
  from that calldata in the browser, and the user can recompute it.
- Check that the connected Solana network's genesis hash equals `source`
  before asking for a signature.

## 9. Worked examples

All addresses of accounts and verifiers below are made up. They are not
deployments.

Values used:

| Value | Text | Bytes |
|---|---|---|
| Owner | `FVen3X669xLzsi6N2V91DoiyzHzg1uAgqiT8jZ9nS96Z` | `0xd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a` |
| Source network (Solana devnet) | `EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG` | `0xce59db5080fc2c6d3bcf7ca90712d3c2e5e6c28f27f0dfbb9953bdb0894c03ab` |
| Destination chain | Base Sepolia | `84532` |
| Account | made up | `0x9c5b3a1f2e4d6c8b0a9f7e5d3c1b2a4f6e8d0c1b` |
| Deadline | 2026-12-08 12:10:00 UTC | `1796731800` |
| Fee cap | 0.00005 ETH | `50000000000000` |

The owner key is the public key of the first test vector in RFC 8032, section
7.1. It is a published test key. Never send funds to it. The devnet genesis
hash was read with `getGenesisHash` from `api.devnet.solana.com` on
2026-12-08.

### Example A: execute

Deposit 0.0001 ETH into Aave V3 through its WETH gateway, the action of
today's demo (`apps/web/lib/alpenglow/dest.ts`).

- `target`: `0x0568130e794429d2eebc4dafe18f25ff1a1ed8b6`
- `value`: `100000000000000`
- calldata, `depositETH(address pool, address onBehalfOf, uint16
  referralCode)` with the pool `0x8bab6d1b75f19e9ed9fce8b9bd338844ff79ae27`,
  the account, and `0`:

  ```
  0x474cf53d0000000000000000000000008bab6d1b75f19e9ed9fce8b9bd338844ff79ae270000000000000000000000009c5b3a1f2e4d6c8b0a9f7e5d3c1b2a4f6e8d0c1b0000000000000000000000000000000000000000000000000000000000000000
  ```

- `dataHash`: `0x71525f147e95f7d170133de0782e5c235d8d63f7e6c18eb16ab877686f263641`
- `nonce`: `1`

Memo, 393 bytes, one line:

```
SODA approval v2|type=execute|chain=84532|account=0x9c5b3a1f2e4d6c8b0a9f7e5d3c1b2a4f6e8d0c1b|owner=FVen3X669xLzsi6N2V91DoiyzHzg1uAgqiT8jZ9nS96Z|target=0x0568130e794429d2eebc4dafe18f25ff1a1ed8b6|value=100000000000000|datahash=0x71525f147e95f7d170133de0782e5c235d8d63f7e6c18eb16ab877686f263641|nonce=1|deadline=1796731800|maxfee=50000000000000|source=EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG
```

Approval id: `0x5562e690e48b453a00754a64b39b5229e26706d42648d1c66c8ad6a9772ff216`

### Example B: cancel

Cancel whatever was approved for nonce 2.

- `target`: the zero address. `value`: `0`. `dataHash`: 32 zero bytes.
- `nonce`: `2`

Memo, 378 bytes, one line:

```
SODA approval v2|type=cancel|chain=84532|account=0x9c5b3a1f2e4d6c8b0a9f7e5d3c1b2a4f6e8d0c1b|owner=FVen3X669xLzsi6N2V91DoiyzHzg1uAgqiT8jZ9nS96Z|target=0x0000000000000000000000000000000000000000|value=0|datahash=0x0000000000000000000000000000000000000000000000000000000000000000|nonce=2|deadline=1796731800|maxfee=50000000000000|source=EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG
```

Approval id: `0x6e83e039472ae28023b7c5defdc7a8ded242479a36bfd4af7c8c359fd13a671b`

### Example C: set-verifier

Point the account at the verifier `0x7e57ab1e00000000000000000000000000c0ffee`
(made up).

- `target`: the new verifier. `value`: `0`. `dataHash`: 32 zero bytes.
- `nonce`: `0`

Memo, 384 bytes, one line:

```
SODA approval v2|type=set-verifier|chain=84532|account=0x9c5b3a1f2e4d6c8b0a9f7e5d3c1b2a4f6e8d0c1b|owner=FVen3X669xLzsi6N2V91DoiyzHzg1uAgqiT8jZ9nS96Z|target=0x7e57ab1e00000000000000000000000000c0ffee|value=0|datahash=0x0000000000000000000000000000000000000000000000000000000000000000|nonce=0|deadline=1796731800|maxfee=50000000000000|source=EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG
```

Approval id: `0x23f498a8523d9d542753478d1fc5511e0e7b3027a7cc486ef717074a3fbd438f`

### Example D: smallest memo

A `cancel` with every field zero. It shows the zero forms: `0` for a number,
full-width zeros for hex, and thirty-two `1` characters for 32 zero bytes in
base58. It is an encoding example only. No account would accept it.

Memo, 328 bytes, one line:

```
SODA approval v2|type=cancel|chain=0|account=0x0000000000000000000000000000000000000000|owner=11111111111111111111111111111111|target=0x0000000000000000000000000000000000000000|value=0|datahash=0x0000000000000000000000000000000000000000000000000000000000000000|nonce=0|deadline=0|maxfee=0|source=11111111111111111111111111111111
```

Approval id: `0x647a1e1ee1cbeb5fb64e6f6acb8b41535de8f8ce19b3d285d812e5c01f302b03`

### Example E: largest memo

An `execute` with every field at its maximum: every byte `0xff`, every number
`2^64 - 1` or `2^256 - 1`. An encoding example only.

Memo, 564 bytes, one line:

```
SODA approval v2|type=execute|chain=18446744073709551615|account=0xffffffffffffffffffffffffffffffffffffffff|owner=JEKNVnkbo3jma5nREBBJCDoXFVeKkD56V3xKrvRmWxFG|target=0xffffffffffffffffffffffffffffffffffffffff|value=115792089237316195423570985008687907853269984665640564039457584007913129639935|datahash=0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff|nonce=18446744073709551615|deadline=18446744073709551615|maxfee=115792089237316195423570985008687907853269984665640564039457584007913129639935|source=JEKNVnkbo3jma5nREBBJCDoXFVeKkD56V3xKrvRmWxFG
```

Approval id: `0x20f32f145c07235081110abe0a5015b28330b65e532b0678f8f58eb520a92597`

### How these were computed

- Memo text: built from the field values by a script that follows section 3.
  Base58 by the `bs58` 6.0.0 package.
- Calldata: `viem` 2.58.10 `encodeFunctionData`, and again with
  `cast calldata` (Foundry 1.10.0). Both agree.
- Every `keccak256` value: `@noble/hashes` 1.8.2, and again with
  `cast keccak "<memo text>"`. Both agree.

Example A is also the memo inside the signed transaction that
[signature-checker.md](signature-checker.md) walks through byte by byte.

These five become the first entries of `vectors/approval.json`. That file,
not this note, is what the Solidity and TypeScript tests read.

## 10. What changes from version 1

Version 1 is the memo of the prototype, built by `approvalMemo` in
`apps/web/lib/alpenglow/shared.ts` (lines 114 to 127):

```
SODA cross-chain action v1|action=<label>|chain=<n>|account=<hex>|target=<hex>|value=<n>|data=<hex>|nonce=<n>|deadline=<n>
```

| Topic | Version 1 | Version 2 |
|---|---|---|
| Prefix | `SODA cross-chain action v1` | `SODA approval v2` |
| `action=` label | Free text such as `aave-v3-deposit`. Nothing checked it. | Removed. The account rebuilds every byte, so unchecked text cannot stay. `type` now names the action. |
| Approval type | None. Every approval was a call. | `type`: `execute`, `cancel` or `set-verifier`. |
| Owner | Not in the memo. The server took it from the Memo instruction's signer list (`server.ts`, lines 247 to 251). | `owner`, in base58. |
| Calldata hash label | `data` | `datahash` |
| Fee cap | None. | `maxfee` |
| Source network | None. | `source`, the genesis hash in base58. |
| Chain id type | A JavaScript number in the page, `uint256` in the contract. | `uint64` everywhere. |
| Canonical form | Not required. The parser (`shared.ts`, lines 129 to 147) accepts the fields in any order, repeated or unknown labels, upper-case hex and leading zeros. | Exactly one text for each approval. Parsers reject anything else. |
| Who reads the memo | Only the server, off the chain. | The account rebuilds it on the chain. |
| What the account checks | A Merkle leaf, `keccak256(abi.encodePacked(chainid, account, owner, target, value, keccak256(data), nonce, deadline))`, under a root posted by an attester (`contracts/evm/AlpenglowSim.sol`, lines 189 to 194). | `keccak256(memo)` equals the hash of the memo in a transaction the owner signed. No attester. |
| Approval id | None. | `keccak256(memo)` |
| Deadline | Only `block.timestamp <= deadline`. | Also at most `MAX_DEADLINE_WINDOW` ahead (default). |
| Size | 284 bytes for the demo action. | 393 bytes for the same action. 564 at most. |

A version 1 memo is never a valid version 2 memo, and the reverse, because
the prefixes differ.
