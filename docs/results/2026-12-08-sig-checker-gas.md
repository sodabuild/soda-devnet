# The signature checker: gas, tests and differences from Solana

Date: 2026-12-08. Branch `feat/sig-checker`.

Status: a measurement on a local EVM. Nothing was deployed. No transaction
was sent to any network. **Every transaction here is synthetic**: a script
built and signed it, with keys derived from public labels. No transaction
signed by a real wallet has been recorded yet, and only the owner can record
one. The code is not audited.

This document covers the whole signature checker: `SolanaSigChecker`, its
parser `SolanaMessage` and the ed25519 check underneath. The ed25519 check on
its own, and the choice of library, are in
[2026-12-08-ed25519-gas.md](2026-12-08-ed25519-gas.md). The rules the checker
implements are in `spec/signature-checker.md`.

## Short answer

- **One `check` costs 435,189 gas** for a typical version 2 memo (393 bytes,
  a legacy transaction of 564 bytes). 388,824 for today's version 1 memo.
  476,296 for the largest version 2 memo. 530,503 for the largest shape the
  page builds.
- **Reading the transaction is 2 to 6 percent of that.** 8,835 gas for a
  transaction with one Memo instruction, about 2,900 more for each
  ComputeBudget instruction. The rest is the ed25519 check.
- **The most expensive transaction the checker accepts costs about 591,000
  gas, and 607,000 where modexp has the Osaka price.** Measured: 590,124 and
  606,352 on the costliest transaction found. A gas ceiling must come from
  this figure. The first version of this document said 587,000 and 603,000.
  A review on the same day found a costlier transaction: see
  [The most expensive accepted transaction](#the-most-expensive-accepted-transaction).
- **A transaction with a bad signature costs as much as a good one**:
  435,198 gas. A relayer must simulate before it sends.
- **The code is 10,735 bytes**, 44 percent of the 24,576 a contract may
  have.
- **The contract gives the expected result for all 144 vectors**, the exact
  error included, and for all 10,000 cases of the generated corpus.
- **The checker never accepted bytes that Solana rejects.** Where it rejects
  and Solana accepts, a rule of the note explains each case. The complete
  list is under [Where the checker and Solana
  disagree](#where-the-checker-and-solana-disagree).
- **A review on the same day, by someone who did not write the code, found
  no input the checker accepts and Solana rejects**, in 90,000 more cases
  from a generator of its own. It found three places where a wrong checker
  would have passed every test, and the gas figure above. See
  [The review](#the-review).

## What was built

| File | What |
|---|---|
| `contracts/evm/src/interfaces/ISignatureChecker.sol` | The call, `check(owner, signedTx)`, and the nineteen errors |
| `contracts/evm/src/sig/SolanaMessage.sol` | The parser: rules 1 to 19 of the note, read from calldata |
| `contracts/evm/src/sig/SolanaSigChecker.sol` | The contract: the parser, the two hashes, then `Ed25519.verify` for rule 20 |
| `scripts/vectors/gen-signed-tx.mjs`, `vectors/signed-tx.json` | 144 signed transactions with their expected results |
| `scripts/vectors/gen-approval.mjs`, `vectors/approval.json` | The five approval examples of `spec/approval.md` |
| `crates/sig-oracle`, modes `tx` and `fuzz` | Solana's own code over the vectors, the rules written a second time in Rust, and the corpus generator |
| `scripts/sig-fuzz.sh` | The differential test in one command |
| `contracts/evm/test/sig/SolanaSigChecker*.t.sol`, `SolanaMessage.t.sol` | The Foundry tests |

The checker has no storage, no constructor arguments, no owner and no
settings. It makes no call except to the modexp precompile.

## Method

### What is measured

One number per transaction: the gas used inside one call of
`SolanaSigChecker.check`, from its first opcode to its return. It is what
`vm.lastFrameGas` reports for the callee's frame. Each measurement runs in a
call that reverts, so nothing stays warm for the next one.

- forge 1.10.0's local EVM. **Not a real chain.**
- solc 0.8.28, EVM `prague`, optimizer on with 200 runs, `via_ir = false`,
  no metadata. These are the settings of the `sig` profile in
  `contracts/evm/foundry.toml`, decided by the owner on 2026-12-08.
- The figures are in `contracts/evm/snapshots/sig-checker.json`, which
  `forge test` rewrites. Every gas figure below is from that file or is
  arithmetic on it.

Three figures for each transaction:

| Name in the file | What |
|---|---|
| `check/` | The whole check |
| `parse/` | The same frame without rule 20: rules 1 to 19 and the two hashes. Measured on the test contract `SolanaSigCheckerProbe`, which runs the same library code. |
| `ed25519/` | Rule 20 alone: one `Ed25519.verify` over the same key, signature and message. Measured on the test contract `Ed25519Caller`. |

`check` is 361 to 432 gas more than the sum of the other two, for the
seventeen transactions below. Why was not looked into. So the two parts are
a split of the cost, not an exact account of it.

### The transactions

Seventeen accepted transactions.

- The seven synthetic transactions of the ed25519 gas experiment, from
  `vectors/ed25519/solana-synthetic.json`. Built with `@solana/web3.js` and
  a throwaway key.
- Ten vectors of `vectors/signed-tx.json`: the worked example of the note
  as legacy and as version 0, the same with four ComputeBudget instructions,
  the largest shape the page builds, and six transactions that fill the
  964-byte limit in different ways. The last, `extra-most-gas`, was added by
  the review.

## Gas by transaction

`check`, on Prague. "Blocks" is the number of SHA-512 blocks the signature
check hashes.

| Transaction | Memo bytes | Signed bytes | Message bytes | Blocks | `check` | `parse` | `ed25519` |
|---|---:|---:|---:|---:|---:|---:|---:|
| `synthetic/hash-only-short-memo-legacy` | 70 | 240 | 175 | 2 | 305,401 | 8,322 | 296,647 |
| `synthetic/hash-only-memo-legacy` | 86 | 256 | 191 | 3 | 346,622 | 8,322 | 337,868 |
| `synthetic/v1-memo-legacy` | 284 | 455 | 390 | 4 | 388,824 | 8,763 | 379,650 |
| `synthetic/v2-memo-legacy` | 393 | 564 | 499 | 5 | 435,189 | 8,835 | 425,952 |
| `synthetic/v2-memo-legacy-budget` | 393 | 616 | 551 | 5 | 439,328 | 14,635 | 424,297 |
| `synthetic/v2-largest-memo-legacy` | 564 | 735 | 670 | 6 | 476,296 | 8,941 | 466,969 |
| `synthetic/v2-largest-memo-v0-worst-shape` | 564 | 902 | 773 | 7 | 530,503 | 21,623 | 508,512 |
| `vector/a-legacy` | 393 | 564 | 499 | 5 | 432,256 | 8,835 | 423,019 |
| `vector/a-v0` | 393 | 566 | 501 | 5 | 431,220 | 9,170 | 421,648 |
| `vector/a-budget-four` | 393 | 632 | 567 | 6 | 489,453 | 20,421 | 468,636 |
| `vector/e-largest-shape` | 564 | 902 | 773 | 7 | 530,595 | 21,623 | 508,604 |
| `vector/unused-keys-12` | 393 | 948 | 883 | 8 | 558,202 | 8,981 | 548,856 |
| `vector/memo-793-bytes` | 793 | 964 | 899 | 8 | 560,214 | 9,101 | 550,752 |
| `vector/size-964` | 393 | 964 | 899 | 8 | 567,716 | 16,603 | 550,752 |
| `vector/extra-most-account-indexes` | 0 | 964 | 899 | 8 | 573,234 | 23,492 | 549,381 |
| `vector/extra-most-parser-work` | 0 | 964 | 899 | 8 | 584,344 | 33,836 | 550,147 |
| `vector/extra-most-gas` | 0 | 964 | 899 | 8 | 590,124 | 34,171 | 555,592 |

The `ed25519` column of the seven synthetic rows is exactly the figure in
`contracts/evm/snapshots/ed25519.json` for the same transaction.

`synthetic/v2-memo-legacy` and `vector/a-legacy` are the same shape with
different keys and blockhashes. They differ by 2,933 gas, all of it in the
ed25519 check, whose cost moves a few thousand gas with the key and the two
scalars of the signature.

## Where the gas goes

**The signature check is 94 to 98 percent.** Its cost is set by the number
of SHA-512 blocks: about 214,300 gas plus 42,000 for each block. The other
document has the tables.

**Reading the transaction and hashing it:**

| What | Gas |
|---|---:|
| A transaction with one Memo instruction | about 8,800 |
| Each ComputeBudget instruction | about 2,900 |
| Each 32 account indexes of an instruction | about 600 |
| A version 0 transaction, against legacy | 335 |
| The memo's length | almost nothing: 106 gas between a memo of 393 bytes and one of 564 |
| Keys that no instruction uses | almost nothing: 146 gas for twelve of them |

Worked out from the table above: `a-budget-four` against `a-legacy` is
(20,421 - 8,835) / 4 = 2,897 for each ComputeBudget instruction. `size-964`
lists 400 indexes, 13 words: (16,603 - 8,835) / 13 = 598 for each word.

As a share of the whole check: 2.0 percent for the typical memo (8,835 of
435,189), 4.1 percent for the largest shape the page builds (21,623 of
530,503), 5.8 percent for the most expensive transaction (34,171 of
590,124).

### One change made because of these numbers

The first version of the parser tested the account indexes of an
instruction one byte at a time, at about 200 gas each. A Memo instruction
may list any number of indexes, and 794 fit in a 964-byte transaction. That
transaction, `extra-most-account-indexes`, cost the parser 165,294 gas and
the whole check 714,992.

Every failure of rule 13 is the same error, so the parser now reads the list
as 32-byte words and tests each word with one addition. The same transaction
costs the parser 23,492 gas and the whole check 573,234. The worked example
costs 596 gas more than before. The rule did not change. The test is in
`SolanaMessage._anyByteAtLeast`, without assembly, and
`test/sig/SolanaMessage.t.sol` tries it for every key count from 1 to 127.

## The most expensive accepted transaction

Three things set the cost, and the costliest transaction found has the most
of each.

- **The message length.** The signature check costs most with the longest
  message: 899 bytes, 8 SHA-512 blocks, for any one-signer transaction of
  964 bytes.
- **The work for the parser.** It costs most with the most instructions and
  the most account indexes. `extra-most-parser-work` is one instruction of
  each of the four ComputeBudget kinds, and a Memo instruction with an empty
  memo that lists 726 account indexes. A version 0 transaction costs the
  parser 335 gas more and leaves room for 724 indexes.
- **The two numbers of the signature.** The check multiplies with `S` and
  `h`, two bits of each at a time: 126 places. At each place it does one
  addition, unless all four bits there are zero. With a recent blockhash
  taken as it comes, about 8 of the 126 places are skipped. The first
  version of this document did not count this.

`extra-most-gas` is `extra-most-parser-work` as a version 0 transaction,
with a recent blockhash chosen so that no place is skipped. The blockhash is
thirty-two `0x07` bytes with a counter in the first three. The first counter
with no place skipped is 2197. The search takes about a second.

| | Prague | Osaka |
|---|---:|---:|
| `check` of `extra-most-parser-work`, measured | 584,344 | 600,572 |
| `check` of `extra-most-gas`, measured | 590,124 | 606,352 |
| Its ed25519 check | 555,592 | |
| The highest ed25519 check measured at 8 blocks before (`sweep/blocks-8-sample-3` in `snapshots/ed25519.json`) | 552,555 | |
| So allow | about 591,000 | about 607,000 |

How much room that leaves. The review built the same shape under eight more
keys, each with a blockhash where no place is skipped. They measured from
589,891 to 590,124 gas on Prague: a spread of 233, which comes from the
key. Those eight are not in the repository. 591,000 is 876 above the
highest.

What it is not. It is not a proven maximum. The parser shape is found by
reasoning about what costs gas, as before. One case is left out because
nobody can make it: an `S` or an `h` of 2^252 or more adds one more place,
and that happens for about one signature in 2^125.

What one place is worth. The review measured 400 transactions of the legacy
shape under one key, each with a recent blockhash taken as it comes. They
cost from 579,363 to 589,043 gas, with a mean of 584,900. For the 376 whose
top place is not empty the cost is exactly 589,648 less 605 for each place
skipped, with 1 to 17 places skipped. Those 400 are not in the repository.

So the earlier figure was too low in two ways. An owner can make a
transaction 3,124 gas above the 587,000 on purpose: only the owner can sign
it, the search for the blockhash is free, and whoever calls `submit` pays.
And no purpose is needed: 38 of the 400, about one in ten, cost more than
587,000 by chance.

The gas test holds the stated figure to the measured ones:
`test_gas_snapshot` fails if a whole check it measures is above 591,000 on
Prague or 607,000 on Osaka, or if the highest is more than 1,000 below.

Two signers leave a message of 835 bytes, still 8 blocks, and 96 fewer bytes
for indexes, so one signer is the worse case.

`spec/signature-checker.md` proposes a limit on the message length (decision
S7, not adopted) that would hold the signature check to 7 blocks. This
document does not measure with it.

## Rejected transactions

| Transaction | Rejected by | Gas |
|---|---|---:|
| `too-large-965` | Rule 1 | 646 |
| `memo-bit-flipped` | Rule 20 | 435,198 |

A transaction that fails a rule of the parser costs a few hundred to a few
thousand gas. A transaction that parses and has a signature that does not
hold costs as much as one whose signature holds. The ed25519 code returns
early only for a key or an `R` it can refuse before the curve arithmetic.

## Prague and Osaka

The same bytecode was run with the EVM set to `osaka`, which prices the
modexp precompile higher (EIP-7883). The check calls it six times. The
difference is 16,228 gas for every one of the seventeen transactions. Whether
Base and BNB Smart Chain charge the Prague or the Osaka price today was not
confirmed. Budget for the higher one.

## Code size

| | Bytes |
|---|---:|
| Runtime code of `SolanaSigChecker` | 10,735 |
| Creation code | 10,763 |
| Limit for runtime code (EIP-170) | 24,576 |

The creation code is a 28-byte constructor and the runtime code. There are
no constructor arguments.

## What the numbers do not include

- **The call into the checker.** 2,600 gas for the first touch of its
  address in a transaction, and the CALL itself.
- **The calldata.** The call of `check` for the typical transaction is 676
  bytes: the selector `0x0bf4fe67`, the owner, and the 564 bytes padded to
  576. 601 of them are not zero. At 16 gas for a non-zero byte and 4 for a
  zero byte that is 9,916 gas if it is sent as transaction calldata. For
  `e-largest-shape` it is 1,028 bytes and 15,128 gas. The account's `submit`
  carries the same bytes once, with its other arguments.
- **The 21,000 gas of a transaction**, and everything else `submit` does.
- **On a rollup, the fee for posting the data.**
- **A real chain.** These are figures of forge's local EVM.

## The guard

`contracts/evm/gas-baseline/sig-checker.json` holds every figure of the
snapshot as measured on 2026-12-08. `test_gas_snapshot` fails if a figure it
measures is more than 5 percent above its baseline, or has no baseline.

Two files, two jobs:

- `snapshots/sig-checker.json` is rewritten by every run. CI fails if the
  committed file is not what the tests write. So every change of gas, up or
  down, shows up as a diff in a commit.
- `gas-baseline/sig-checker.json` is never written by a test. A rise of more
  than 5 percent cannot be committed by updating the snapshot alone:
  somebody has to edit the baseline, in a commit that says why.

## Tests

`FOUNDRY_PROFILE=ci forge test`: 124 tests pass, 1 is skipped (the large
corpus, which runs through `scripts/sig-fuzz.sh`). 37 of the 125 are new with
the checker, and 2 were added to the tests of `Ed25519.sol` by the second
review below.

| File | Tests | What |
|---|---:|---|
| `test/sig/SolanaSigChecker.t.sol` | 12 | Every vector with its exact result. The worked example with the values the note prints. The approval ids. Every strict prefix of three accepted transactions: 2,032 cut transactions, each `TxTruncated`. Each of the 256 bits of the owner key and of the two program keys, with the error named. Bytes after the message, one changed bit, a changed bit in another signer's signature, random bytes. |
| `test/sig/SolanaMessage.t.sol` | 8 | Every one-byte and two-byte form of a length in place of the data length of the worked example: 32,896 transactions, each with its exact result. Every value of each one-byte field. Rule 13 for every key count and place. |
| `test/sig/SolanaSigCheckerMemory.t.sol` | 7 | The parser's data across the signature check. See below. |
| `test/sig/SolanaSigCheckerBytecode.t.sol` | 5 | The scan of the bytecode. See below. |
| `test/sig/SolanaSigCheckerCorpus.t.sol` | 2 | The committed sample of 200 generated cases, and the large corpus. |
| `test/sig/SolanaSigCheckerGas.t.sol` | 2 | The snapshot, the guard, and the stated most against the measured checks. |
| `test/CompilerSettings.t.sol` | 5, 1 new | The checker is built without the IR pipeline. A test on the IR side deploys it from the build output and calls it through the interface. |

Random bytes never produced a panic or an empty revert in these tests. The
answer was always one of the nineteen errors.

### Memory

`Ed25519.verify` works in the memory above the free memory pointer, and its
curve engine writes six words at the fixed address 0x880. The library
promises that on return the pointer is where it was and every byte below it
is unchanged.

`check` leans on as little of that as it can: the two hashes are taken
before the signature check and are on the stack, and nothing is read from
memory after it. The one thing the checker has in memory is the `Parsed`
struct the parser returned, five words.

The tests run the same steps from frames whose memory is in sixty states:
ten places for the struct, so that it lies below the engine's range, across
its start, on it, inside it, across its end and above it; each with an
aligned and two misaligned pointers, and with clean and dirty memory above. They fail if a byte of the
struct changes, if a copy of the memo held beside it changes, if any other
allocated byte changes, or if `check` gives another result or another error.
They also pin that `check` allocates the struct and nothing else.

A check of the tests themselves: with the engine's restore removed from
`Ed25519._doubleMul`, five of the seven memory tests fail. The vector tests
of `check` still pass with that fault, which is the point of taking the
hashes first.

### The bytecode scan

`SolanaSigCheckerBytecode.t.sol` reads the runtime code one instruction at a
time, skipping PUSH data, and fails if it finds:

- SLOAD, SSTORE, TLOAD, TSTORE, CREATE, CREATE2, CALL, CALLCODE,
  DELEGATECALL, SELFDESTRUCT, INVALID or a LOG opcode;
- any opcode that is not one of the 36 the checker uses, besides PUSH, DUP
  and SWAP. That list has no opcode that reads the block, the caller, a
  balance or another account's code.

The code holds three STATICCALL opcodes. A STATICCALL takes its target from
the stack, so the opcode alone does not show where it goes. Two checks:

- **In the code.** Each STATICCALL is directly preceded by `PUSH1 0x05, GAS`
  or by `PUSH1 0x05, PUSH0, NOT`. The last instructions before the call put
  the gas argument on the stack, and the `PUSH1 0x05` before them is then
  the address. None of these instructions is a JUMPDEST, so execution cannot
  reach the STATICCALL from elsewhere with other values on the stack. So
  every STATICCALL that executes calls address 5, the modexp precompile.
- **In a run.** A check of three accepted transactions was recorded with
  `vm.startStateDiffRecording`. The checker touched one account, address 5,
  six times, each time by STATICCALL, and no storage.

Reading the code linearly is right only if it holds no data between
instructions. It holds none: the build appends no metadata, and the scan
finds no INVALID opcode, which the compiler puts in front of data. The test
also shows that the scan stops on each forbidden opcode when one is appended
to the real code, and on a STATICCALL built three other ways.

## The differential test

One command: `scripts/sig-fuzz.sh`, or `npm run sig:fuzz`. It takes 15
seconds on this machine once both tools are built.

**Step 1, `crates/sig-oracle`.** It generates 10,000 cases from a seed. 30
percent are valid transactions: legacy or version 0, one to four signers
with the owner at any signer position, any subset of the four ComputeBudget
kinds in any order around the Memo instruction, keys no instruction uses,
account lists of 0 to 300 indexes and memos of 0 bytes up to what fits. The
rest are changed copies, under 29 kinds of change: flipped bits and set
bytes, with and without signing again; cuts; added bytes; lengths written in
four other forms or with another value; a second memo; another program;
malformed and repeated ComputeBudget instructions; no memo; lookups, used
and unused; an owner that is not a signer; swapped signatures; `S + L`,
small-order `R` with and without the `S` that makes the plain equation hold;
a small-order key with a forged signature; the fourteen refused keys with a
valid one; a key with `y` written as `p` or more; changed header counts; a
cut inside the header; other version bytes; transactions past 964 and past
1232 bytes; bad program and account indexes; repeated keys; random bytes.

For each case it computes, from the bytes alone:

- Solana's answer, with `agave-transaction-view` 10.1.0 and
  `solana-signature` 3.6.0;
- the checker's answer, with the rules of the note written a second time in
  Rust and Solana's own `Signature::verify` for the signature;
- where the rules reject and Solana accepts, the rule that explains it.

The generator signs with `curve25519-dalek`. Solana's answer comes from its
own fork of that crate, so no signature is made and checked by the same
code. The generator does not decide what is expected.

**Step 2, Foundry.** `test_theWholeCorpus` runs the contract over every case
and fails if the contract accepts and Solana rejects, if it rejects, Solana
accepts and no rule explains it, or if it does not give exactly the answer
of the rules written in Rust.

### Result, seed 20261208, 10,000 cases

Zero cases accepted by the checker and rejected by Solana. Zero rejections
without a rule. The contract gave the expected answer for all 10,000.

| The checker's answer | Cases |
|---|---:|
| accept | 4,026 |
| `BadSignature` | 1,641 |
| `TxTruncated` | 560 |
| `BadComputeBudget` | 401 |
| `InstructionNotAllowed` | 372 |
| `TxTooLarge` | 334 |
| `BadCompactU16` | 298 |
| `BadProgramIndex` | 283 |
| `TrailingBytes` | 250 |
| `BadAccountIndex` | 234 |
| `OwnerNotSigner` | 230 |
| `UnsupportedVersion` | 229 |
| `DuplicateComputeBudget` | 226 |
| `MultipleMemos` | 225 |
| `LookupsNotAllowed` | 191 |
| `NoMemo` | 164 |
| `SignatureCountMismatch` | 146 |
| `BadHeader` | 95 |
| `BadKeyCount` | 58 |
| `NoSignatures` | 37 |

| Solana's answer | Cases |
|---|---:|
| Accepts: the parser accepts and the owner's signature verifies | 5,920 |
| The parser rejects | 2,354 |
| The parser accepts, the owner's signature fails | 1,496 |
| The parser accepts, the owner is not a signer | 230 |

A second run with seed 1 and 50,000 cases gave the same three zeros, with
20,250 cases accepted.

CI runs the 10,000 cases in the job `sig-fuzz`, and the committed sample,
the first 200 cases, in the job `contracts`. The CI jobs have not run on
GitHub yet: this branch is not pushed.

## Where the checker and Solana disagree

"Solana accepts" means: `SanitizedTransactionView::try_new_sanitized`
accepts the bytes, the owner is one of the signer keys, and
`Signature::verify` accepts the owner's signature.

**The checker accepts and Solana rejects: never.** Not in the 144 vectors,
not in 10,000 cases, not in 50,000 more, and not in the 90,000 cases of the
review's own generator.

**The checker rejects and Solana accepts: 1,894 of the 10,000 cases, and 44
of the 144 vectors.** Every one falls under a rule the note marks as ours.

| Rule | The checker rejects | Solana | Cases of 10,000 | Vectors |
|---|---|---|---:|---:|
| 1 | A transaction longer than 964 bytes | Allows up to 1232 | 244 | 1 |
| 13, with lookups | An account index that is the key count or more, in a version 0 transaction with lookups | Allows an index up to the keys plus the looked-up accounts | 75 | 1 |
| 14a | An instruction for any program but Memo and ComputeBudget | No such rule | 323 | 2 |
| 14b | A ComputeBudget instruction that is not one of the four exact forms | The parser has no such rule. Its compute budget code, a later step, rejects some of these forms and accepts others. | 365 | 15 |
| 14c | A second ComputeBudget instruction of one kind | The parser has no such rule. Its compute budget code has the same rule. | 226 | 5 |
| 15 | A second Memo instruction | No such rule | 225 | 2 |
| 16 | No Memo instruction | No such rule | 155 | 3 |
| 17 | A version 0 transaction with a lookup | Allows lookups | 86 | 1 |
| 20, refused key | A valid signature by one of the fourteen keys of section 9 of the note | Accepts it. The secret of each key is public. | 195 | 14 |

Three more differences exist and produced no case here:

- **Rule 3, a Transaction V1.** Solana parses a first byte of `0x81` as a
  Transaction V1. The checker rejects it. No valid Transaction V1 was built:
  that format is out of scope. The vector `first-byte-0x81` is rejected by
  both.
- **Rule 20, an owner key whose `y` is written as `p` or more.** Solana
  3.6.0 would accept a valid signature by such a key. Nobody can make one,
  so no case shows it. 107 cases carry such a key with a signature that does
  not hold, and both reject them.
- **Rule 19.** Solana has no notion of an owner. When the owner is not a
  signer there is no signature for Solana to check, so this is counted as
  "the owner is not a signer", not as a disagreement: 230 cases, 2 vectors.

One more thing the checker does not do and a validator does: it verifies the
owner's signature only. 113 accepted cases and 2 accepted vectors carry a
signature by another signer that does not verify. A validator would drop
them.
The note says so in section 8. They can never be in a block.

The compute budget code of Solana was not run in this work. What it does
with the vectors of rules 14b and 14c is in section 7 of the note, from an
earlier run.

## Faults put in by hand

To see whether the tests would notice a wrong checker, 37 faults were put
into `SolanaMessage.sol` and `SolanaSigChecker.sol` one at a time: each rule
removed or moved by one, two changes of the order of checks, the signature
index fixed at zero, the result of the signature check ignored, each hash
taken over the wrong bytes, one byte of the Memo program id changed, and
four faults in the test of the index list.

| Tests run against each fault | Faults noticed |
|---|---:|
| The vector, exhaustive and memory tests and the committed sample | 37 of 37 |
| The vector test alone | 36 of 37 at first, then 37 |
| The corpus of 10,000 cases alone | 34 of 37 at first, then 37 |

The one fault the 133 vectors of that time missed was in the word-wise test
of the index list: the top bit of each byte not looked at. The exhaustive
test caught it. Two vectors with the indexes `80` and `ff` were added.

The three faults the first corpus missed were a count of read-only signers
equal to the signer count, a key count below the signer count, and rule 6
checked before the whole header is read. The generator was changed to reach
them, and the last line of the table is the run after that change.

This was done by hand in a scratch copy. It is not a tool in the repository.

## The review

Done on 2026-12-08 by someone who did not write the checker, with the task
of breaking it. Its tools are not in the repository, except what is listed
under "What it added". Nothing in `src/` changed: the runtime code is the
same 10,735 bytes.

### What it ran

- **A generator of its own**, in Rust, with its own copy of the rules
  written from the note, and Solana's crates for Solana's answer
  (`agave-transaction-view` 10.1.0, `solana-signature` 3.6.0). It shares no
  code with `crates/sig-oracle`. Most cases change the transaction first and
  sign it afterwards, so the owner's signature holds and only the parser
  stands between the bytes and an accept. The contract ran over each corpus
  through `test_theWholeCorpus`.

  | Seed | Cases | Accepted | Rejected and Solana accepts, each by a rule | Accepted and Solana rejects | No rule |
  |---|---:|---:|---:|---:|---:|
  | 9051977 | 30,000 | 9,099 | 5,419 | 0 | 0 |
  | 314159 | 60,000 | 17,747 | 10,988 | 0 | 0 |

  The contract gave exactly the answer of the review's rules for all 90,000,
  and every one of the nineteen errors was reached in both runs. The
  accepted cases have one to four signers and one case of nine, both
  versions, 2 to 8 SHA-512 blocks and lengths from 169 to 964 bytes.
- **220 transactions built by hand** in each corpus, for the ways a parser
  can be confused: lengths written another way at every length field,
  indexes at and past the key count and at the 32-byte steps of the index
  test, empty lists, the Memo key at two and three key positions and at a
  signer position, memo bytes that are whole instructions, ComputeBudget
  data that is a Memo instruction, an instruction count that reaches into
  the memo, version bytes that look like header bytes, the signature count
  against the header, the owner at two positions and as a non-signer,
  lookups, and 963, 964 and 965 bytes reached three ways.
- **About 950 valid signatures by keys whose secret is a small fraction**,
  `[n/d]B` for `n` from -12 to 12 and `d` from 1 to 12, with and without a
  point of order 2, 4 or 8 added. For each key a recent blockhash was
  searched so that the multiplication meets its special cases: the running
  sum equal to the point it adds (135 signatures), opposite to it (92) and
  neutral before an addition (95). The contract accepted exactly those that
  Solana accepts and that are not by one of the fourteen refused keys.
- **The fourteen refused keys, derived a second time** from the conditions
  under which the table of the curve code is built, read in its source. The
  result is the same fourteen.
- **Memory.** `Ed25519.verify` from every free memory pointer from 0x80 to
  0xa40, byte by byte, with dirty memory: 2,497 pointers. The whole check
  from 2,529 pointers for the worked example and from every thirteenth for
  five more transactions. All 135 vectors of that time from five pointers.
  A message held in memory across the range the engine writes to. Several
  checks from one caller that holds memory of its own. No byte below the
  pointer changed, and no result changed. `check` is an external call, so
  it starts from empty memory every time: what a caller holds cannot reach
  it.
- **The bytecode, with a scan of its own**: 6,777 instructions, no storage
  opcode, no CALL, CALLCODE, DELEGATECALL, CREATE, CREATE2, SELFDESTRUCT or
  LOG, no opcode that reads the block, the caller or another account. Three
  STATICCALL, each with `PUSH1 0x05` as its address.
- **The build.** Two builds from a clean copy at another path, and one with
  the `ci` profile, give the same runtime code: keccak256
  `0xddad709af047d37924431fdecb5713d7e02d25b3b7cbf6b5fa26cbd6f9a7f4e1`.
  solc 0.8.28 called directly, with `viaIR` false and the same settings,
  gives the same bytes. With `viaIR` true it stops with "too deep in the
  stack by 36 slots". Comments added to six source files, two of them in
  the libraries, did not move the bytes. A changed constant did.

### What it found

**No input that the checker accepts and Solana rejects.**

**1. The stated most for the gas was too low.** 587,000 and 603,000, where
an owner can make a transaction of 590,124 and 606,352. Above:
[The most expensive accepted transaction](#the-most-expensive-accepted-transaction).

**2. Three places where a wrong checker passed every test.** Faults were put
into the three source files one at a time, as in the section above, and now
also into `Ed25519.sol`: 93 faults that compile. Four of them change
nothing the checker can be asked. Of the other 89, the Foundry tests of that
time noticed 84. The five they missed:

| Fault | The 135 vectors and 121 tests | The 10,000 cases | What a checker with it does |
|---|---|---|---|
| The test of `R` removed: an `R` of small order is not refused | not noticed | not noticed | Accepts seven signatures Solana rejects, if the key has a small-order part |
| The sign bit of `x` left out of the last comparison | not noticed | not noticed | Accepts a signature whose computed point is `-R` |
| The owner compared with the signer keys on 31 of 32 bytes | not noticed | not noticed | Answers `BadSignature` for `OwnerNotSigner`, and accepts a transaction whose signer key differs from the owner in the last byte |
| The Memo key compared on 31 bytes | not noticed | noticed | Takes another program for the Memo program |
| The ComputeBudget key compared on 31 bytes | not noticed | noticed | Takes another program for the ComputeBudget program |

The checker has none of these faults. The tests would not have said so if it
had. The first two matter most: the note asks for a vector that only
condition 4 rejects, and the vectors `small-order-r-other-1` to `-7` are
rejected by condition 6 on any implementation.

### What it added

- Seven vectors `extra-small-order-r-holds-1` to `-7`, and
  `extra-computed-point-is-minus-r`. Each is rejected by one condition of
  the rule only.
- `test_everyBitOfAKeyCounts`.
- The vector `extra-most-gas`, its four figures in the snapshot and in the
  baseline, and the check of the stated most in `test_gas_snapshot`.

With these, `forge test` notices all five faults.

### What it did not do

- It did not change `crates/sig-oracle`. The corpus generator there still
  does not make the three kinds of case above, so the 10,000 cases alone
  still miss the first three faults. The vectors and the test above carry
  them.
- It did not add the eight signature vectors to `vectors/ed25519/`, so the
  tests of `Ed25519.sol` alone still miss the first two faults. The tests of
  the checker catch them.
- It did not run Solana's compute budget code, a wallet, or a real chain.
- It read the assembly of the curve engine and of the SHA-512 for what they
  write to memory and for the special cases of the addition. It is not an
  audit of them, and the review from outside the project is still wanted.

## The second review

Done on 2026-12-08 after the review above, by someone who wrote neither the
checker nor that review. Its task was to compare the note, the code, the
vectors and the documents with each other, and to replay CI from a clean
clone. Its tools are not in the repository. Nothing in `src/` changed: the
runtime code is the same 10,735 bytes, keccak256
`0xddad709af047d37924431fdecb5713d7e02d25b3b7cbf6b5fa26cbd6f9a7f4e1`.

### What it ran

- **Every rule against its vectors.** Each of the 22 rules was taken out of
  `SolanaMessage.sol` or `SolanaSigChecker.sol` in a scratch copy, one at a
  time: 35 changes in all, with the separate parts of rules 2, 8, 9, 11,
  12, 14b and 19. Each made at least one vector of that same rule fail.
- **The order of checks, with transactions that break two rules.** 84 ways
  to break one rule were written down. Each alone, and every two of them
  together, were put into four valid shapes: 12,054 different transactions,
  with at least one for each of the 231 pairs of the 22 rules. The expected answer came
  from a checker written for this review from section 6 of the note, in
  JavaScript, which shares no code with the script in `scripts/vectors/` or
  with `crates/sig-oracle`. The contract gave the same answer for all
  12,054. That checker also gives the stated rule and result for the 144
  vectors, except that it cannot judge 22 of the rule 20 vectors: it checks
  signatures with `@noble/curves`, which is not Solana's rule for
  small-order points.
- **The names.** The vectors the note names in section 6 and the vectors in
  `vectors/signed-tx.json`, compared by name, rule and expected result.
- **CI from a clean clone.** A fresh clone of this branch, the submodules
  fetched from GitHub the way the checkout step of CI fetches them (one
  commit deep, nested ones too), then every step of every job of
  `.github/workflows/ci.yml`, in order. All passed, on one Mac with an ARM
  processor. The jobs have not run on GitHub, where the machine is Linux on
  x86.

### What it found

**No input that the checker accepts and Solana rejects, and no rule checked
out of the order the note fixes.**

**1. Twenty vectors were in the file and not in the note.** They are now in
the note's section 6, in a table of their own. The mark `inNote` is gone
from the file, and the script fails if a vector's expected result is not
the error of its rule or if a rule has no vector.

**2. One more place where a wrong checker passed every test.** With the test
"the owner key is a point of the curve" taken out of `Ed25519._recoverX`
(condition 1 of the rule), all 122 tests and all 144 vectors passed. Every
vector with such a key carries a signature that does not hold, so the last
comparison rejects it whatever `_recoverX` says. No vector can do better:
for a key that is not a point there is no equation that could hold. Two
tests of `_recoverX` itself were added to `test/sig/Ed25519.t.sol`:
`test_rejectsAKeyThatIsNotOnTheCurve`, and
`testFuzz_recoverXAgreesWithTheCurveEquation`, which decides whether a `y`
is on the curve another way than the library does. Both fail with that
fault.

**3. Three parts of rule 20 are pinned by the tests of `Ed25519.sol` only.**
With the refusal of the fourteen keys taken out, with a key whose `y` is `p`
or more let through, or with the engine's answer for the identity let
through, all 144 vectors still give their expected result. The vectors
`refused-key-1` to `-14` are among them: the curve code does not verify
those fourteen signatures either. `test/sig/Ed25519.t.sol` fails for each of
the three. The note now says so.

**4. Figures that the first review had made out of date.** This document
said a whole check is about 400 gas less than its two parts; it is 361 to
432 more. The other results document called 552,555 gas the most an 8-block
signature check can cost; `extra-most-gas` measures 555,592. The note still
said 587,000 and 603,000. All are corrected.

### What it did not do

- It did not look for new inputs with a generator of its own, beyond the
  two-rule transactions.
- It did not find out why a whole check costs more than its two parts.
- It did not run Solana's compute budget code, a wallet, or a real chain,
  and CI has still not run on GitHub.

## What the build changed in the note

Building to `spec/signature-checker.md` showed two places where it did not
decide. Both are fixed on the note's branch,
`docs/spec-approval-and-signature-checker`, and the code follows the fixed
text.

- **The order of checks before the instructions.** The note gave it only by
  the column "When" of its table. A transaction that ends inside the three
  header bytes could be `TxTruncated` or `SignatureCountMismatch`. Section 6
  now lists the order for the whole transaction: a field is read, with rule
  2 for all of it, before the rules named after it. Thirteen order vectors
  were added to pin it.
- **What "Solana accepts" means when the owner is not a signer**, and one
  reason missing from the note's list of differences: rule 13 in a version 0
  transaction with lookups.

The note also got the measured gas of the whole check in its section 10.
After the two reviews it got the corrected figure for the most expensive
check, the twenty `extra-` vectors by name, and what pins each part of rule
20.

## Not done

- **No real wallet transaction.** Rule 14 is still subject to the capture
  of what Phantom and one other wallet add before signing. Only the owner
  can make it.
- **No review from outside the project**, of the parser or of the ed25519
  code. It is recommended before the frozen deployment and has no budget.
- **No measurement on a real chain**, and none of `submit`.
- **No proof.** The evidence above is testing: vectors, exhaustive tests of
  small fields, a differential corpus and faults put in by hand.
- **Transaction V1** is rejected, not parsed.
- **The most expensive accepted transaction** is found by reasoning about
  the parser and by a search over the recent blockhash. It is not proven to
  be the most.
- **The limit on the message length** (S7) is not adopted and not measured.

## Reproduce

From the repository root, with Foundry 1.10.0, Node and the Rust toolchain of
`crates/sig-oracle/rust-toolchain.toml`:

```bash
git submodule update --init --recursive

# The contract: formatting, build, every test, and the snapshot.
(cd contracts/evm && forge fmt --check && FOUNDRY_PROFILE=ci forge build \
  && FOUNDRY_PROFILE=ci forge test && git diff --exit-code -- snapshots)

# The vectors are what their scripts write.
npm --prefix scripts/vectors ci && npm --prefix scripts/vectors run check

# Solana's own code over the vectors.
(cd crates/sig-oracle && cargo test --locked \
  && cargo run --release --locked -- tx ../../vectors/signed-tx.json \
  && cargo run --release --locked -- fuzz check 200 ../../vectors/signed-tx-fuzz-sample.jsonl)

# The differential test, 10,000 cases.
bash scripts/sig-fuzz.sh
```
