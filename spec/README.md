# Interface notes

Each note here defines one point where two parts of the system meet. Code is
built against these notes, so a note changes first, in its own pull request,
and the code follows.

Several notes decide account addresses. Changing one of those after SDK
version 1 is released means every owner moves to a new account.

| Note | Defines | Decides addresses | Status |
|---|---|---|---|
| [`approval.md`](approval.md) | The approval fields, the three approval types, the memo layout and the approval id | Yes | Draft |
| [`signature-checker.md`](signature-checker.md) | Which signed Solana transactions are accepted and which are rejected | Yes | Draft |
| `account.md` | The account's `submit` call, the fee rule and the maximum deadline window | Yes | Not written |
| `publication-proof.md` | The proof that signed bytes are in a finalized block, and the verifier call | No | Not written |
| `light-client-v2.md` | Certificate checks, validator-set posting, the commitment bytes, pause | No | Not written |
| `relayer-api.md` | The relayer's HTTP calls and approval states | No | Not written |

A note is short. It gives the exact call shapes and byte layouts, every accept
and reject rule, and the test vectors in `vectors/` that pin them.

## Status words

- **Not written.** No text yet.
- **Draft.** Complete enough to build and test against. It can still change.
  Its open points are marked in the text and listed below.
- **Frozen.** Approved by both maintainers, with its vectors in `vectors/`.
  After that, a change to a note that decides addresses follows the
  address rule in [CONTRIBUTING.md](../CONTRIBUTING.md).

## Decided

Decisions that were open in a draft and are now made. A decided point is not
reopened in review. It changes only by a new decision, recorded here with its
date.

| # | Decision | Decided | When and by whom | Reason |
|---|---|---|---|---|
| A1 | Memo shape: readable text, or a hash only | Readable text, as `approval.md` defines it | 2026-12-08, by the owner | The readable memo is what the owner sees and signs. Measured cost against the two hash-only forms tried: 88,084 and 129,305 gas more per approval. |
| S1, in part | Which instructions may appear beside the Memo instruction (rule 14) | ComputeBudget instructions only. At most one of each of its four kinds, each with exactly its valid data length and no account indexes. | 2026-12-08, by the owner | The owner's one signature must not approve anything else on Solana. The limit of one per kind and the exact lengths stop a transaction from being filled through ComputeBudget data. The wallet capture has not been made. See S1 below. |
| S5, in part | The ed25519 library | The curve code of SmoothCryptoLib (`get-smooth/crypto-lib`) at commit `d714e9824e2e2e44be3c8fd498e0de651ddc9425`, with the SHA-512 of its version 0.2.1 at commit `5d261bd33446a6eb974f4478e36ff7dacf924120`, always behind our own strict wrapper. The library's own `Verify_LE` is never called. | 2026-12-08, by the owner | The curve engine of version 0.2.1 was three weeks old on that day and is not audited, and a defect was found in its multiplication. SHA-512 has one right answer for every input and can be checked against a reference. About 425,864 gas for a typical version 2 memo. |
| C1 | Compiler settings of the signature checker | `via_ir = false` for the checker and the ed25519 code it uses. Everything else is the project default: solc 0.8.28 exact, EVM `prague`, optimizer on with 200 runs. The rest of the project keeps `via_ir = true`. | 2026-12-08, by the owner | The chosen curve code does not compile with `via_ir = true`. This decides addresses. |
| C2 | Metadata in the bytecode | Off: `bytecode_hash = "none"`, `cbor_metadata = false`, for every contract | 2026-12-08, by the owner | A changed comment or file path must not move account addresses. The cost: Sourcify cannot give its exact match. This decides addresses. |

C1 and C2 are not points of one note. They are the compiler settings in
`contracts/evm/foundry.toml`, and they are listed here because they decide
addresses like the notes do. [signature-checker.md](signature-checker.md),
section 9, gives the reasons and the measurements behind S5 and C1.

Not decided, and not budgeted: an outside review of the ed25519 code before
the frozen deployment. It stays an open risk. See section 11 of
[signature-checker.md](signature-checker.md).

## Open decisions

A draft cannot be frozen while a decision below is open. Each draft states a
default for its open points and marks it, so work can go on. "Owner" means the
project owner decides. "Both" means the two maintainers agree in review.

### Blocking `approval.md`

| # | Decision | Default in the draft | Who | Waits for |
|---|---|---|---|---|
| A2 | The verifier is outside the account address and the owner can approve changing it. The `set-verifier` type exists only if this holds. | Yes | Owner | |
| A3 | `cancel` and `set-verifier` are accepted on the owner's signature alone, with no publication proof. This decides whether `source` is compared for those two types. | Yes | Owner | |
| A4 | Deadline window | At most 1 hour ahead; the page uses 10 minutes | Owner | |
| A5 | Fee rule: native coin, to a recipient the caller names, the smaller of the asked fee and `maxFee`, only on success, for all three types | As stated | Owner | |
| A6 | A failed target call reverts everything and does not use the nonce | As stated | Owner | |
| A7 | Text form of `owner` and `source`: base58 or hex | Base58 | Both | |
| A8 | `chainId` is `uint64` | Yes | Both | |
| A9 | The free-text `action=` label of version 1 is dropped | Dropped | Owner | |
| A10 | What a wallet shows when it signs an approval. Section 8 of the note cannot be finished without it. | Unknown; the note says so | Both | The wallet capture of S1 |
| A11 | Order of the fields in the memo and in the `Approval` struct. The struct order is part of the ABI of `submit`. | The type first, then the order of section 1 of the note | Both | |

A4, A5 and A6 are rules of the account and belong in `account.md`.
`approval.md` repeats them only where a field's meaning depends on them.

### Blocking `signature-checker.md`

| # | Decision | Default in the draft | Who | Waits for |
|---|---|---|---|---|
| S1 | Whether rule 14, as decided above, matches what wallets send. If a wallet adds an instruction that rule 14 rejects, the rule must widen or that wallet cannot be used. | Rule 14 as decided | Owner | Recorded transactions signed by Phantom and one other wallet, with every instruction the wallet added. Only the owner can make the capture. |
| S2 | Address table lookups in a version 0 transaction (rule 17) | None allowed | Both | Decided together with S1 |
| S3 | Transaction V1: parse it now, or reject it and accept new addresses later if wallets move to it | Reject | Owner | |
| S4 | The 964-byte limit (rule 1) | 964 | Both | `publication-proof.md`, which must confirm how many shreds a transaction of that size can span. A resigned data shred carries 899 bytes, not 963. With 899 the limit would be 900. |
| S5 | The gas ceiling for one approval. The library half of S5 is decided above. | Not set | Owner | Measured for the signature check alone, on a local EVM: 425,864 gas for a typical version 2 memo (5 SHA-512 blocks), 466,881 for the largest memo (6), 508,424 for the largest shape the page builds (7), and 550,652 to 552,467 at 8 blocks, the most blocks the checker can be asked for, with signatures taken as they come. 16,228 more where modexp has the Osaka price. The whole `check`, with the parser, measured on the same EVM: 435,189 for the typical memo, 530,503 for the largest shape the page builds, and 590,124 for the most expensive accepted transaction found, 606,352 at the Osaka price. Allow about 591,000 and 607,000. Not yet measured: the rest of `submit`, and gas on a real chain. |
| S6 | The checker's address is part of every account address, so replacing the checker means new addresses | Yes | Owner | Confirmed together with A2 |
| S7 | A limit on the message length, so that the signature check never hashes more than 7 SHA-512 blocks. Without it a 964-byte transaction reaches 8. | No limit. Proposed, not adopted: reject a message longer than 815 bytes. | Owner | Decided together with S5 |

The reject rules themselves (section 6 of the note) do not depend on S5. A1
was decided after the cost was measured. S7 is the one rule that would change
with the ceiling: section 10 of the note gives the numbers.
