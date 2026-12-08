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

## Open decisions

A draft cannot be frozen while a decision below is open. Each draft states a
default for its open points and marks it, so work can go on. "Owner" means the
project owner decides. "Both" means the two maintainers agree in review.

### Blocking `approval.md`

| # | Decision | Default in the draft | Who | Waits for |
|---|---|---|---|---|
| A1 | Memo shape: readable text, or a hash only | Readable text | Owner | Gas figures for the signature checker at 5, 6, 7 and 8 SHA-512 blocks |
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
| S1 | Which instructions may appear beside the Memo instruction (rule 14) | ComputeBudget only | Owner | Recorded transactions signed by Phantom and one other wallet, with every instruction the wallet added |
| S2 | Address table lookups in a version 0 transaction (rule 17) | None allowed | Both | Decided together with S1 |
| S3 | Transaction V1: parse it now, or reject it and accept new addresses later if wallets move to it | Reject | Owner | |
| S4 | The 964-byte limit (rule 1) | 964 | Both | `publication-proof.md`, which must confirm how many shreds a transaction of that size can span. A resigned data shred carries 899 bytes, not 963. With 899 the limit would be 900. |
| S5 | The gas ceiling for one approval, and with it the ed25519 library | Not set | Owner | The gas measurement |
| S6 | The checker's address is part of every account address, so replacing the checker means new addresses | Yes | Owner | Confirmed together with A2 |

The reject rules themselves (section 6 of the note) do not depend on S5. If
the measured cost is too high, A1 is the decision that changes.
