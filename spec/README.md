# Interface notes

Each note here defines one point where two parts of the system meet. Code is
built against these notes, so a note changes first, in its own pull request,
and the code follows.

Several notes decide account addresses. Changing one of those after SDK
version 1 is released means every owner moves to a new account.

| Note | Defines | Decides addresses | Status |
|---|---|---|---|
| `approval.md` | The approval fields, the three approval types, the memo layout and the approval id | Yes | Not written |
| `signature-checker.md` | Which signed Solana transactions are accepted and which are rejected | Yes | Not written |
| `account.md` | The account's `submit` call, the fee rule and the maximum deadline window | Yes | Not written |
| `publication-proof.md` | The proof that signed bytes are in a finalized block, and the verifier call | No | Not written |
| `light-client-v2.md` | Certificate checks, validator-set posting, the commitment bytes, pause | No | Not written |
| `relayer-api.md` | The relayer's HTTP calls and approval states | No | Not written |

A note is short. It gives the exact call shapes and byte layouts, every accept
and reject rule, and the test vectors in `vectors/` that pin them.
