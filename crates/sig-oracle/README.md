# sig-oracle

The Rust reference for the signature checker's tests. It runs Solana's own
code over the shared test vectors in `vectors/` and fails if an expected
result in a vector file is not what Solana answers.

```bash
cd crates/sig-oracle
cargo test
cargo run --release -- ed25519 ../../vectors/ed25519
cargo run --release -- tx ../../vectors/signed-tx.json
cargo run --release -- fuzz check 200 ../../vectors/signed-tx-fuzz-sample.jsonl
```

Run them from this folder, so that rustup picks the toolchain named in
`rust-toolchain.toml`: Rust 1.99.1. `agave-transaction-view` 10.1.0 needs
1.98.1 or later. The commands need no network after the first build, no key
and no node.

## Modes

| Mode | Runs | Over |
|---|---|---|
| `ed25519 <folder>` | `Signature::verify` of `solana-signature` 3.6.0, the call a validator makes for each transaction signature | every case of the five files in `vectors/ed25519/` |
| `tx <file>` | `SanitizedTransactionView::try_new_sanitized` of `agave-transaction-view` 10.1.0, the parser and sanitize rules a validator runs on an incoming transaction; `Signature::verify` for the owner's signature; and the signature checker's rules written in Rust | every vector of `vectors/signed-tx.json` |
| `fuzz write <count> <file> [seed]` | the generator of the differential test, then the same three things over every case it makes | nothing: it writes `<file>` |
| `fuzz check <count> <file> [seed]` | the same, and compares with a committed file | `vectors/signed-tx-fuzz-sample.jsonl` |

### `ed25519`

For each case the mode compares `solanaAccepts` with the crate's answer. It
also checks `verifierAccepts`, the answer expected from the contract library
`contracts/evm/src/sig/Ed25519.sol`: it must equal Solana's answer, except
that it is false for the fourteen keys that library refuses and for a key
whose `y` is written as `p` or more. So a vector file cannot expect the
contract to accept a signature that Solana rejects.

`solana-signature` is pinned to exactly 3.6.0 in `Cargo.toml`, and
`Cargo.lock` pins `solana-ed25519` 0.2.4, the crate that holds the rule
(`verify_dalek`, the same accept and reject as `verify_strict` of
`ed25519-dalek`).

### `tx`

For each vector the file states what the signature checker must return, what
Solana says about the same bytes, and, where the checker rejects and Solana
accepts, the rule of `spec/signature-checker.md` that explains it. The mode
checks all three and fails on any difference. It fails on a vector the
checker accepts and Solana rejects, whatever else the file says.

"Solana accepts" means three things together: the parser accepts the bytes,
the owner is one of the signer keys, and `Signature::verify` accepts the
owner's signature. The checker verifies one signature, so Solana is asked
about that one. The mode reports the other three answers apart: the parser
rejects, the owner's signature fails, the owner is not a signer.

It prints every vector the checker rejects and Solana accepts, with its
rule. Today: 44 of 135 vectors. Rule 1 (longer than 964 bytes), 13 in a
version 0 transaction with lookups, 14a, 14b, 14c, 15, 16, 17, and the
fourteen refused keys under rule 20.

Solana's compute budget code is not run here. It is a later step of a
validator, not part of the parser.

### `fuzz`

The generator makes each case from a seed and a case number, so a seed and a
count always give the same file. A case is a valid transaction in one of the
shapes the checker allows, or a changed copy of one, under 29 kinds of
change. The top of `src/fuzz.rs` lists them.

The generator does not decide what the checker must answer. For every case
the tool computes Solana's answer, the answer of the rules written in Rust,
and the rule that explains a difference, as `tx` does for a vector. It writes
them into the file beside the bytes, and it fails if the rules accept a case
Solana rejects, or reject one Solana accepts with no rule to explain it.

The contract is then run over the file by the Foundry test
`contracts/evm/test/sig/SolanaSigCheckerCorpus.t.sol`.
`scripts/sig-fuzz.sh` does both steps for 10,000 cases.

The default seed is 20261208, `DEFAULT_SEED` in `src/fuzz.rs`.

## The modules

| Module | What |
|---|---|
| `solana` | Asks Solana's own code about a transaction and an owner key |
| `reference` | The signature checker's rules, written a second time from the note. It shares no code with the contract. For the signature it calls Solana's `Signature::verify` and adds the two refusals of section 9 of the note. |
| `signer` | Keys and signatures for the fuzz corpus. It signs with `curve25519-dalek`; Solana's answer comes from `solana-ed25519`, Solana's fork of that crate. So no signature is made and checked by the same code. |
| `rng` | The byte stream the corpus is made from: SHA-256 in counter mode. No random-number crate, so the stream cannot change with a version. |
| `vectors` | The JSON and hex helpers |

Every key the generator makes comes from the public seed. None is a secret.
Never send funds to one. Every transaction is synthetic.

## Add a mode

Each mode is one module with one entry point,
`run(&[String]) -> Result<Report, String>`, and one line in `MODES` in
`src/main.rs`.
