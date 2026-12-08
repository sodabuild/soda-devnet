# sig-oracle

The Rust reference for the signature checker's tests. It runs Solana's own
code over the shared test vectors in `vectors/` and fails if an expected
result in a vector file is not what Solana answers.

```bash
cargo test --manifest-path crates/sig-oracle/Cargo.toml
cargo run --release --manifest-path crates/sig-oracle/Cargo.toml -- ed25519 vectors/ed25519
```

Both commands are run from the repository root. They need no network after
the first build, no key and no node.

## Modes

| Mode | Runs | Over |
|---|---|---|
| `ed25519 <folder>` | `Signature::verify` of `solana-signature` 3.6.0, the call a validator makes for each transaction signature | every case of the five files in `vectors/ed25519/` |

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

## Add a mode

Each mode is one module with one entry point,
`run(&[String]) -> Result<Report, String>`, and one line in `MODES` in
`src/main.rs`. The transaction parser's reference, `agave-transaction-view`
over `vectors/signed-tx.json`, is meant to be the second mode. `src/vectors.rs`
has the JSON and hex helpers.
