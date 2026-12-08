# Contributing

This repository holds the SODA testnet: a Solana wallet approves an action,
and contracts on another chain check that approval and carry it out. The
contracts cannot be upgraded after deployment, so the process below is strict
on purpose.

Read [docs/repo-layout.md](docs/repo-layout.md) first. It says where each part
lives.

## Branches

- `main` is the release line. It must always pass CI. Nobody pushes to it
  directly.
- Do all work on a short-lived branch and merge it through a pull request.

| Prefix | Use it for |
|---|---|
| `feat/` | New behaviour, for example `feat/account-cancel` |
| `fix/` | A bug fix |
| `test/` | Tests or fixtures only |
| `docs/` | Documentation only |
| `chore/` | Tooling, CI, dependencies, repository structure |
| `spike/` | A throwaway experiment. It is not merged; its results are. |

Keep a branch to one part of the system where you can. A change that touches
an interface and its callers is the exception.

## Commits

Use [Conventional Commits](https://www.conventionalcommits.org), with the part
as the scope:

```
feat(account): add cancel approvals
fix(light-client): accept signer bitmaps shorter than the set
test(sig-checker): add small-order point vectors
```

Scopes: `account`, `sig-checker`, `light-client`, `verifier`, `prover`,
`cert-stream`, `sdk`, `web`, `relayer`, `set-poster`, `infra`, `spec`, `ci`.

## Pull requests

1. Open the pull request against `main`. Fill in the template.
2. CI must pass.
3. The other maintainer reviews it. Nobody merges their own change unreviewed.
4. Squash and merge. The squash title follows the commit format above.

Keep pull requests small. A reviewer should be able to read one in a sitting.

## Rules specific to this repository

**Interfaces change first, in their own pull request.** The notes in `spec/`
define how the parts meet. Change the note, get it reviewed, then change code.

**Shared test data lives in `vectors/`.** Solidity, TypeScript and Rust tests
all read the same files. Do not keep a private copy of a vector in a package.

**Say when a change moves account addresses.** An account's address depends on
the account code, the signature checker, the approval format and the compiler
settings. The compiler settings are the lines marked `ADDRESS` in
`contracts/evm/foundry.toml`. The signature checker's code is everything
under `contracts/evm/src/sig/` and the two library commits it imports, pinned
in `contracts/evm/foundry.lock`. A change to its code shows up as a changed
`runtime-bytes` or gas figure in `contracts/evm/snapshots/sig-checker.json`. If your change touches any of them, say so in
the pull request and add the `address-change` label. After SDK version 1 is released, such a change
needs both maintainers to agree in writing.

**Test before you deploy.** A deployed contract cannot be fixed. Fuzz and
negative tests for a contract must pass in CI before its deployment script
runs against a public network.

**Never commit secrets.** Keys, tokens and private RPC addresses come from
environment variables. `.env` files are git-ignored. Result files and logs must
not contain an endpoint address or a token. Use testnet keys only.

**Name what is trusted.** If a change leaves a step trusted instead of proven,
or adds a trusted key, say so in the pull request and in the docs.

## Checks to run before you push

These are the checks CI runs today:

```bash
# The prototype contracts still compile.
npm --prefix contracts/evm ci && npm --prefix contracts/evm run compile

# The Foundry project: formatting, build, tests. The tests rewrite
# contracts/evm/snapshots/; the last command fails if the measured gas is not
# the committed gas. A test fails before that if a figure of the signature
# checker is more than 5 percent above contracts/evm/gas-baseline/.
git submodule update --init --recursive
(cd contracts/evm && forge fmt --check && FOUNDRY_PROFILE=ci forge build && FOUNDRY_PROFILE=ci forge test \
  && git diff --exit-code -- snapshots)

# The generated files in vectors/ are what their scripts write.
npm --prefix scripts/vectors ci && npm --prefix scripts/vectors run check

# Solana's own code agrees with the vectors: the signature check with the
# ed25519 vectors, the parser and the signature check with the signed
# transactions. And the committed fuzz sample is what the generator writes.
(cd crates/sig-oracle && cargo fmt --check && cargo test --locked \
  && cargo run --release --locked -- ed25519 ../../vectors/ed25519 \
  && cargo run --release --locked -- tx ../../vectors/signed-tx.json \
  && cargo run --release --locked -- fuzz check 200 ../../vectors/signed-tx-fuzz-sample.jsonl)

# The differential test of the signature checker: 10,000 generated
# transactions, the contract against Solana's own code and the rules written
# in Rust. About 15 seconds once both tools are built.
bash scripts/sig-fuzz.sh

# The web app type-checks.
npm --prefix apps/web ci && (cd apps/web && npx tsc --noEmit)
```

The Foundry checks need Foundry v1.10.0, the version CI installs. The Rust
check uses the toolchain named in `crates/sig-oracle/rust-toolchain.toml`.
Run `forge fmt` in `contracts/evm/` to fix formatting. The `ci` profile runs more
fuzz cases and fails the build on a compiler warning. Plain `forge test` is
faster while you work.

The Foundry tests are the `*.t.sol` files in `contracts/evm/test/`. They need
no node, no key and no network. The `*.mjs` scripts in the same folder need a
local Alpenglow node and a funded testnet key, so CI does not run them. See
[contracts/evm/README.md](contracts/evm/README.md) for both.

New parts add their own CI job in the same pull request that adds their first
test.

## Releases and deployments

- A release is a tag on `main`: `v0.1.0`, `v0.2.0`, and so on.
- Every deployment to a public network is made from a tagged commit, by its
  script, and its addresses are committed in the same pull request.
- Preview deployments are labelled as previews on the page and in the docs.
  Nobody should rely on a preview address.
