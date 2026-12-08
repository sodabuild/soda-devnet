# Repository layout

This page says where each part of the SODA testnet lives. Folders marked
"planned" do not exist yet. A folder is created by the pull request that adds
its first code, so the tree never holds empty placeholders.

## Target layout

```
spec/                 interface notes that the parts are built against
vectors/              test data shared by Solidity, TypeScript and Rust
contracts/evm/        the contracts on the destination chain
  foundry.toml          Foundry project; its compiler settings decide
                        account addresses                                 exists
  lib/forge-std/        Foundry's test library, a git submodule           exists
  src/account/          SodaAccount, SodaAccountFactory, ApprovalLib      planned
  src/sig/              SolanaSigChecker, SolanaMessage                   planned
  src/lightclient/      AlpenglowLightClientV2                            planned
  src/verifier/         PublicationVerifier, FinalityOnlyVerifier         planned
  src/lib/              ShredMerkle, BLS helpers                          planned
  src/interfaces/                                                         planned
  test/*.t.sol          Foundry tests                                     exists
  test/prototype/       Foundry tests that pin the prototype              exists
  script/ abi/          deploy scripts, tracked build output              planned
  spikes/               throwaway experiments, for example ed25519 gas    planned
  AlpenglowSim.sol      the prototype contracts                           exists
  test/*.mjs            the prototype's tests against a local node        exists
crates/
  shred-inclusion/      the prover: builds inclusion proofs from a ledger exists
  sig-oracle/           Rust reference for signature comparison tests     planned
packages/
  sdk/                  approval builder, address prediction, encoders    planned
  cert-stream/          certificate stream client, validator-list reader  planned
apps/
  web/                  the demo page                                     exists
  relayer/              carries certificates, proofs and calls            planned
  set-poster/           posts each epoch's validator list                 planned
infra/
  node-devnet/          our Solana devnet node and its plugin             planned
  compose/              Docker files for the services                     planned
scripts/              alpenglow-local-node.sh, the local node             exists
docs/                 this page, the trust model, runbooks
```

## Which part lives where

| Part | Folder |
|---|---|
| Signature checker | `contracts/evm/src/sig/`, `crates/sig-oracle/` |
| SODA account and factory | `contracts/evm/src/account/` |
| Light client, version 2 | `contracts/evm/src/lightclient/` |
| Publication verifier | `contracts/evm/src/verifier/`, `contracts/evm/src/lib/` |
| Node and prover | `infra/node-devnet/`, `crates/shred-inclusion/` |
| Certificate stream | `packages/cert-stream/` |
| Web page and SDK | `apps/web/`, `packages/sdk/` |
| Relayer | `apps/relayer/` |
| Set posters | `apps/set-poster/` |

## Rules

- **The prototype stays where it is until it is replaced.** `AlpenglowSim.sol`,
  its test scripts and the current page keep working while the new parts are
  built beside them. When a new part replaces a prototype file, the same pull
  request deletes that file. Nothing is moved into a "legacy" folder: the
  scripts find each other by relative path, and a move would break them for no
  gain.
- **New contract code goes under `contracts/evm/src/`.** It is built and tested
  with Foundry, with the settings in `contracts/evm/foundry.toml`. Its tests
  are `*.t.sol` files under `contracts/evm/test/`. The prototype keeps its own
  `compile.mjs`, and Foundry compiles the prototype only to test it.
- **Tests that pin the prototype live in `contracts/evm/test/prototype/`.**
  The pull request that deletes a prototype contract deletes its tests there.
- **Solidity libraries are git submodules under `contracts/evm/lib/`,** each
  pinned to a release tag and recorded in `contracts/evm/foundry.lock`. Clone
  with `--recurse-submodules`, or run `git submodule update --init --recursive`.
- **`spec/` and `vectors/` are top level** because every part depends on them
  and several of them decide account addresses.
- **Build output is not committed,** with one exception: `contracts/evm/abi/`
  holds the ABI files other parts import, written by the build. Foundry writes
  to `contracts/evm/forge-out/` and `forge-cache/`; the prototype's
  `compile.mjs` writes to `contracts/evm/out/`. All three are git-ignored.
- **Package manager.** The prototype uses npm with one lock file per folder.
  The repository becomes one pnpm workspace in the pull request that adds the
  first shared package, because the relayer, the page and the SDK will import
  each other.

## What is never in the repository

Keys, tokens, `.env` files, private RPC addresses, node binaries and ledgers.
The local node's files live in `.alpenglow-node/`, which is git-ignored.
