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
  lib/crypto-lib/       SmoothCryptoLib 0.2.1, a git submodule: the
                        SHA-512 of the signature checker                  exists
  lib/crypto-lib-pre-opt/  SmoothCryptoLib at an older commit, a git
                        submodule: its curve arithmetic                   exists
  src/account/          SodaAccount, SodaAccountFactory, ApprovalLib      planned
  src/sig/              the signature checker: SolanaSigChecker, its
                        parser SolanaMessage, and Ed25519                 exists
  src/lightclient/      AlpenglowLightClientV2                            planned
  src/verifier/         PublicationVerifier, FinalityOnlyVerifier         planned
  src/lib/              ShredMerkle, BLS helpers                          planned
  src/interfaces/       interfaces both sides of the build may import:
                        ISignatureChecker                                 exists
  test/*.t.sol          Foundry tests                                     exists
  test/sig/             Foundry tests of src/sig/                         exists
  test/prototype/       Foundry tests that pin the prototype              exists
  snapshots/            measured gas, written by the tests, committed     exists
  gas-baseline/         the gas figures a test compares the measured gas
                        with; edited by hand, committed                   exists
  fuzz-corpus/          the generated corpus of the signature checker's
                        differential test; git-ignored                    generated
  script/               deploy scripts: DeploySigChecker.s.sol            exists
  deployments/          one file per network: what is deployed where,
                        from which tag                                    exists
  abi/                  tracked build output                              planned
  spikes/               throwaway experiments, for example ed25519 gas    planned
  AlpenglowSim.sol      the prototype contracts                           exists
  test/*.mjs            the prototype's tests against a local node        exists
crates/
  shred-inclusion/      the prover: builds inclusion proofs from a ledger exists
  sig-oracle/           Rust reference for the signature checker's tests:
                        runs Solana's own code over the vectors, holds
                        the checker's rules written a second time, and
                        generates the corpus of the differential test     exists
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
  sig-fuzz.sh           the differential test of the signature checker
                        in one command                                    exists
  check-deployed-sig-checker.sh  runs every signed-tx vector against a
                        deployed checker with eth_call                    exists
  vectors/              the scripts that write vectors/, with their own
                        package.json; lib/ holds what they share          exists
docs/                 this page, the trust model, runbooks
  results/              measurements, one dated file each                 exists
```

## Which part lives where

| Part | Folder |
|---|---|
| Signature checker | `contracts/evm/src/sig/`, `contracts/evm/src/interfaces/ISignatureChecker.sol`, `crates/sig-oracle/`, `scripts/vectors/`, `scripts/sig-fuzz.sh` |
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
  pinned to a release tag and recorded in `contracts/evm/foundry.lock`. A
  library without tags is pinned to one commit. Clone with
  `--recurse-submodules`, or run `git submodule update --init --recursive`.
- **`contracts/evm/src/sig/` is compiled with other settings than the rest:**
  without the IR pipeline. Nothing outside it may import from it, and the
  build fails if a contract folder does. See "The signature checker's
  settings" in [contracts/evm/README.md](../contracts/evm/README.md).
- **`spec/` and `vectors/` are top level** because every part depends on them
  and several of them decide account addresses.
- **Generated vectors are written by a script in `scripts/vectors/`,** and
  that script has a `--check` mode that CI runs. A file in `vectors/` is
  either written by such a script or recorded, and
  [vectors/README.md](../vectors/README.md) says which. One file is written
  by `crates/sig-oracle` in place of a script: the sample of the signature
  checker's fuzz corpus, whose expected results need Solana's own crates.
  That tool has a check mode too, and CI runs it.
- **A large generated corpus is not committed.** `scripts/sig-fuzz.sh` writes
  the corpus of the differential test to `contracts/evm/fuzz-corpus/`, which
  is git-ignored. The generator, its seed and a small sample are committed,
  so anyone can write the same corpus again.
- **Build output is not committed,** with two exceptions: `contracts/evm/abi/`
  holds the ABI files other parts import, written by the build, and
  `contracts/evm/snapshots/` holds the gas the tests measured, so that a
  change shows up as a diff. `contracts/evm/gas-baseline/` is not build
  output: no tool writes it. It holds the figures a rise is measured
  against, and changes only in a commit that says why. Foundry writes
  to `contracts/evm/forge-out/` and `forge-cache/`; the prototype's
  `compile.mjs` writes to `contracts/evm/out/`. All three are git-ignored.
- **Package manager.** The prototype uses npm with one lock file per folder,
  and so does `scripts/vectors/`.
  The repository becomes one pnpm workspace in the pull request that adds the
  first shared package, because the relayer, the page and the SDK will import
  each other.

## What is never in the repository

Keys, tokens, `.env` files, private RPC addresses, node binaries and ledgers.
The local node's files live in `.alpenglow-node/`, which is git-ignored.
