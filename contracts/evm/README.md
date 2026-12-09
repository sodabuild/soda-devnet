# EVM contracts

This folder holds the contracts on the destination chain. Two things live
here side by side:

- **The prototype.** `AlpenglowSim.sol` holds the Alpenglow light client and
  the SODA account that the `/alpenglow` page uses. The light client checks an
  Alpenglow finality certificate (a BLS12-381 aggregate signature) with the
  EIP-2537 precompiles.
- **The Foundry project.** New contracts go in `src/` and are built and tested
  with Foundry. `src/` is created by the pull request that adds the first
  contract. Today the Foundry tests pin the prototype's behaviour.

The two have separate builds and never share an output folder:

| | Prototype build | Foundry build |
|---|---|---|
| Command | `npm run compile` | `forge build` |
| Compiles | `AlpenglowSim.sol` only | `src/`, `test/*.t.sol`, `script/`, and what they import |
| Compiler | solc-js 0.8.28, EVM `cancun`, via-IR, 200 runs, metadata on | solc 0.8.28, EVM `prague`, via-IR, 200 runs, metadata off |
| Output | `out/AlpenglowSim.json` | `forge-out/`, cache in `forge-cache/` |
| Used by | the page's deploy script and the `test/*.mjs` scripts | `forge test`, and later the deploy scripts |

All three output folders are git-ignored. Foundry compiles the prototype only
to test it. Its bytecode there differs from `out/AlpenglowSim.json`, and the
prototype is still deployed from `out/AlpenglowSim.json`.

## Foundry

### Set up

1. Install Foundry **v1.10.0**, the version CI uses:

   ```bash
   curl -L https://foundry.paradigm.xyz | bash
   foundryup --install v1.10.0
   forge --version    # forge Version: 1.10.0
   ```

2. Fetch the test library. `forge-std` is a git submodule at
   `lib/forge-std`, pinned to the tag `v1.17.0`:

   ```bash
   git submodule update --init --recursive
   ```

   A fresh `git clone --recurse-submodules` does the same.

### Commands

Run these from `contracts/evm/`:

| Command | What it does |
|---|---|
| `forge build` | Compiles everything into `forge-out/` |
| `forge test` | Runs every `test/**/*.t.sol` on a local Prague EVM. No node, no key, no network. |
| `FOUNDRY_PROFILE=ci forge test` | The same with 2,048 fuzz runs per test instead of 256, and a compiler warning fails the build. CI runs this. |
| `forge fmt` | Formats `src/`, `test/` and `script/` |
| `forge fmt --check` | Fails if a file is not formatted. CI runs this. |

`forge fmt` skips `AlpenglowSim.sol` (`ignore` in `foundry.toml`), so
`forge fmt --check` never asks for the prototype to be reformatted. The
prototype keeps its current formatting until it is deleted.

### Where files go

| Path | What |
|---|---|
| `src/` | New contracts. See [docs/repo-layout.md](../../docs/repo-layout.md) for the folders inside it. |
| `test/*.t.sol` | Foundry tests |
| `test/prototype/*.t.sol` | Foundry tests that pin the prototype. Delete each one in the pull request that deletes the prototype contract it tests. |
| `test/*.mjs`, `test/proto/` | The prototype's Node scripts. Foundry ignores them. |
| `lib/forge-std/` | The test library, a git submodule |
| `foundry.lock` | Written by `forge install`. Records the tag and commit of each library. Committed. |

### Compiler settings

The settings in `foundry.toml` decide the bytecode of every contract. An
account's address is computed from the account's creation code, so **changing
any of these moves every account address.** The lines are marked `ADDRESS` in
`foundry.toml`. A change to one follows the "address change" rule in
[CONTRIBUTING.md](../../CONTRIBUTING.md).

| Setting | Value | Why |
|---|---|---|
| `solc` | `0.8.28`, exact | The version the prototype was written and measured with. `auto_detect_solc = false`, so no other version is ever picked. |
| `evm_version` | `prague` | The light client calls the BLS12-381 precompiles (EIP-2537), which exist from Prague on. The tests also run on this EVM. `test/Toolchain.t.sol` fails if this is lowered. |
| `optimizer` | on | |
| `optimizer_runs` | `200` | See below. **A default, not yet confirmed by the owner.** |
| `via_ir` | `true` | The prototype does not compile without it: `SolanaLightClient.submitCertificate` fails with "stack too deep". It is also what `compile.mjs` uses, so gas numbers stay comparable. |
| `bytecode_hash` | `none` | See below. **A default, not yet confirmed by the owner.** |
| `cbor_metadata` | `false` | Same. |

**Optimizer runs.** A low number makes bytecode smaller and cheaper to deploy.
A high number makes each call cheaper. The parts pull in opposite directions:
an account is deployed once per owner and used a few times, and the signature
checker is deployed once and called on every approval. 200 is the compiler's
default and the value all the prototype's gas numbers were measured with. The
ed25519 gas spike measures the checker at this value. If it shows a different
value is worth it, change it before SDK version 1, because the change moves
every account.

**No metadata.** By default the compiler appends a hash of the source files,
their paths and the settings to the bytecode. With that default, a fixed typo
in a comment in the account's source changes the account's creation code and
so moves every account address. Measured on the prototype's `SodaAccount`:
adding one comment line changes the creation code with the default and leaves
it identical with `bytecode_hash = "none"`. So the hash is turned off, and an
address then depends only on the compiled code. The cost: Sourcify cannot give
its exact match, which relies on that hash. Source verification on
Etherscan-style explorers is not affected.

The `ci` profile inherits all of the above. It only raises the fuzz runs and
sets `deny = "warnings"`. `deny` is not in the default profile because forge
1.10.0 does not write its build cache when it is set, so every local build
would start from nothing.

### What the tests cover today

These tests pin the prototype before the rewrite. They do not describe the new
design.

| File | What it checks |
|---|---|
| `test/prototype/PrototypeAccount.t.sol` | `SodaAccount.execute`: the approved call is made from the account; a wrong nonce, a replay, a passed deadline, a block that is not final, a changed field, another chain, another account and a failed target call are all refused, and a refused call leaves the nonce unchanged. `SodaAccountFactory`: `accountAddress` equals the deployed address and follows the CREATE2 rule; it changes with the owner, the path and the light client. |
| `test/prototype/PrototypeMerkle.t.sol` | `Merkle.verify` against a fixed four-leaf tree worked out with `cast keccak`: every leaf is accepted; a changed leaf, sibling or root is refused. Fuzz tests repeat this on random eight-leaf trees. |
| `test/Toolchain.t.sol` | The tests run on a Prague EVM: three BLS12-381 precompiles answer. |

The account reads one function of the light client, `finalized(blockId)`. The
tests replace the light client with a small mock that returns a root the test
sets. No BLS certificate is checked in these tests; the `*.mjs` tests below do
that against a real node.

### Add or update a library

```bash
forge install <owner>/<repo>@tag=<tag>
```

Pin a release tag, never a branch. Commit `.gitmodules`, the submodule and
`foundry.lock` together. Add the import path to `remappings` in
`foundry.toml`; automatic remappings are turned off so that a new folder
cannot change how an import resolves.

## Prototype build

From the repo root:

```bash
npm run evm:compile
```

The output goes to `contracts/evm/out/AlpenglowSim.json`, which is git-ignored.
`apps/web/scripts/alpenglow-deploy.ts` reads it.

## Prototype tests against a local node

These tests run against a local Alpenglow node and one destination chain. CI
does not run them, because they need the node and a funded testnet key.
`test:negative` and `test:e2e` take Base Sepolia by default, or BNB Smart
Chain testnet with `DEST=bsc-testnet`; the destinations are listed in
`test/dests.mjs`, which reads `ALPENGLOW_BASE_RPC_URL` / `ALPENGLOW_BSC_RPC_URL`
from the shell or the repo-root `.env` and otherwise uses public RPCs.
`test:inclusion-onchain` runs on Base Sepolia only.

1. Start the local node: `npm run alpenglow:node` (from the repo root). It reads its binaries and
   ledger from `.alpenglow-node/` (git-ignored).
2. Build the inclusion tool:
   `cargo build --release --manifest-path crates/shred-inclusion/Cargo.toml`.
3. Put `SEPOLIA_FUNDER_KEY` in the repo-root `.env`. The key pays gas on the
   destination chain, so it needs Base Sepolia ETH or BNB testnet tBNB. Never
   commit it.
4. Run the tests from this folder:

| Command | What it checks |
|---|---|
| `npm run test:negative` | The light client accepts a real certificate and rejects four tampered ones |
| `npm run test:inclusion` | A shred inclusion proof reaches the certified `block_id` |
| `npm run test:inclusion-onchain` | The contract checks that proof on-chain and rejects a tampered one |
| `npm run test:e2e` | Full flow: a Solana approval, a real certificate, then a deposit from the SODA account (Aave V3 on Base Sepolia, Venus on BNB Smart Chain testnet) |

`local-cert.mjs` is a shared helper. It reads the validator set and the
certificates from the node. `LOCAL_RPC` and `LOCAL_GRPC` override the node
addresses. `INCLUSION_TOOL` overrides the path to the inclusion tool.

Results go to `out/`. `test:e2e` deploys on its first run per destination
(`out/local-deployment.<dest>.json`) and reuses the deployment after. Pass
`--redeploy` to deploy again. The web app reads the same addresses from
`apps/web/lib/alpenglow/local-deployment.json`; `node sync-web-deployment.mjs`
copies them there after a deploy.
