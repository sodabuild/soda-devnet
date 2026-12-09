# EVM contracts

This folder holds the contracts on the destination chain. Two things live
here side by side:

- **The prototype.** `AlpenglowSim.sol` holds the Alpenglow light client and
  the SODA account that the `/alpenglow` page uses. The light client checks an
  Alpenglow finality certificate (a BLS12-381 aggregate signature) with the
  EIP-2537 precompiles.
- **The Foundry project.** New contracts go in `src/` and are built and tested
  with Foundry. Today `src/` holds the signature checker:
  `src/sig/SolanaSigChecker.sol`, its parser `src/sig/SolanaMessage.sol`, the
  ed25519 check `src/sig/Ed25519.sol`, and the interface
  `src/interfaces/ISignatureChecker.sol`. The other Foundry tests pin the
  prototype's behaviour.

The two have separate builds and never share an output folder:

| | Prototype build | Foundry build |
|---|---|---|
| Command | `npm run compile` | `forge build` |
| Compiles | `AlpenglowSim.sol` only | `src/`, `test/*.t.sol`, `script/`, and what they import |
| Compiler | solc-js 0.8.28, EVM `cancun`, via-IR, 200 runs, metadata on | solc 0.8.28, EVM `prague`, via-IR, 200 runs, metadata off. `src/sig/` is built without via-IR. |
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

2. Fetch the libraries. They are git submodules under `lib/`: `forge-std`,
   pinned to the tag `v1.17.0`, and two commits of SmoothCryptoLib (see
   [Libraries](#libraries)):

   ```bash
   git submodule update --init --recursive
   ```

   A fresh `git clone --recurse-submodules` does the same.

### Commands

Run these from `contracts/evm/`:

| Command | What it does |
|---|---|
| `forge build` | Compiles everything into `forge-out/` |
| `forge test` | Runs every `test/**/*.t.sol` on a local Prague EVM. No node, no key, no network. It also rewrites the two files in `snapshots/` with the gas it measured. |
| `FOUNDRY_PROFILE=ci forge test` | The same with 2,048 fuzz runs per test instead of 256, and a compiler warning fails the build. CI runs this. |
| `forge fmt` | Formats `src/`, `test/` and `script/` |
| `forge fmt --check` | Fails if a file is not formatted. CI runs this. |
| `bash ../../scripts/sig-fuzz.sh` | The differential test of the signature checker: generates 10,000 signed transactions with `crates/sig-oracle` and runs the contract over them. Needs cargo as well. CI runs this. See [The differential test](#the-differential-test). |

`forge fmt` skips `AlpenglowSim.sol` (`ignore` in `foundry.toml`), so
`forge fmt --check` never asks for the prototype to be reformatted. The
prototype keeps its current formatting until it is deleted.

### Where files go

| Path | What |
|---|---|
| `src/` | New contracts. See [docs/repo-layout.md](../../docs/repo-layout.md) for the folders inside it. |
| `src/sig/` | The signature checker: `SolanaSigChecker.sol`, `SolanaMessage.sol`, `Ed25519.sol`. Built without the IR pipeline. |
| `src/interfaces/` | Interfaces both sides of the build may import. Today: `ISignatureChecker.sol`. |
| `test/*.t.sol` | Foundry tests |
| `test/sig/` | Tests of `src/sig/`, and the three small contracts they reach the code through |
| `test/prototype/*.t.sol` | Foundry tests that pin the prototype. Delete each one in the pull request that deletes the prototype contract it tests. |
| `test/*.mjs`, `test/proto/` | The prototype's Node scripts. Foundry ignores them. |
| `lib/forge-std/` | The test library, a git submodule |
| `lib/crypto-lib/`, `lib/crypto-lib-pre-opt/` | SmoothCryptoLib at two commits, git submodules. See [Libraries](#libraries). |
| `snapshots/ed25519.json` | The measured gas of the ed25519 check. Written by `forge test`. Committed. |
| `snapshots/sig-checker.json` | The measured gas of the whole check. Written by `forge test`. Committed. |
| `gas-baseline/sig-checker.json` | The figures of 2026-12-08 that a test compares the measured gas with. Never written by a test. Committed. |
| `fuzz-corpus/` | The generated corpus of the differential test. Written by `scripts/sig-fuzz.sh`. Git-ignored. |
| `foundry.lock` | Records the tag or commit of each library. Committed. |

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
| `optimizer_runs` | `200` | See below. Decided for the signature checker by the owner on 2026-12-08. For the other contracts it is a default. |
| `via_ir` | `true` | The prototype does not compile without it: `SolanaLightClient.submitCertificate` fails with "stack too deep". It is also what `compile.mjs` uses, so gas numbers stay comparable. **`src/sig/` is the one exception:** see [The signature checker's settings](#the-signature-checkers-settings). |
| `bytecode_hash` | `none` | See below. Decided by the owner on 2026-12-08. |
| `cbor_metadata` | `false` | Same. |

**Optimizer runs.** A low number makes bytecode smaller and cheaper to deploy.
A high number makes each call cheaper. The parts pull in opposite directions:
an account is deployed once per owner and used a few times, and the signature
checker is deployed once and called on every approval. 200 is the compiler's
default and the value all the prototype's gas numbers were measured with. The
ed25519 gas experiment measured the check at 200 and at 1,000,000 runs: the
higher value saves 4% of the gas per check and adds 3,727 bytes of code. That
does not justify a second value, so the signature checker keeps 200 (decided
by the owner on 2026-12-08).

**No metadata.** By default the compiler appends a hash of the source files,
their paths and the settings to the bytecode. With that default, a fixed typo
in a comment in the account's source changes the account's creation code and
so moves every account address. Measured on the prototype's `SodaAccount`:
adding one comment line changes the creation code with the default and leaves
it identical with `bytecode_hash = "none"`. So the hash is turned off, and an
address then depends only on the compiled code. The cost: Sourcify cannot give
its exact match, which relies on that hash. Source verification on
Etherscan-style explorers is not affected. The owner decided on 2026-12-08 to
keep it off.

The `ci` profile inherits all of the above, the signature checker's exception
included. It only raises the fuzz runs and sets `deny = "warnings"`. `deny` is
not in the default profile because forge 1.10.0 does not write its build cache
when it is set, so every local build would start from nothing.

### The signature checker's settings

The signature checker and the ed25519 code it uses are compiled with
`via_ir = false`. Every other setting is the one in the table above. The
owner decided this on 2026-12-08. It is an address decision: the checker's
address is part of every account address. The lines are marked `ADDRESS` in
`foundry.toml`:

```toml
additional_compiler_profiles = [{ name = "sig", via_ir = false }]
compilation_restrictions = [
    { paths = "src/sig/**", via_ir = false },
    { paths = "lib/crypto-lib/**", via_ir = false },
    { paths = "lib/crypto-lib-pre-opt/**", via_ir = false },
    { paths = "src/{account,lightclient,verifier,lib}/**", via_ir = true },
    { paths = "AlpenglowSim.sol", via_ir = true },
]
```

The first line adds a second set of compiler settings, named `sig`. It is the
default profile with `via_ir` turned off and nothing else changed. The
restrictions say which files must be compiled which way. One `forge build`
then runs the compiler twice, once for each side.

Why the checker cannot use the project's setting, as measured in
[docs/results/2026-12-08-ed25519-gas.md](../../docs/results/2026-12-08-ed25519-gas.md):

- The curve code does not compile with `via_ir = true`: "too deep in the
  stack by 36 slots".
- The SHA-512 was measured through the IR pipeline on its own. A block then
  costs 663,000 gas in place of 42,000, and the contract around it grew to
  48,191 bytes, past the 24,576 a contract may have.

**What to know before you import from `src/sig/`.** forge compiles a file
together with everything it imports, with one set of settings. So a file that
imports from `src/sig/` is compiled without the IR pipeline too, wherever it
is. For the tests in `test/sig/` that is intended. For a contract whose
bytecode decides an address it would change the address without any sign.
The last two restrictions prevent that: if a file under `src/account/`,
`src/lightclient/`, `src/verifier/` or `src/lib/`, or the prototype, comes to
import from `src/sig/`, the build stops with

```
Error: Found incompatible settings restrictions:
src/account/... imports:
    src/sig/Ed25519.sol
```

Reach the checker through an interface in `src/interfaces/` instead. That
folder has no restriction, so both sides may import it. A test that needs the
account and the real checker together deploys the checker from its build
output with `vm.deployCode` and calls it through the interface.

`test/CompilerSettings.t.sol` reads the build output and fails if the
signature checker's code was built through the IR pipeline, or the prototype
and its tests without it. It also deploys a `src/sig/` contract from the
build output and calls it, from a test on the IR side.

Measured: the signature checker is 10,735 bytes of deployed code. The limit
is 24,576. `test/sig/Ed25519Caller.sol`, a contract with one function that
calls the ed25519 library and nothing else, is 8,161 bytes.

### The signature checker

`src/sig/SolanaSigChecker.sol` is the contract of the interface note
`spec/signature-checker.md`. It answers one
question: did this Solana key sign this Solana transaction, and what is the
hash of the memo in it?

```solidity
interface ISignatureChecker {
    // Reverts unless `signedTx` is a Solana transaction the note accepts and
    // `owner` signed it.
    // memoHash: keccak256 of the data of the one Memo instruction.
    // txHash:   keccak256 of all of `signedTx`.
    function check(bytes32 owner, bytes calldata signedTx)
        external view returns (bytes32 memoHash, bytes32 txHash);
}
```

The interface is `src/interfaces/ISignatureChecker.sol`. It also declares the
nineteen errors, one for each way a transaction can be refused. Each is a
custom error with no arguments, and the first rule that fails decides which.

The checker has no storage, no constructor arguments, no owner and no
settings. It emits nothing and calls nothing but the modexp precompile. Its
address will be part of every account address, and it cannot be changed after
deployment.

**Every transaction it has been tested on is synthetic.** No transaction
signed by a real wallet has been recorded yet. Rule 14 of the note, which
says what may stand beside the Memo instruction, is still subject to that
capture, and only the owner can make it.

**The parts.**

| File | Does |
|---|---|
| `SolanaMessage.sol` | Rules 1 to 19. Reads a legacy or version 0 transaction from calldata: the size limit, the signature count, the header, the keys, the instructions, no lookups, no bytes left over. Finds the one Memo instruction by the 32 bytes of its program key, allows at most one ComputeBudget instruction of each of the four kinds, each in its exact form, and finds the owner among the signer keys. |
| `SolanaSigChecker.sol` | Calls the parser, hashes the memo and the whole transaction, and checks the owner's signature over the message with `Ed25519.verify`: rule 20. |
| `Ed25519.sol` | The signature check. See [The ed25519 check](#the-ed25519-check). |

The parser reads the bytes once, from left to right, in the order section 6
of the note fixes. The header of `SolanaMessage.sol` lists that order. It
uses no assembly: every read is a checked calldata access behind the
parser's own length check, so a mistake in a length check could not turn
into a read past the end that returns zero bytes.

**Memory.** `Ed25519.verify` works above the free memory pointer and promises
to leave everything below it unchanged. `check` takes both hashes before the
signature check and reads nothing from memory after it, so no result depends
on what that check leaves behind. The one thing the checker has in memory is
the five-word struct the parser returns. `test/sig/SolanaSigCheckerMemory.t.sol`
puts that struct below, across, on and above the range the curve engine
writes to and fails if a byte of it changes.

**Gas.** `snapshots/sig-checker.json` holds the gas of one `check` for
seventeen synthetic transactions, on Prague and on Osaka: 435,189 gas for a
typical version 2 memo, 530,503 for the largest shape the page builds, and
590,124 for the most expensive accepted transaction found, 606,352 at the
Osaka price. Allow about 591,000 and 607,000: the gas test fails if a
measured check is above those figures. Reading the transaction is 2 to 6
percent of a check. The
tables, the split and what the numbers leave out are in
[docs/results/2026-12-08-sig-checker-gas.md](../../docs/results/2026-12-08-sig-checker-gas.md).

`gas-baseline/sig-checker.json` holds the same figures as of 2026-12-08, and
the gas test fails if a figure it measures is more than 5 percent above its
baseline or has none. The snapshot moves with every change. The baseline
moves only when someone edits it, in a commit that says why:

```bash
cp snapshots/sig-checker.json gas-baseline/sig-checker.json
```

**The bytecode scan.** `test/sig/SolanaSigCheckerBytecode.t.sol` reads the
compiled code one instruction at a time and fails on SLOAD, SSTORE, CREATE,
CREATE2, CALL, CALLCODE, DELEGATECALL, SELFDESTRUCT and on any opcode that is
not one of the 36 the checker needs. Each STATICCALL must be directly
preceded by `PUSH1 0x05` and the gas argument, with no JUMPDEST between, so
its target is the modexp precompile on every path. A recorded run confirms
it: six calls, all to address 5, and no storage access.

**Not audited.** The results document lists what was tested and what is not
done.

#### The differential test

```bash
bash scripts/sig-fuzz.sh            # from the repository root: 10,000 cases
bash scripts/sig-fuzz.sh 50000 7    # 50,000 cases of seed 7
npm run sig:fuzz                    # the same as the first
```

`crates/sig-oracle` generates signed transactions from a seed: valid ones in
every shape the checker allows, and changed copies of them under 29 kinds of
change. For each it works out, from the bytes alone, what Solana's own code
says (`agave-transaction-view` 10.1.0 and `solana-signature` 3.6.0) and what
the checker's rules say, written a second time in Rust. It stops if those
rules accept a case Solana rejects, or reject one Solana accepts without a
rule of the note that explains it. Then `test_theWholeCorpus` runs the
contract over every case and fails if the contract does not give exactly
that answer.

The corpus is written to `fuzz-corpus/`, which is git-ignored. The same
count and seed always give the same file. The first 200 cases of the default
seed, 20261208, are committed as `vectors/signed-tx-fuzz-sample.jsonl` and
run with every `forge test`. Without `scripts/sig-fuzz.sh`, forge reports
`test_theWholeCorpus` as skipped.

### The ed25519 check

`src/sig/Ed25519.sol` is an internal library: its code becomes part of the
contract that calls it, and it calls nothing but the modexp precompile. It
checks one signature under the rule Solana applies to transaction signatures,
`Signature::verify` of `solana-signature` 3.6.0, which is `verify_strict`.
The file's header states the rule, each condition and where it is checked.

```solidity
// The signed bytes in calldata. For a Solana transaction: everything after
// the signatures.
function verify(bytes32 publicKey, bytes32 r, bytes32 s, bytes calldata message)
    internal view returns (bool ok);

// The same for a message in memory. The message is not changed.
function verifyMemory(bytes32 publicKey, bytes32 r, bytes32 s, bytes memory message)
    internal view returns (bool ok);

// True for the fourteen keys the library refuses.
function refusesKey(bytes32 publicKey) internal pure returns (bool);
```

`publicKey` is the 32-byte Solana key. `r` and `s` are the two halves of the
64-byte signature. A bad signature gives `false`. The functions do not revert,
except when they run out of gas.

**It never accepts what Solana rejects.** It rejects two kinds of signature
that Solana accepts:

- a key whose `y` is written as `p` or more. Nobody holds a secret for such a
  point;
- fourteen keys whose secrets are public: `[k]B` for ten small fractions `k`,
  and four of those with the point of order 2 added. The curve engine goes
  wrong for them. `refusesKey` lists them.

**Memory.** Both functions are safe to call with memory in any state. On
return the free memory pointer is where it was at entry, every byte below it
is unchanged, and the memory at and above it is unspecified. The result does
not depend on what the memory above the pointer held. This needs
saying because the curve engine underneath writes six words at the fixed
address `0x880` and leaves the pointer at `0x880`; the library saves and
restores around it. The argument is in the file's header under "Memory", and
`test/sig/Ed25519Memory.t.sol` tests it.

The library works in the memory above the caller's free memory pointer: about
4,600 bytes for the engine, and about 8,000 bytes plus the message length for
the hash.

**Gas.** `snapshots/ed25519.json` holds the gas of one check for seven
synthetic Solana transactions, for messages of one to nine SHA-512 blocks and
for sixteen keys, on Prague and on Osaka. 425,952 gas for a typical version 2
memo on Prague; about 214,300 + 42,000 for each SHA-512 block. The method and
the tables are in
[docs/results/2026-12-08-ed25519-gas.md](../../docs/results/2026-12-08-ed25519-gas.md).
`forge test` rewrites the file, and CI fails if it then differs from the
committed one.

**Not audited.** The same document lists what was tested and the risks that
are still open. An outside review before the frozen deployment is
recommended and has no budget today.

### Libraries

| Folder | Repository | Pinned to | Used for | Import as |
|---|---|---|---|---|
| `lib/forge-std` | `foundry-rs/forge-std` | tag `v1.17.0`, `f3dae6e6ee381f25eb6a246f7da9b85c91a68219` | the tests | `forge-std/` |
| `lib/crypto-lib-pre-opt` | `get-smooth/crypto-lib` | commit `d714e9824e2e2e44be3c8fd498e0de651ddc9425` (2024-12-14) | the curve arithmetic of `Ed25519.sol` | `scl-curve/` |
| `lib/crypto-lib` | `get-smooth/crypto-lib` | commit `5d261bd33446a6eb974f4478e36ff7dacf924120` (2026-11-17, version 0.2.1) | the SHA-512 of `Ed25519.sol`, and nothing else | `scl-sha512/` |

The two SmoothCryptoLib folders are the same repository at two commits. They
are pinned to commits because the repository has no tags. The owner chose
this pair on 2026-12-08: the older curve code is, as far as dates and file
history show, what the library's 2024 Veridise review covered, and of the new
code only the SHA-512 is kept, which can be compared with a reference on
every input. The reasons, the numbers and the limits of that "as far as" are
in the results document.

`scl-sha512/` maps to the `hash/` folder of the newer copy only, so the newer
copy's curve code cannot be imported under that name. A defect was found in
the multiplication of version 0.2.1. It is being reported to the library's
maintainers, and this project does not use that code.

What `Ed25519.sol` uses, and nothing more:

| From | Function or value | In |
|---|---|---|
| `scl-curve/` | `ecGenMulmuladdB4W` | `elliptic/SCL_mulmuladdX_fullgenW.sol` |
| `scl-curve/` | `SCL_EIP6565.Edwards2WeierStrass`, `SCL_EIP6565.WeierStrass2Edwards` | `lib/libSCL_EIP6565.sol` |
| `scl-curve/` | `ModInv`, through the two functions above | `modular/SCL_modular.sol` |
| `scl-curve/` | the constants `p`, `a`, `gx`, `gy` | `fields/SCL_wei25519.sol` |
| `scl-sha512/` | `SCL_sha512.sha512` | `SCL_sha512.sol` |

**Never call the library's own `SCL_EIP6565.Verify` or `Verify_LE`.** They
take the key's curve coordinates from the caller without checking them and
make none of Solana's small-order checks. The results document shows both.

The compiler also reads the files those five import, 16 library files in all.
None of their code is in the bytecode.

Licences, read from the pinned commits:

| What | Licence | Where it says so |
|---|---|---|
| `forge-std` | MIT or Apache-2.0 | `LICENSE-MIT`, `LICENSE-APACHE` |
| SmoothCryptoLib, both commits | MIT, "Copyright (c) 2024 Renaud Dubois" | `LICENSE` (the same file in both, SHA-256 `3d1d72d1…aadb`), and `SPDX-License-Identifier: MIT` in every file listed above |
| `external/sha512/LibBytes.sol`, in both | Its SPDX line says MIT. Its header says "Copyright 2018 ZeroEx Intl." and Apache-2.0. | The file itself |

`LibBytes.sol` is read by the compiler because `SCL_sha512.sol` imports
`Sha2Ext.sol`, which imports it. No function of `LibBytes.sol` or
`Sha2Ext.sol` is called by `Ed25519.sol`, so none of their code is deployed.
The two labels in that file disagree; both licences allow this use.

One risk of pinning commits in someone else's repository: if that history is
rewritten, a pinned commit can stop being fetchable, and a fresh clone of
this repository then cannot build the checker. The results document notes
that the commits this library's 2024 audit report names are not in its public
history. Both pinned commits are on its `main` branch today. Before the
checker is frozen, mirror the repository under the project's own account and
point `.gitmodules` at the mirror.

### What the tests cover today

The tests in `test/prototype/` pin the prototype before the rewrite. They do
not describe the new design.

| File | What it checks |
|---|---|
| `test/prototype/PrototypeAccount.t.sol` | `SodaAccount.execute`: the approved call is made from the account; a wrong nonce, a replay, a passed deadline, a block that is not final, a changed field, another chain, another account and a failed target call are all refused, and a refused call leaves the nonce unchanged. `SodaAccountFactory`: `accountAddress` equals the deployed address and follows the CREATE2 rule; it changes with the owner, the path and the light client. |
| `test/prototype/PrototypeMerkle.t.sol` | `Merkle.verify` against a fixed four-leaf tree worked out with `cast keccak`: every leaf is accepted; a changed leaf, sibling or root is refused. Fuzz tests repeat this on random eight-leaf trees. |
| `test/Toolchain.t.sol` | The tests run on a Prague EVM: three BLS12-381 precompiles answer. |
| `test/CompilerSettings.t.sol` | Each contract was built with the settings `foundry.toml` means it to have: the prototype and its tests through the IR pipeline, `src/sig/` and its tests without it, and everything with solc 0.8.28, `prague`, 200 runs and no metadata. A test on the IR side deploys the signature checker from the build output and calls it through `ISignatureChecker`. |
| `test/sig/Ed25519.t.sol` | `Ed25519.verify` on every case of `vectors/ed25519/`: 176 signatures with the answer of Solana's own code next to each. The refused keys are exactly the list the vector script derives. What the curve code would accept without the refused-key check and without the check for the identity. A key that is not on the curve is refused by the point decoding, and the decoding agrees with the curve equation for random `y`. Fuzz: a fresh signature is accepted, any one changed bit is rejected, random bytes are rejected without a revert. |
| `test/sig/Ed25519Memory.t.sol` | The memory guarantee above, with the caller's memory ending below, inside and above the range the engine writes to, with a pointer that is not a multiple of 32 and with dirty memory above it; for valid signatures and for each kind of rejection; and as a fuzz test. Also the engine alone, to show what the guard is for. |
| `test/sig/Sha512.t.sol` | The SHA-512 against `@noble/hashes` for every message length from 0 to 1,152 bytes and for 156 messages of one repeated byte, and against NIST for the three examples of FIPS 180-2 and 149 messages of its validation program (`vectors/sha512/`). |
| `test/sig/Ed25519Gas.t.sol` | Measures the gas and the code size and writes `snapshots/ed25519.json`. |
| `test/sig/SolanaSigChecker.t.sol` | `check` on every vector of `vectors/signed-tx.json`: 144 signed transactions, each with its two hashes or the exact four bytes of its error. The worked example of the note with the values the note prints. The memo hash against the approval ids of `vectors/approval.json`. Every strict prefix of three accepted transactions. Each of the 256 bits of the owner key, the Memo key and the ComputeBudget key, with the error a changed bit must give. Fuzz: bytes after the message, one changed bit, a changed bit in another signer's signature, and random bytes, which must give a named error and never a panic. |
| `test/sig/SolanaMessage.t.sol` | The parser on every value of its small fields: every one-byte and two-byte form of a length in place of the data length of the worked example, 32,896 transactions; every value of each one-byte field; rule 13 for every key count from 1 to 127 with the offending index at each place of the list. |
| `test/sig/SolanaSigCheckerMemory.t.sol` | The parser's data across the signature check: the struct the parser returns, a copy of the memo and the caller's other memory must be unchanged, and `check` must give the same result, with memory in sixty states. |
| `test/sig/SolanaSigCheckerBytecode.t.sol` | The scan of the checker's bytecode, and a recorded run of the accounts it touches. |
| `test/sig/SolanaSigCheckerCorpus.t.sol` | The differential test: the committed sample of 200 generated cases, and the large corpus when `scripts/sig-fuzz.sh` has made one. |
| `test/sig/SolanaSigCheckerGas.t.sol` | Measures the gas of the whole check and the code size, writes `snapshots/sig-checker.json`, and fails if a figure is more than 5 percent above `gas-baseline/sig-checker.json`, or if a whole check is above the most the documents state: 591,000 gas on Prague and 607,000 on Osaka. |

`test/sig/Ed25519Caller.sol`, `test/sig/Ed25519Probe.sol` and
`test/sig/SolanaSigCheckerProbe.sol` are test code: the first is the smallest
contract that calls the ed25519 library, the second opens its inside to the
tests, and the third is the checker with more ways in: the parser alone, the
check without its signature rule, and the whole check from a frame whose
memory was prepared.

The test data is written by `scripts/vectors/` at the repository root, and
`crates/sig-oracle` runs Solana's own code over it. See
[vectors/README.md](../../vectors/README.md).

The account reads one function of the light client, `finalized(blockId)`. The
prototype tests replace the light client with a small mock that returns a
root the test sets. No BLS certificate is checked in these tests; the `*.mjs`
tests below do that against a real node.

### Deploy the signature checker

`script/DeploySigChecker.s.sol` deploys `SolanaSigChecker` through the standard
CREATE2 factory (`0x4e59b44847b379578588920cA78FbF26c0B4956C`) with a zero
salt. The address depends only on the checker's bytecode, so it is the same on
every chain that has the factory: `0xe77dC2F89c9726851d288DAeb1f9BF2ed501840c`
for this build. `test/script/DeploySigChecker.t.sol` pins it; if that test
fails, the bytecode changed, every account address moves, and the address
rule of [CONTRIBUTING.md](../../CONTRIBUTING.md) applies.

```bash
# Predict the address and check the build. Sends nothing.
forge script script/DeploySigChecker.s.sol

# Deploy. Run from the tagged commit named in deployments/<network>.json.
forge script script/DeploySigChecker.s.sol --rpc-url <url> --private-key <key> --broadcast

# Check a deployment: every case of vectors/signed-tx.json through eth_call.
bash ../../scripts/check-deployed-sig-checker.sh <url> <address>
```

The script never deploys twice. If code is already at the address it only
checks it. Either way it fails unless the code there is byte for byte this
build's and the worked example of the note gives the hashes the note prints.
The checker has no owner, so the deployer key gets no rights over it.

`deployments/<network>.json` records each deployment: the address, the init
and runtime code hashes, the tag it was built from, and the deployment
transaction. Every deployment so far is a preview: the note is a draft, and
a change to its rules gives a new address.

### Add or update a library

```bash
forge install <owner>/<repo>@tag=<tag>
```

Pin a release tag, never a branch. Where a repository has no tags, pin one
commit: `git submodule add <url> lib/<name>`, check that commit out inside
it, and add it to `foundry.lock` as `"lib/<name>": { "rev": "<commit>" }`.
Commit `.gitmodules`, the submodule and `foundry.lock` together. Add the
import path to `remappings` in `foundry.toml`; automatic remappings are
turned off so that a new folder cannot change how an import resolves. Read
the library's licence file and add it to the table under
[Libraries](#libraries).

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
