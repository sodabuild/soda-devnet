# The signature checker on Base Sepolia

Date: 2026-12-09. A preview deployment of `SolanaSigChecker`, built from tag
`v0.1.0-preview.1`, and the first gas figures from a real chain. Nobody
should rely on this address: the note is a draft, and a change to its rules
gives a new address.

## The deployment

| | |
|---|---|
| Network | Base Sepolia, chain id 84532 |
| Address | `0xe77dC2F89c9726851d288DAeb1f9BF2ed501840c` |
| Built from | tag `v0.1.0-preview.1` |
| Deployed by | `contracts/evm/script/DeploySigChecker.s.sol`, through the CREATE2 factory `0x4e59b44847b379578588920cA78FbF26c0B4956C`, salt zero |
| Transaction | [`0x1f8bc2e2...6d50e7`](https://sepolia.basescan.org/tx/0x1f8bc2e2b5e4869782392082c96cfb2206f50b81fa2b4361d5aa05452c6d50e7), block 69,387,477 |
| Deployment gas | 2,377,637 |
| Runtime code | 10,735 bytes, keccak256 `0xddad709af047d37924431fdecb5713d7e02d25b3b7cbf6b5fa26cbd6f9a7f4e1` |

The address is the one the script predicted before the deployment and the one
`test/script/DeploySigChecker.t.sol` pins. The script checked that the code
at the address is byte for byte this build, and that the worked example of
`spec/signature-checker.md` gives the hashes the note prints.

The source is not verified on an explorer. The build has no metadata (decision
C2 in `spec/README.md`), so Sourcify cannot give its exact match. Anyone can
check the code instead: build tag `v0.1.0-preview.1` and compare the runtime
code hash above.

## Every vector against the deployed code

```
$ bash scripts/check-deployed-sig-checker.sh https://sepolia.base.org 0xe77dC2F89c9726851d288DAeb1f9BF2ed501840c
code at 0xe77dC2F89c9726851d288DAeb1f9BF2ed501840c: 10735 bytes, keccak256 0xddad709af047d37924431fdecb5713d7e02d25b3b7cbf6b5fa26cbd6f9a7f4e1
144 cases: 144 as expected, 0 mismatches
```

Every case of `vectors/signed-tx.json`, through `eth_call`: the two hashes for
the 19 accepted transactions, and the exact error for the 125 rejected ones.

## Gas on a real chain

Five transactions that call `check` directly, each with a signed transaction
from `vectors/signed-tx.json`, sent from the deployer key. All succeeded.

| Vector | Signed tx | Gas used | Of which calldata | The rest, after 21,000 | Transaction |
|---|---:|---:|---:|---:|---|
| `extra-empty-memo` | 170 B | 347,959 | 3,628 | 323,331 | [`0xc7795926...`](https://sepolia.basescan.org/tx/0xc7795926f9f7804456847cc7d49e98bb818a546172a9f09a38b8106edbf7244d) |
| `a-legacy`, the typical version 2 memo | 564 B | 479,400 | 9,916 | 448,484 | [`0x528ac8c7...`](https://sepolia.basescan.org/tx/0x528ac8c7a15d5d83d0f1d23fe045e6de29c95ab24138a5f6030f59389d8baa65) |
| `a-budget-four` | 632 B | 537,417 | 10,736 | 505,681 | [`0xca8df416...`](https://sepolia.basescan.org/tx/0xca8df416d790fbd1773729607e503119769fc1cddff85635d8b33146f0c1dd19) |
| `e-largest-shape`, the largest the page builds | 902 B | 582,951 | 15,128 | 546,823 | [`0x6bec386f...`](https://sepolia.basescan.org/tx/0x6bec386f8b4e7837f8dcb424b71b100d4b0969a55cdbb327e1e73b2a20c76921) |
| `extra-most-gas`, the most expensive accepted found | 964 B | 634,768 | 7,416 | 606,352 | [`0xb64ef1ec...`](https://sepolia.basescan.org/tx/0xb64ef1ec0a6136a8dd8c75a3a80022c3710eee62d5bd3a3204d1ca39a7720990) |

"Of which calldata" is 4 gas per zero byte and 16 per other byte of the
transaction's input. "The rest" is gas used minus 21,000 minus that: the call
itself.

What the figures say:

- **The local measurements hold on the real chain, at the Osaka price.** For
  the four vectors that have a local figure in
  `contracts/evm/snapshots/sig-checker.json`, the rest equals the local
  `osaka/check/vector/...` figure exactly: 448,484, 505,681, 546,823 and
  606,352. Each is 16,228 above the local Prague figure. So Base Sepolia
  charges the Osaka modexp price (EIP-7883), and the forge measurements
  predict real-chain gas to the unit. `extra-empty-memo` has no local
  figure to compare with.
- **The ceiling holds, with little room.** Decision S5 sets 620,000 gas for
  one call of `check`. The most expensive accepted transaction found used
  606,352 for the call, 13,648 under it. As a whole transaction it used
  634,768.
- **Fees are small on this testnet.** At the 0.006 gwei gas price of the day,
  the typical approval's check cost about 0.0000029 ETH of L2 fee. The L1 data
  fee was 18,548,600 wei, about 0.00000000002 ETH. On Base mainnet both
  depend on that day's prices; nothing here measures them.

## What this does not show

- No wallet-signed transaction. Every signed transaction is synthetic (decision
  S1 in `spec/README.md`).
- Only the checker. The SODA account, which calls it inside `submit`, does not
  exist yet.
- No other chain. BNB Smart Chain and Ethereum Sepolia were not measured.
