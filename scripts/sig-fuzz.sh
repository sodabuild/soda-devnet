#!/usr/bin/env bash
# The differential test of the signature checker, in one command.
#
# Usage: scripts/sig-fuzz.sh              10,000 cases of the default seed
#        scripts/sig-fuzz.sh 50000        that many cases
#        scripts/sig-fuzz.sh 10000 7      another seed
#
# Step 1. crates/sig-oracle generates the cases: valid signed Solana
# transactions in every shape the checker allows, and changed copies of them.
# For each it works out, from the bytes alone, what Solana's own code says
# (agave-transaction-view 10.1.0, solana-signature 3.6.0) and what the
# checker's rules, written a second time in Rust, say. It stops with an error
# if those rules accept a case Solana rejects, or reject one Solana accepts
# without a rule of spec/signature-checker.md that explains it.
#
# Step 2. The Foundry test test_theWholeCorpus runs the contract over every
# case and fails if the contract does not give exactly the answer of step 1.
#
# The corpus is written to contracts/evm/fuzz-corpus/, which is git-ignored.
# The same count and seed always give the same file. Every transaction is
# synthetic; every key comes from the seed. It needs cargo and forge, no
# network after the first build, no key and no node.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
COUNT="${1:-10000}"
SEED="${2:-}"
CORPUS="fuzz-corpus/corpus.jsonl"

cd "$ROOT/crates/sig-oracle"
# shellcheck disable=SC2086  # SEED is empty or one number
cargo run --release --locked -- fuzz write "$COUNT" "../../contracts/evm/$CORPUS" $SEED

cd "$ROOT/contracts/evm"
SIG_FUZZ_CORPUS="$CORPUS" SIG_FUZZ_MIN_CASES="$COUNT" forge test --match-test test_theWholeCorpus -vv
