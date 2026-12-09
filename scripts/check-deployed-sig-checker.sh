#!/usr/bin/env bash
# Runs every case of vectors/signed-tx.json against a deployed SolanaSigChecker
# with eth_call, and fails if any answer differs from the vector's: the two
# hashes for an accepted transaction, the exact error for a rejected one.
# Read-only: it sends no transaction and needs no key.
#
#   bash scripts/check-deployed-sig-checker.sh <rpc-url> <checker-address>
#
# Needs cast (Foundry), curl and jq.
set -euo pipefail

if [ $# -ne 2 ]; then
  echo "usage: $0 <rpc-url> <checker-address>" >&2
  exit 2
fi
rpc=$1
checker=$2
vectors="$(cd "$(dirname "$0")/.." && pwd)/vectors/signed-tx.json"

code=$(cast code "$checker" --rpc-url "$rpc")
if [ "$code" = "0x" ]; then
  echo "no code at $checker" >&2
  exit 1
fi
echo "code at $checker: $(( (${#code} - 2) / 2 )) bytes, keccak256 $(cast keccak "$code")"

n=$(jq '.cases | length' "$vectors")
pass=0
fail=0
for i in $(seq 0 $((n - 1))); do
  name=$(jq -r ".cases[$i].name" "$vectors")
  owner=$(jq -r ".cases[$i].owner" "$vectors")
  tx=$(jq -r ".cases[$i].signedTx" "$vectors")
  expected=$(jq -r ".cases[$i].expected" "$vectors")
  data=$(cast calldata "check(bytes32,bytes)" "$owner" "$tx")
  body=$(jq -cn --arg to "$checker" --arg data "$data" \
    '{jsonrpc: "2.0", id: 1, method: "eth_call", params: [{to: $to, data: $data}, "latest"]}')

  resp=""
  for attempt in 1 2 3 4 5; do
    resp=$(curl -s -X POST -H 'content-type: application/json' --data "$body" "$rpc" || true)
    if jq -e 'has("result") or (.error.data != null)' <<<"$resp" >/dev/null 2>&1; then break; fi
    sleep $((attempt * 2))
  done

  if [ "$expected" = "accept" ]; then
    memo=$(jq -r ".cases[$i].memoHash" "$vectors")
    txh=$(jq -r ".cases[$i].txHash" "$vectors")
    want="${memo}${txh#0x}"
    got=$(jq -r '.result // empty' <<<"$resp")
  else
    want=$(cast sig "${expected}()")
    got=$(jq -r '.error.data // empty' <<<"$resp")
  fi

  if [ "$(tr 'A-F' 'a-f' <<<"$got")" = "$(tr 'A-F' 'a-f' <<<"$want")" ]; then
    pass=$((pass + 1))
  else
    fail=$((fail + 1))
    echo "MISMATCH $name: expected $expected ($want), got ${got:-$(jq -c . <<<"$resp")}"
  fi
done

echo "$n cases: $pass as expected, $fail mismatches"
[ "$fail" -eq 0 ]
