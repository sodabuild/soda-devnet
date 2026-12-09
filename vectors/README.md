# Test vectors and fixtures

Test data that more than one language checks. Solidity, TypeScript and Rust
tests read the same files from here, so the three implementations cannot
drift apart.

| Folder or file | Holds | Status |
|---|---|---|
| `approval.json` | Approval fields with their expected memo bytes and approval ids | Planned |
| `wallet/` | Real wallet-signed Solana transactions | Planned |
| `certificates/` | Recorded finality certificates with their validator lists | Planned |
| `blocks/` | Inclusion proofs and parent-link proofs from real blocks | Planned |

## Rules

- A recorded file says where it came from: network, slot, date and the tool
  that produced it.
- A file never contains a key, a token or a private endpoint address. Check
  before you commit a recording.
- Each file has its expected result next to it: accept, or the named error.
- Do not edit a recorded file by hand. Record it again.
