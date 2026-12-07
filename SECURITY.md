# Security

## Status

This is a testnet prototype. It has not been audited. Do not use it with real
funds.

Some steps are trusted today and not proven. The README lists them under
"What is real and what is trusted".

## Reporting a problem

Report a vulnerability privately through this repository's **Security** tab
("Report a vulnerability"). Please do not open a public issue with the details.

If private reporting is not available, open an issue that says only that you
have a security report, and a maintainer will arrange a private channel.

Include what you found, how to reproduce it, and which contract, network and
address it affects.

## Scope

In scope: the contracts in `contracts/evm/`, the prover in `crates/`, and the
services and packages in `apps/` and `packages/`.

Out of scope: problems that need a compromised maintainer key on a testnet,
and third-party services such as RPC providers.
