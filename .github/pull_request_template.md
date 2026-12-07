## What this changes

<!-- One or two sentences. Link the issue or the build-plan task. -->

## Part

<!-- account, sig-checker, light-client, verifier, prover, cert-stream, sdk, web, relayer, set-poster, infra, spec, ci -->

## How it was tested

<!-- Commands you ran and what they showed. Say what you did not test. -->

## Checklist

- [ ] CI passes.
- [ ] No keys, tokens, `.env` files or private endpoint addresses are in the diff, the fixtures or the result files.
- [ ] If this changes an interface, the note in `spec/` was changed and reviewed first.
- [ ] If this changes account addresses (account code, signature checker, approval format, compiler settings), the title says so and the `address-change` label is set.
- [ ] If this leaves a step trusted or adds a trusted key, the description and the docs name it.
- [ ] If this deploys or changes a deployed contract, its negative and fuzz tests pass in CI.
