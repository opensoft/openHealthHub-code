# openHealthHub code

[Assembly and reproducible test setup](https://github.com/opensoft/openHealthHub) · [Profile definitions](https://github.com/opensoft/openHealthHub-spec/tree/main/contracts/v1)

## Offline Rust checker

Build with `cargo build --locked` and run `cargo test --locked`. The binary reads one synthetic comparison bundle on standard input, capped at 1 MiB. It validates bindings, pins, exact pointer lineage, withdrawal scope, canonical digest and receipt correlation. It prints accepted, retry or reconcile for a coherent bundle. Only accepted records delivery success. Invalid input exits nonzero with a fixed code. No patient data, private keys or site connections are needed.

The bundle contains a trusted test route snapshot. This developer tool never authenticates a live sender or makes authorization decisions for a site. A future server must derive the route independently and check current grants, historical evidence and the persisted delivery ledger.

## Compatibility tests

`tests/qualify.py` verifies the two local assembly revisions, all four component revisions and the exact native schemas. It exports the pinned source objects into a temporary directory and runs the upstream 45-case suite followed by `tests/test_comparison.py`. The latter uses the upstream temporary HTTP listeners and SQLite ledgers.

The comparison runs the same visit on two different synthetic bindings. For the second it independently projects authenticated notifications and receipts, runs the Rust profile checker and checks the signed read against the projected pointers. Both receivers still use the native Python adapters. This is a reference test for a future Rust transport.

The first release has no network service, Frappe administration app, deployment, real records, billing writes or live keys. Never point the tests at a bench or a shared QA site.
