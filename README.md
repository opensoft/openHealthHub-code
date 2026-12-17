# openHealthHub code

[Assembly and reproducible test setup](https://github.com/opensoft/openHealthHub) · [Profile definitions](https://github.com/opensoft/openHealthHub-spec/tree/main/contracts/v1)

## Private operations package

The **0.14.0** [operator guide](operations/operator.md) covers an isolated
synthetic rehearsal. Use the assembly's pinned spec component and
`specs/014-exchange-operations/quickstart.md` for entry gates and the
[qualified evidence](https://github.com/opensoft/openHealthHub-spec/tree/main/specs/014-exchange-operations)
for the tested revisions. The offline checker alone cannot establish
installed behavior. No qualification grants site acceptance or deployment.
OpenEMR 8.6.0 remains ineligible. Keep QA and real credentials out.

### Custodian

Use a clean, selected assembly checkout on Linux amd64, Python 3.14,
OpenSSL 3, Git and Docker. Verify the two private signed predecessor
directories under `.git/offline/openhealthhub/` using the 012 and 013
records. Verify the runtime and Frappe image IDs, disconnected profiles,
retention probes and the exact six bare Git inputs from the 010 procedure.
Set PEERS to their absolute parent. It contains openChart and openPractice,
each with code and spec subdirectories. Preserve the pins in the
assembly's `spec/contracts/upstreams.lock.json`.

After entry checks, from the assembly root run
`python3 -IB -m unittest discover -s code/operations`.
To produce a new candidate once, run `python3 -IB code/operations/bundle.py`.
This requires committed code and creates a private directory under
`.git/offline/openhealthhub/0.14.0/` named for the code revision. The
command prints that revision and the archive, launcher and approval
SHA-256 values in order. A new signer requires fresh authorization and
qualification. Never overwrite the previous approval. Use the already
qualified archive and receipt when reproducing a verified release.

Before handing over the three files, confirm the launcher host provides
a private tmpfs owned by the current user with mode 0700. Check this in
a separate POSIX shell. If any check fails, stop and report the missing
prerequisite to the release custodian. Do not change mounts or permissions.

```sh
# The user-owned runtime directory must be its own private tmpfs.
uid=$(id -u)
runtime="/run/user/$uid"
test "$(realpath -e "$runtime")" = "$runtime" &&
test "$(stat -c '%u %a' "$runtime")" = "$uid 700" &&
test "$(findmnt --noheadings --mountpoint "$runtime" --output FSTYPE)" = tmpfs ||
exit 1
```

### Operator

Use a new private directory containing only operations.tar, intake.py
and the independently supplied approval.json. Verify all three SHA-256
values against the custodian record before execution. Do not take the
approval from the archive. The operator has no checkout, service keys or
host mounts. The host controller uses Docker and the approved peer inputs.

`python3 -IB intake.py "$PEERS" < approval.json`

Capture the single canonical output line privately. On any nonzero exit,
missing output, mismatch or unresolved effect, withhold the result.
Keep the controller's SHA-256 of that line excluding its final newline
as WITNESS. Retain only the permitted redacted evidence within 30 days.

### Independent verification

From the approved assembly root, set RELEASE to the absolute private
directory, RECEIPT to the independently recorded approval file SHA-256,
and WITNESS to the separate controller observation digest. Run
`python3 -IB code/operations/evidence14.py "$RELEASE" "$RECEIPT" "$WITNESS" < report.json`
against the exact captured line. Check the remaining local, hosted and
review results separately. The operator exercise alone cannot establish
full release readiness.

## Offline Rust checker

Build with `cargo build --locked` and run `cargo test --locked`. The binary reads one synthetic comparison bundle on standard input, capped at 1 MiB. It validates bindings, pins, exact pointer lineage, withdrawal scope, canonical digest and receipt correlation. It prints accepted, retry or reconcile for a coherent bundle. Only accepted records delivery success. Invalid input exits nonzero with a fixed code. No patient data, private keys or site connections are needed.

The bundle contains a trusted test route snapshot. This developer tool never authenticates a live sender or makes authorization decisions for a site. The separate Phase 2 service must derive the route independently and check current grants, historical evidence and the persisted delivery ledger.

## Compatibility tests

`tests/qualify.py` verifies the two local assembly revisions, all four component revisions and the exact native schemas. It exports the pinned source objects into a temporary directory and runs the upstream 45-case suite followed by `tests/test_comparison.py`. The latter uses the upstream temporary HTTP listeners and SQLite ledgers.

The comparison runs the same visit on two different synthetic bindings. For the second it independently projects authenticated notifications and receipts, runs the Rust profile checker and checks the signed read against the projected pointers. Both receivers still use the native Python adapters. This remains a reference for the installed Rust service.

The first release has no network service, Frappe administration app, deployment, real records, billing writes or live keys. Never point the tests at a bench or a shared QA site.

## Phase 2 · disposable Exchange API

From this code checkout run `python -I ci/delivery.py --preflight` before tests. Use `python -IB ci/exchange.py` for the self-contained HTTPS protocol cases. Use `python -IB ci/exchange.py --peers PATH --contracts ../spec/contracts` to require the independent native comparison as well. See the [004 quickstart](https://github.com/opensoft/openHealthHub-spec/blob/main/specs/004-exchange-api/quickstart.md) for the two bare assemblies and four component repositories.

The launcher builds the Rust service and runs it in a read-only, network-isolated namespace with PostgreSQL on a local socket. It streams private objects into temporary memory only in native mode. The code workflow uses protocol fixtures and receives no private checkout credential.

Each pilot provisions a single synthetic relationship and distinct mTLS leaves. Only the disposable connector process can supply verified events and native results over inherited pipes. Calls use one HTTP/1.1 request per TLS connection. An adapter overrun retires the session. Uncertain dispatch permits receipt lookup under its current lease. Absent evidence cannot authorize redelivery or release. Discard the entire namespace at exit. This pilot has no persistent service installation, recovery across trust domains or site configuration.

## Supervised recovery qualification

The internal Rust recovery executable runs one synthetic binding in a
dedicated private PostgreSQL database. A supervisor owns its lifetime
and a private working directory containing the authenticated witness,
checkpoint and restored copy. Do not supply an existing deployment,
shared directory, remote database or site credentials. These commands
operate only in disposable containers. Follow the assembly entry and
isolation gates in the matching 011 specification before running them.

From the code root, run `python3 -IB recovery/test_schedule.py` and
`python3 -IB recovery/test_supervisor.py` for the retry and process
boundaries. Run `python3 -IB recovery/test_quality.py` for launcher checks. Run `python3 -IB recovery/qualify.py` for process loss,
retry, restore, handback and a real four-minute lifetime. Run
`python3 -IB recovery/test_orphan.py` for independent watchdog removal.
For the separately authorized installed drill use
`python3 -IB recovery/rehearse.py "$PEERS"` with the six pinned private
bare repositories. Their contents stay outside the service image.
Use three fresh installations for the eight ordered cases. The second
checks independent retry counters, correction, withdrawal, and fencing
inside the receiving transaction. The third puts a held delivery first
in the due queue and proves that an unrelated encounter can proceed.
A failed or skipped phase stops the
run. The receiver discards a lost response and checks its original
commit in a read-only transaction before encoding the stored outcome.

The administrator and exchange API checks remain independent. Recovery
uses supervised private messages and generated role identities. It adds
no public listener or site enrollment. Preserve the original backup
boundary. Never restore the witness or identity material from a hub copy.
A mismatch, unavailable peer or uncertain outcome must remain held.
