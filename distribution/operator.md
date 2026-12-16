# openHealthHub 0.12.0 · Isolated operator guide

For disposable synthetic qualification only. Redistribution rights for
this private build and its separate prerequisites remain unverified.
Do not point it at a live site, shared storage, QA or a registry.

## Receive the release

1. Obtain the trusted bootstrap `seal.py`, approved tar SHA-256 and
   expected 44-byte DER Ed25519 public key through authenticated channels
   independent of the release transfer. Verify the key fingerprint against
   the release authority. Reject a key supplied solely by the package.
2. Receive `openhealthhub-0.12.0.tar` and its detached `signature`. The
   signature covers the ASCII domain `openHealthHub/offline/v1`, a zero
   byte and the raw 32-byte digest. The signing identity is single-use.
3. On the independently identified runtime, call the trusted bootstrap's
   `verify(data, digest=expected, signer=public.hex(), signature=proof)`.
   Use lowercase hex strings. Keep the archive as bytes. Never unpack it
   yourself. Verification returns the expected manifest and exact members.
4. Compare the platform, locked inventory and separate peer inventory
   against your approved inputs. Stop on any discrepancy. The manifest
   pins the code commit, predecessor assembly, specification contract,
   tools, schema, external dependencies and all member hashes.
   `notices.json` carries Rust notices, license declarations, crate checksums
   and available upstream texts for the whole lock including build and
   development dependencies. Refer to the original immutable images for
   their OS and interpreter notices. Preserve all notices.

## Prepare independent prerequisites

Supply Linux amd64 and the precise runtime in the manifest, locally and
offline. Use a fresh disposable network, PID, IPC and mount namespace.
Require blocked external IPv4 and IPv6, loopback only, no ports, no host
volumes, no capabilities, no privilege escalation, no core dumps, no
persistent logs, UID and GID 65534 and read-only root. Bound CPU time with
an independent wall-clock watchdog. Limit memory and swap together to
768 MiB and processes to 256. Give this operator exclusive temporary
storage with nodev and nosuid. Use a 48 MiB non-executable working directory
at /tmp and a distinct executable 448 MiB tmpfs at /run/openhealthhub.
Mount both as mode 0700 owned by
the operator. Require independently observed removal on exit and timeout.

The chart and practice belong on separate isolated sites with their own
installed assemblies, identities and databases. Supply separately verified
versions of Frappe, its offline dependencies and the two matching peer
packages. Compare both schema files, the mapping and upstream lock with
the manifest before provisioning. Neither clinical facts 1.0 nor OpenEMR
8.6.0 is eligible. Never place site private keys or enrollment in a bundle.

Stage the administration app separately on the approved Frappe prerequisite
using its installed setuptools, wheel and Python. Use a private empty
target and pip with `--no-index --no-deps --no-build-isolation` against
the verified exchange_admin directory. Check the modules and all three
screen assets before activating any session. Supply only the approved
loopback session broker, existing permissions and CSRF checks. Run the
participant clients with the inherited confined single-user pipes and
libseccomp profile. Do not expose a public listener. The chart alone
signs and the practice alone reviews. The supplied site adapters handle
opaque references, current signatures and evidence checks. They neither
create a clinical sender nor supply missing approvals.

See [initialization and limits](migration.md). Destroy keys, databases,
witnesses and disposable copies at teardown or within 24 hours, whichever
is earlier. Retain only redacted aggregates for at most 30 days. Do not
log plans, native packets, role material, service replies or site evidence.

## Configure and start

Use a fresh hostname for every target. Prefix `ohh-` to a lowercase
32-hex random UUID4 without separators. The target identifier is SHA-256
of the compact ASCII JSON array containing this name followed by the four
readlink values from /proc/self/ns/net, pid, mnt and ipc, in that order.
Obtain these values inside the target through a separate trusted observer.
Protect the operator pipe. No other process may own the installation
directory or have access to its input. Run `timeout -s KILL 600 sleep 630`
as PID 1 with independent automatic container removal.

1. Replace every placeholder in example.json. Check schema.json and use
   unique lowercase UUID4 values for each party, route, link and reference.
   Require the approved bilateral scope from the installed sites. Use ASCII
   JSON, integral numeric tokens, no repeated fields and at most 16384 bytes.
   A valid file alone confers no authority.
2. Independently provision a private store with exactly four fields.
   `target` identifies the isolated target. `plan` hashes the exact supplied
   plan bytes. `release` is the approved archive digest. `keys` maps every
   role reference to a different fresh 32-byte value encoded in lowercase
   hex. Keep the master and separate role signing authority outside the
   distribution. Never accept patient authority from this store.
3. Start an operator process inside the target with `python3 -IBu` and
   the separately trusted seal.py as the program. Use a fresh invocation
   per action. Send one ASCII JSON line sorted by key with no spaces and
   LF termination. Use only the exact fields in the following table.
   Append, in order, the raw archive, plan and store. Do not add delimiters.

| Field | Operator-supplied value |
|---|---|
| action | One operation from the next section |
| digest, signer | Independent approval digest and DER public key, lowercase hex |
| signature | Detached signature, lowercase hex |
| inputs | Exact external inventory confirmed independently against manifest.inputs |
| size, plan, store | Respective byte lengths of archive, configuration and credentials |

## Lifecycle commands

Use `preflight` on an empty dedicated target first. Expect planned state
for billing, schema 1 and version 0.12.0. Compare the private `release`
and `plan` fields to the SHA-256 digests of the approved archive and exact
plan bytes. Keep both off logs. Use `apply` to install or continue
the same installation. Expect installed state with no active route.
Repeating that same request leaves the existing state unchanged. An altered
release, signer, plan or credential requires a separately reviewed transition.

Use `status` while stopped. To control each step, use `walk` instead of apply.
Only prompts include `"continue":true`. Check the expected reserved,
staged, initialized, installed or removing prompt and send the ASCII
line `continue` with LF termination. A final state without that field
requires no acknowledgement. Check exit status and EOF. An interruption
at one of those completed steps leaves a recoverable marker. Recheck status
and use apply to finish or remove to reverse. Hold on damaged markers,
unexpected resources, missing witnesses or unproven state. Do not improvise
a repair or remove other files. The independent supervisor must discard
an ambiguous disposable target and its credentials.

Recovery of an interrupted operator requires a surviving target.
Loss of the disposable target also destroys the volatile markers. Start
again with a fresh installation and credentials. If the installer dies
just before a marker rename, status and start refuse.
Only the original verified apply or removal can complete a pending rename.
Use removal alone for pending removal. The marker authenticates the prior
marker, next legal phase, ownership, complete stopped storage inventory and
release. A failed service shutdown can invalidate that proof. Quarantine
and discard that disposable installation under the independent supervisor.

Use `start` to reopen an installed ledger. Wait for a private ready frame.
For a read-only check, load `envelope` from the verified
`adapters/channel.py` and give it the latest private response as `row`.
Supply a private callback `sign(role, message)` separately.

```python
frame = envelope(row, {"op": "status"}, "auditor", sign)
```

For the auditor role, return the lowercase hex HMAC-SHA-256 over the exact
message bytes. The adapter generates compact sorted JSON with command,
generation, revision and challenge. For status return an empty string for
each independent `current/` callback. A privileged operation requires
fresh approvals for source, destination and pause over that prefix followed
by the same message bytes. Decline any vote without current authority.
Use the corresponding raw 32-byte role key for generation one. For a later
generation the isolated signer derives each role key as the raw HMAC-SHA-256
under the master key over ASCII `rotate/`, the unsigned eight-byte big-endian
generation and the original raw role key, concatenated in that order.
Never expose the master or role keys to the channel adapter. Do not reuse
a challenge or sign a stale response. Bound the payload to 65536 bytes
except for the approved comparison operation.

Send authenticated UTF-8 JSON lines of at most 4194304 bytes including LF,
one at a time. Use the channel adapter with the latest revision, generation
and challenge, the assigned command signer and separate fresh source,
destination and pause decisions. Keep authentication keys, private responses
and the signed body off command lines and logs. The editor drafts, each
participant acts independently and a distinct approver publishes. Stop
on any uncertainty. No reader may sign on behalf of another role.

Close the input pipe for a controlled stop. Require process exit zero before
using status or starting a new foreground session. Check the same generation,
revision, original expiry, decisions and receipts after reopening. Use
`remove` only after stopping. Use `walk-remove` for inspected removal,
then acknowledge removing with the same continue line. If interrupted
there, finish with remove. Confirm empty state, unchanged unrelated files,
loss of all credentials and complete independent container removal.
A nonzero exit or error category blocks further action until the operator
has verified ownership, inputs, dependencies and recovery evidence.
