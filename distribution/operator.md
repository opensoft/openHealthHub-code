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
storage with nodev and nosuid. Use a 48 MiB non-executable /tmp and a
distinct executable 448 MiB tmpfs at /tmp/source, mode 0700, owned by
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
