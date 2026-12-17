# openHealthHub operations · 0.14.0

This is the disposable synthetic profile only. Use a fresh, privately
owned Linux amd64 working directory and the verified launcher. Never
supply patient data, practice credentials or a QA site. The package
includes the approved 0.12.0 base and 0.13.0 upgrade with detached
signatures, guides, bootstrap, administration assets and local adapters.
Preserve both earlier operator guides. This edition adds the private
operator and observer. It changes no clinical or billing authority.

## Start and observe

The release custodian verifies the independent launcher digest and
supplies the separately approved public receipt on standard input.
For launcher staging use the existing private tmpfs at /run/user/UID
where UID is the current numeric user ID. It must belong to that user,
have mode 0700 and resolve directly to the mount. The launcher refuses
a missing or shared parent. Public signature checks use anonymous memory.
Use Python 3.14, OpenSSL 3, Git, Docker, the pinned local amd64 runtime
and six approved bare peer repositories in the PEERS directory. The
broker checks the closed inventory, private images and upstream commits.
No network, package registry, developer checkout or host mount is needed
by the clean operator. No Docker socket enters any container. Keep the
files in a private directory with the supplied names and owner-only access.

`python3 -IB intake.py "$PEERS" < approval.json`

The launcher verifies operations.tar and the independently supplied
approval before opening the release. The operator issues only the commands
in the table over its dedicated pipe. Commands are requests to distinct
role holders. The broker must enforce current authorization on each.
Only verified results permit the next command. The local receiver owns
the five-second clock. Check process, authority, storage, route and age
independently. Two misses mean unknown work. Never use a stale display
to authorize traffic. Keep the emergency control channel independent.

## Procedure table

| Role | Prerequisite | Command | Expected result | Stop if | Reversal | Escalate to |
|---|---|---|---|---|---|---|
| Installer | Empty target and verified pins | configure | Scoped synthetic references | Foreign scope | Discard references | Custodian |
| Installer | Verified configuration | install | Exact base inventory | Any drift | Dispose target | Custodian |
| Service | Installed and quiet | start | Paused empty service | Unexpected work | Stop service | Operator |
| Editor | Unpublished route | draft | Draft only | Already enabled | Hold route | Approver |
| Chart | Current link and draft | source | Source grant only | Delivery enabled | Pause | Chart owner |
| Practice | Separate source grant | destination | Both grants and no traffic | Premature publish | Pause | Practice owner |
| Approver | Both current grants | publish | Approved path only | Stale authority | Pause | Operator |
| Worker | Published synthetic path | exchange | One verified commitment | Unknown receipt | Hold without resend | Practice owner |
| Reviewer | Current scoped permission | review | One fresh read | Changed version or link | Close review | Practice owner |
| Operator | Matched evidence | backup | Independent checkpoint | Missing witness | Hold | Custodian |
| Auditor | Private local receiver | watch | Current bounded symptoms | Stale or conflicting data | Stop admissions | Operator |
| Operator | Live control path | pause | No sender | Missing pause acknowledgement | Fence externally | Custodian |
| Service | Confirmed outage and stopped owner | restart | Verified prior owner | Different inventory | Dispose | Operator |
| Auditor | Paused uncertain receipt | inspect | Both peers match exactly | Unproven effect | Keep paused | Practice owner |
| Installer | Sealed paused checkpoint | upgrade | Migrated paused candidate | Interrupted or mixed evidence | Preserve progress | Custodian |
| Operator | Verified late receipt and failed readiness | restore | Coordinated restore and fresh generation | Missing vote | Keep paused | Custodian |
| Installer | Confirmed paused return | rollback | Earlier executable exclusively | Two live generations | Stop both | Custodian |
| Auditor | Returned service paused | compare | Single settled receipt per effect | Different histories | Keep paused | Practice owner |
| Approver | Fresh votes and verified comparison | resume | One approved sender | Duplicate outcome | Pause | Operator |
| Operator | Unsafe dependency or outage | hold | Fenced and escalated | Active effect | Isolate | Custodian |
| Custodian | Independent outcome recorded | dispose | No surviving resources | Incomplete inventory | Keep incident open | Security owner |

## Response and return

Start at configure and follow the rows through watch. Repeated warnings
are one incident per cause. A queued eligible item without progress
for 30 seconds warrants a hold. Authority, storage, unresolved receipts
and cleanup failures require attention at the next sample. Require two
consecutive verified healthy samples for clearance. Never deliver,
release or alter a grant through the monitor.

* Stopped process with a proven clean owner · restart, pause and hold.
* Running without storage · hold. Confirm the affected operation fails
  closed and dispose of the isolated target. Do not rewrite the ledger.
* Lost authority · pause and hold. Do not regrant or retry.
* Late receipt · pause and inspect both native histories. Upgrade with
  the approved checkpoint. An incompatible version requires a hold.
  After verified readiness failure, restore and rollback form a single
  coordinated sequence. Verify the earlier binary and rejected stale
  generation. Compare effects and obtain an independent resume approval.
* Unknown or contradictory observation · stop, preserve the fence and
  escalate. No override. A failed run cannot establish readiness.

Always dispose. Destroy volatile keys and backups at teardown or within
24 hours, whichever comes first. Retain only redacted aggregate exports
for at most 30 days. Record external and unverified checks separately.
A completed exercise grants no deployment or clinical permission.
