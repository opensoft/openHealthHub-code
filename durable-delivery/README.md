# Synthetic durable delivery

This crate exercises Phase 2 DD1 through DD4. Its callers are trusted fixtures.
It has no public listener, production database setting or live route writer.

Run `python3 -I ci/delivery.py --preflight` from the code checkout first.
For the acceptance run, use `python3 -I ci/delivery.py`. The launcher repeats
the checks before starting a fresh disposable PostgreSQL 15 cluster. It needs
Docker with Linux containers, outbound package access for the build, and
no site credentials. Test processes have only loopback and a local socket.

## Boundaries

- A fresh 002 trust domain authenticates service peers. Only the harness
  constructs verified events and grants. The event hash covers the v1 event
  alone, excluding the internal journal sequence. An event can have separate
  authorized deliveries. A batch is committed only after every member passes.
- Source and receiver records, hub state and independent high-water evidence
  use separate relations in one synthetic cluster. A primary key on kind and
  keyed slot enforces uniqueness. Per-run authenticated encryption protects
  row contents. The controller retains both keys outside the hub backup.
- Source, worker and receiver operations reopen database connections. Dropping
  an uncommitted transaction rolls back the work. A lost response after commit
  hides only its result. Recovery enumerates persisted intents and resolves
  fresh authority. A delivery can have up to three leased attempts.
- A logical backup covers hub rows only. Restoring it rotates trust and pauses
  delivery. Recovery checks the independent records, reconstructs the hub
  and requires a distinct approval for each current binding. Losing the whole
  controller retires the run. Recovery across destruction of the test cluster
  or key custody is outside this exercise.
- The fixture exposes diagnostic counts and deliberate faults solely for
  synthetic qualification. It does not serve clinical data. A consumed request
  is a spent marker only. HTTP parity and administration are separate scopes.

Keep test inputs synthetic and retain only aggregate results. The assembly's
feature 003 quickstart records the inherited private peer qualification.
