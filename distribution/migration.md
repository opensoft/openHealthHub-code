# Local recovery schema 1

Use the operator's apply command with an empty dedicated target. Do not
run the service executable directly. The private PostgreSQL 15 cluster
uses a peer-authenticated Unix socket with remote connections disabled.
No chart, practice or Frappe schema is modified by this migration.

The packaged service creates public.recovery in a single transaction with
a singleton key, revision and sealed body. The initial revision is zero.
The matching authenticated witness is published under exclusive ownership.
The service binds the private cluster identity and principals to each
encrypted record. Keep the independent witness outside all database
checkpoints. The application alone can initialize this store. Version 1
accepts only its matching configuration and schema.

Verify the initial paused state before requesting any route decision.
Subsequent starts must reopen that same state. Stop on a missing row,
missing witness, incompatible revision or uncertain ownership. Never
reinitialize an installed cluster to recover access.

The same original 240 seconds and 64 decisions bind every restart.
Observe 30-second leases and fresh bilateral decisions at commit. Hold
unresolved receipts. Reversal of an incomplete setup is permitted only
for its verified reservation. A populated release transition requires a
separate reviewed upgrade. No in-place deployment is authorized.
