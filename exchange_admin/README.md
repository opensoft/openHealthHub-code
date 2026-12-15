# Exchange Administration

The Frappe method `exchange_admin.api.submit` accepts a management operation
and only its required arguments. A scoped Rust identity owns each decision.
The client has no DocTypes, clinical signing keys, ledger connection or
participant grant. Only independent source and destination clients can opt in.

## Installed qualification

Run `python3 -IB code/frappe_qualification/test_run.py` and then
`python3 -IB code/frappe_qualification/run.py` from the assembly after the 007
entry checks. Follow the pinned dependency and private input procedure in
`spec/specs/007-frappe-integration/quickstart.md`. The launcher takes no
site, host or credential arguments. It requires its exact local image.

The isolated site installs only Frappe and this app. The qualification
server wraps Frappe's WSGI application with `exchange_admin.session.protect`
to reject malformed envelopes before framework argument handling. Only
login, logout and the management POST are exposed on private loopback.
Normal cookie authentication and the per-session CSRF token remain required.
The method checks the current user, enabled state and request binding.
A trusted controller owns fixed tenant and route bindings and holds the
mutual TLS credentials outside the site. Each invocation sends at most one
request and returns only the approved projection. A failed or lost result
requires a fresh authorized observation before any further action.

The web container and the independent Rust observer share a network namespace
with no external interface. They have separate read-only roots and temporary
storage. No host mounts, published ports or shared benches are used. A complete
result requires all named scenarios to pass and both runtimes to disappear.
Never export site logs, snapshots, user data, credentials or control messages.

## Earlier adapter tests

The 005 regression harness supplies a synthetic request context with
`frappe.local.exchange_control` and uses the actual Rust service. That
coverage remains separate from proof through the installed framework.
Neither suite authorizes a shared installation or live routing.
