# Exchange Administration

The POST-only Frappe method `exchange_admin.api.submit` accepts an operation and, where required, a numeric revision, reviewed digest or original delivery ID. It has no DocTypes, signing capability, clinical endpoints, site configuration or ledger access.

The disposable request harness supplies `frappe.local.exchange_control` after authenticating the session. Its immutable user binding must equal `frappe.session.user`. Its scoped `send` method adds the pinned tenant and route and calls Rust over loopback mutual TLS. It returns an HTTP status and decoded result. No browser argument selects a principal, role, host or credential. A missing broker, guest session, mismatched login or unknown response fails closed. Only source and recipient clients can grant participant consent directly to Rust.

Qualification exercises the adapter with a synthetic Frappe request context and the actual Rust service. No bench is installed or site enabled. Never retain request arguments or audit exports in a site database.
