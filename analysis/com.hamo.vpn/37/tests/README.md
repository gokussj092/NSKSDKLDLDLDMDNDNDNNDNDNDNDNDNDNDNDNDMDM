# Tests

`tests/test_mnr_tunnel_plus.py` (repo root) covers the whole-document
catalog/profile equality against the JDK oracle, Unicode carrier
preservation, worker file/text/catalog routes, the Firebase reference
flow with simulated transport, CLI output rules, registry pins, and
(build 37) the generic recursive scan with sealed reporting and
data-only result JSON. `cloud/web/tests/mnr-tunnel-plus.test.mjs`
covers the card, `.stp` format label, icon pin, reference mapping and
broker agent. No fixture contains a real credential or profile.
