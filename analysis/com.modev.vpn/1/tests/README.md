# Tests

`tests/test_abowaged_vpn.py` (repo root) covers: JDK primitive vectors,
golden `.awg` profiles (normal + custom lock, no external password),
catalog/UDP golden documents with result-only JSON, generic scan opening
unknown envelopes while keeping the plain Flag `noob`, sealed-field
reporting (`decryptionStatus`, bundle `complete:false`), bundle source
requirements, schema/limit rejection, CLI from another directory, and
the isolated worker/HTTP handler contract. Run:
`python -m unittest tests.test_abowaged_vpn`.
