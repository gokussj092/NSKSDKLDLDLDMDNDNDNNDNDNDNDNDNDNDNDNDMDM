# Tests

`tests/test_tunneldoom_vpn.py` (repo root) covers: full-document parity,
Android Base64 wrapping, sealed-field partial-honest reporting, generic
scan opening unknown field names, plain lookalike preservation,
download/ad key dropping, schema/size limits, legacy `.sks` reuse, fixed
CLI download and redirect rejection. Run:
`python3 -m unittest tests.test_tunneldoom_vpn`.
