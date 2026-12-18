# Tests

`tests/test_ninetynet_vpn.py` (repo root) covers: seed catalog decode
(Version, counts, data-only JSON), generic field scan incl. sealed
reporting and plain Base64-looking values, synthetic `.90net`
round-trip with password gate, registry entries and canonical suffix
order. Run: `python3 -m unittest tests.test_ninetynet_vpn`.
