# Reproduce

```sh
# Live catalog with the staged decoder (fixed source, no redirects):
python3 decoders/Python/apps/TunnelDOOM_VPN/server_catalog_decoder.py -o /tmp/td.json
# Offline from a saved envelope:
python3 decoders/Python/apps/TunnelDOOM_VPN/server_catalog_decoder.py /tmp/config.json.enc
# Tests:
python3 -m unittest tests.test_tunneldoom_vpn -v
```

Expected 2026-12-18: Version 560, 398 servers, no `decryptionStatus`
(5,174/5,174 fields open). The live catalog moves; counts will drift.
APKS/live body stay out of the repo.
