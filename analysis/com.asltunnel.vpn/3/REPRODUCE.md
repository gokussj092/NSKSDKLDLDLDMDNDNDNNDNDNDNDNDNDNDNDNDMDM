# REPRODUCE — ASL TUNNEL VPN 3.0

From the repo root, Python ≥ 3.10, standard library only:

```sh
# Decoder self-test (seed catalog + synthetic .asl)
python3 decoders/Python/apps/ASL_Tunnel/asltunnel.py self-test

# Live catalog (plain GET; prints data-only JSON)
python3 decoders/Python/apps/ASL_Tunnel/asltunnel.py catalog --url -o /tmp/asl-live.json

# Bundled seed catalog
python3 decoders/Python/apps/ASL_Tunnel/asltunnel.py catalog --file decoders/Python/apps/ASL_Tunnel/noobdev.js

# Synthetic .asl fixture
python3 decoders/Python/apps/ASL_Tunnel/asltunnel.py asl analysis/com.asltunnel.vpn/3/tests/fixtures/test_plain.asl

# Engine adapter contract (stdin credentials, exit 3 on gate)
echo '{"password":"s3cret"}' | python3 decoders/Python/apps/ASL_Tunnel/file_decoder.py <file.asl>

# Tests
python3 -m pytest tests/test_asl_tunnel.py analysis/com.asltunnel.vpn/3/tests/test_asl_tunnel.py -v
```

Expected (2026-12-18): seed Version 1.0.1, 1 server / 1 tweak,
27/27 fields open; live Version 20.14, 35 servers / 293 tweaks,
3,929/3,929 fields open, 0 sealed, no download APIs/ad IDs in the
JSON. Live counts will drift as the provider updates the catalog;
the method, not the counts, is the invariant.

Identity check: binary `AndroidManifest.xml` of the received APKS
gives package `com.asltunnel.vpn`, versionName 3.0, versionCode 3
(same build as integrated 2026-11-27 — repetition). Native key:
search `lib/arm64-v8a/libwg-pro.so` for the 32 hex-decoded bytes at
offset `0x185223`; the ASCII form does not occur in the library.
