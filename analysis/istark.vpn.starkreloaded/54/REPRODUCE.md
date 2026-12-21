# Reproduce

1. Parse AndroidManifest.xml (binary AXML): package
   istark.vpn.starkreloaded, versionName 8.4-rc, versionCode 54.
2. Extract dex string tables: only ProtectedStarkVPN/LibStarkVPN app
   classes, no endpoint URLs; jadx shows native VMP dispatch.
3. Synthetic .stk: encode the 15-field profile in
   tests/test_cat164_stark.py with encode_stk(), decode with
   stark_vpn_reloaded.decode() and with legacy
   decoders/JavaScript/stk.js; both return every field, 0 sealed.
4. Overlay tests: python3 -m unittest tests.test_cat164_stark
   (on the remote-head overlay tree).
