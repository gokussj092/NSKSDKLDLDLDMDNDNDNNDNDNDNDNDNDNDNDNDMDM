# Fix Tunnel VPN v3.01

Package `co.strongteam.miksocks2`, versionCode 39. New live card in
SP-DECODE: no prior card, supplied entry, icon or decoder dir in
remote CAT 137 (`aae9f150`); only the frozen C0 ultra.py `.fix` route
and the `file-formats.json` `fix` entry (FIX TUNNEL, offline+cloud)
pre-exist, so the format count does not change.

## Files

| File | Description |
|---|---|
| `Fix_Tunnel_VPN.py` | Catalog: GET + full decryption (outer envelope and inner field envelopes). |
| `Fix_Tunnel_VPN_archivos.py` | `.fix` profile files (same envelope, inner fields decoded). |
| `configfile.json` | Bundled asset from v3.01 (self-test). |
| `manifest.json` | Integration manifest. |
| `test_fix_tunnel_vpn.py` | Synthetic tests (round-trips, generic field scan, sealed counting). |
| `Fix_Tunnel_VPN.png` | Original 192x192 icon. |

## Catalog (verified 2026-12-18)

```
GET https://strongteam.co/api/fixtunnel/v1/fixv2.txt
User-Agent: Fix Tunnel VPN
```

`CU()` in `libgojni.so` builds exactly that request (no body, no
auth). Response HTTP 200 (326,741 bytes, deterministic, same sha256 in
two downloads): Base64 with one marker letter inserted at index 3
(length 1 mod 4; `decrypt()` strips index 3). Envelope
`Base64(salt[16] || nonce[12] || AES-256-GCM(key, nonce, AAD=salt))`,
`key = Argon2id(password, salt, t=3, memory=8192 KiB, threads=1,
32 B)`. `KEY_LIVE` (.rodata 0x3b35f9, Encrypt/decrypt) opens the live
catalog and `.fix` exports; `KEY_FIELD` (.rodata 0x392c64, EO/DO)
opens `assets/configfile.json` (plain Base64, no marker) and inner
field envelopes. Both recovered by disassembly of this APK.

Live result: **Version 2.50, 17 Servers, 248 Networks**. 909
field-envelope locations (909 unique): **909/909 open, 0 sealed**
(including two short 76-char `V2rayUUID` envelopes - no length
exclusion in the scan). Bundled asset `assets/configfile.json`:
Version 1.01, 13 Servers, 223 Networks; 436/436 field envelopes open.
Every key preserved (generic recursive scan, no whitelist).

No own text scheme: the manifest only declares the generic `v2rayng`
scheme; file import is `.fix` (`application/x-fix`, path `.*\.fix`,
ConfigFileParser).

Pending: a real `.fix` exported by the app on a phone for end-to-end
confirmation (round-trip is synthetic with the real method).
