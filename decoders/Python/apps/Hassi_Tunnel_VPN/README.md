# Hassi Tunnel VPN "Hassi v4"

Package `co.strongteam.jimztahudp`, versionCode 34, versionName
`Hassi v4`. New live card in SP-DECODE: no prior card, supplied entry,
icon, decoder dir or `.htv` file route in remote CAT 139 (head
`5fe4979a`, 178 apps / 324 formats, 100 supplied).

## Files

| File | Description |
|---|---|
| `Hassi_Tunnel_VPN.py` | Catalog: GET + full decryption (outer envelope and inner field envelopes). |
| `Hassi_Tunnel_VPN_archivos.py` | `.htv` profile files (same envelope, inner fields decoded). |
| `configfile.json` | Bundled asset from code 34 (self-test). |
| `manifest.json` | Integration manifest. |
| `test_hassi_tunnel_vpn.py` | Synthetic tests (round-trips, generic field scan, sealed counting). |
| `Hassi_Tunnel_VPN.png` | Original 192x192 icon. |

## Catalog (verified 2026-12-18)

```
GET https://strongteam.co/api/hassi/hassi2.txt
User-Agent: Hassi Tunnel VPN
```

`CU()` in `libgojni.so` builds exactly that request (no body, no
auth). Response HTTP 200 (77,852 bytes, deterministic, same sha256 in
two downloads): plain Base64 with **no** marker letter (length 0 mod
4; `decrypt()` is a plain Base64 decode). Envelope
`Base64(salt[16] || nonce[12] || AES-256-GCM(key, nonce, AAD=salt))`,
`key = Argon2id(password, salt, t=3, memory=8192 KiB, threads=1,
32 B)`. `KEY_LIVE` (23 B, .rodata 0x3a1db1, Encrypt/decrypt) opens
the live catalog and `.htv` exports; `KEY_FIELD` (21 B, .rodata
0x39e8fe, EO/DO) opens `assets/configfile.json` (plain Base64, no
marker) and inner field envelopes. Both recovered by disassembly of
this APK; literal values live only in the scripts.

Live result: **Version 11.4, 2 Servers, 65 Networks**. 302
field-envelope locations (302 unique): **302/302 open, 0 sealed**
(including 95 short 60-char envelopes - no length exclusion beyond
the 60-char envelope floor). Bundled asset `assets/configfile.json`:
Version 1.01, 1 Server, 66 Networks; 22/22 field envelopes open.
Every key preserved (generic recursive scan, no whitelist).

No own text scheme: the manifest only declares the generic `v2rayng`
scheme; file import is `.htv` (`application/x-htv`, path `.*\.htv`,
ConfigFileParser).

Pending: a real `.htv` exported by the app on a phone for end-to-end
confirmation (round-trip is synthetic with the real method).
