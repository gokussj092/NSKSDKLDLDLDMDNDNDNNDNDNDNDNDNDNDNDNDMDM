# RY Tunnel Lite v1.11.27.1

Package `co.strongteam.pokz`, versionCode 25. New app in SP-DECODE: no
prior live card, supplied integration, icon or `.rylite` route in
remote CAT 136 (`8b942c6e`).

## Files

| File | Description |
|---|---|
| `RY_Tunnel_Lite.py` | Catalog: POST + full decryption (outer envelope and inner field envelopes). |
| `RY_Tunnel_Lite_archivos.py` | `.rylite` profile files (same envelope, inner fields decoded). |
| `configfile.json` | Bundled asset from v1.11.27.1 (self-test). |
| `manifest.json` | Integration manifest. |
| `test_ry_tunnel_lite.py` | Synthetic tests (round-trips, generic field scan, sealed counting). |
| `RY_Tunnel_Lite.png` | Original 192x192 icon. |

## Catalog (verified 2026-12-18)

```
POST https://strongteam.co/api/rytunnelnew/
Content-Type: application/x-www-form-urlencoded
User-Agent: Go-http-client/1.1
Body: hash=xsandokUpdatex
```

`CU()` in `libgojni.so` builds exactly that request. Response HTTP 200
(515,985 bytes): Base64 with one marker letter inserted at index 3
(length 1 mod 4; `decrypt()` strips index 3). Envelope
`Base64(salt[16] || nonce[12] || AES-256-GCM(key, nonce, AAD=salt))`,
`key = Argon2id(password, salt, t=3, memory=1024 KiB, threads=1,
32 B)`. `KEY_LIVE` (.rodata 0x365644, Encrypt/decrypt) opens the live
catalog and `.rylite` exports; `KEY_FIELD` (.rodata 0x365664, EO/DO)
opens `assets/configfile.json` (plain Base64, no marker) and inner
field envelopes. Both are the shared StrongTeam new-core constants
(also BC Net Lite build 15).

Live result: **Version 1.26, 15 Servers, 500 Networks**. 130
field-envelope locations (130 unique): **130/130 open, 0 sealed**.
Bundled asset `assets/configfile.json`: Version 1.01, 13 Servers, 495
Networks; 6/6 field envelopes open. Every key preserved (generic
recursive scan, no whitelist).

No own text scheme: the manifest only declares the generic `v2rayng`
scheme; file import is `.rylite` (`application/x-rylite`,
ConfigFileParser).

Pending: a real `.rylite` exported by the app on a phone for end-to-end
confirmation (round-trip is synthetic with the real method).
