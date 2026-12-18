# PTI PROXY VPN v18

Package `co.strongteam.pokzudp`, versionCode 18. New live card in
SP-DECODE: no prior card, supplied entry, icon, decoder dir or `.pti`
file route in remote CAT 138 (177 apps / 323 formats). Related but
distinct: RY Tunnel Lite is `co.strongteam.pokz`.

## Files

| File | Description |
|---|---|
| `PTI_Proxy_VPN.py` | Catalog: GET + full decryption (outer envelope and inner field envelopes). |
| `PTI_Proxy_VPN_archivos.py` | `.pti` profile files (same envelope, inner fields decoded). |
| `configfile.json` | Bundled asset from v18 (self-test). |
| `manifest.json` | Integration manifest. |
| `test_pti_proxy_vpn.py` | Synthetic tests (round-trips, generic field scan, sealed counting). |
| `PTI_Proxy_VPN.png` | Original 192x192 icon. |

## Catalog (verified 2026-12-18)

```
GET https://strongteam.co/api/pti/v1/
User-Agent: PTI PROXY VPN
```

`CU()` in `libgojni.so` builds exactly that request (no body, no
auth). Response HTTP 200 (398,764 bytes, deterministic, same sha256 in
two downloads): plain Base64 with **no** marker letter (length 0 mod 4;
`decrypt()` is a plain Base64 decode). Envelope
`Base64(salt[16] || nonce[12] || AES-256-GCM(key, nonce, AAD=salt))`,
`key = Argon2id(password, salt, t=3, memory=8192 KiB, threads=1,
32 B)`. `KEY_LIVE` (17 B, .rodata 0x34c861 + immediates,
Encrypt/decrypt) opens the live catalog and `.pti` exports;
`KEY_FIELD` (15 B, immediates, EO/DO) opens `assets/configfile.json`
(plain Base64, no marker) and inner field envelopes. Both recovered by
disassembly of this APK; literal values live only in the scripts.

Live result: **Version 1.72, 19 Servers, 242 Networks**. 1,749
field-envelope locations (1,749 unique): **1749/1749 open, 0 sealed**
(including short 60-char `V2rayUUID` envelopes in 12 of 19 servers - no
length exclusion beyond the 60-char envelope floor). Bundled asset
`assets/configfile.json`: Version 1.01, 17 Servers, 68 Networks;
182/182 field envelopes open. Every key preserved (generic recursive
scan, no whitelist).

No own text scheme: the manifest only declares the generic `v2rayng`
scheme; file import is `.pti` (`application/x-pti`, path `.*\.pti`,
ConfigFileParser).

Pending: a real `.pti` exported by the app on a phone for end-to-end
confirmation (round-trip is synthetic with the real method).
