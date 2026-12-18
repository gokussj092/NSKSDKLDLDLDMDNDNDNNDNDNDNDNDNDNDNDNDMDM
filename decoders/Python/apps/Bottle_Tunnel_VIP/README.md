# Bottle Tunnel VIP v1.7

Package `co.strongteam.sshempire`, versionCode 19, versionName
`v1.7`. New app in SP-DECODE: no prior card, supplied entry, icon,
decoder dir or `.bottle` file route in remote CAT 140 (head
`8a4f3ed5`, 181 apps / 326 formats, 103 supplied).

## Files

| File | Description |
|---|---|
| `Bottle_Tunnel_VIP.py` | Catalog: GET + full decryption (outer envelope and inner field envelopes). |
| `Bottle_Tunnel_VIP_archivos.py` | `.bottle` profile files (same envelope, inner fields decoded). |
| `configfile.json` | Bundled asset from code 19 (self-test). |
| `manifest.json` | Integration manifest. |
| `test_bottle_tunnel_vip.py` | Synthetic tests (round-trips, generic field scan, sealed counting). |
| `Bottle_Tunnel_VIP.png` | Original 192x192 icon. |

## Catalog (partial honest, 2026-12-18)

```
GET https://strongteam.co/api/bottletunnel/btv1.txt
User-Agent: Bottle Tunnel VIP
```

`CU()` in `libgojni.so` builds exactly that request (no body, no
auth), but the endpoint answered **HTTP 404** (276 B, twice; the
sibling Hassi endpoint answered 200 in the same session), so **no
live catalog has been obtained yet** and the app must not be
registered CONNECTED until the endpoint answers 200. Recommended:
FILE_ONLY (requests `[]`) for now; the catalog module already
implements the GET for the flip.

Envelope `Base64(salt[16] || nonce[12] || AES-256-GCM(key, nonce,
AAD=salt))` with a random marker letter inserted at Base64 index 3
(`Encrypt()`/`decrypt()`), `key = Argon2id(password, salt, t=3,
memory=8192 KiB, threads=1, 32 B)`. `KEY_LIVE` (32 B, .rodata
0x3b35f0, Encrypt/decrypt) is the live/`.bottle`-export key;
`KEY_FIELD` (32 B, .rodata 0x3b3610, EO/DO) opens
`assets/configfile.json` (plain Base64, no marker) and inner field
envelopes. Both recovered by disassembly of this APK; literal
values live only in the scripts.

Bundled asset `assets/configfile.json`: **Version 1.01, 1 Server,
659 Networks**; 10 field-envelope locations (10 unique, all in
Servers[0], including 7 short 60-char envelopes): **10/10 open,
0 sealed**. Every key preserved (generic recursive scan, no
whitelist).

No own text scheme: the manifest only declares the generic
`v2rayng` scheme; file import is `.bottle`
(`application/x-bottle`, path `.*\.bottle`, ConfigFileParser).

Pending: the live endpoint answering 200 (then verify live
Version/servers/networks/fields and flip to CONNECTED), and a real
`.bottle` exported by the app on a phone for end-to-end
confirmation (round-trip is synthetic with the real method).
