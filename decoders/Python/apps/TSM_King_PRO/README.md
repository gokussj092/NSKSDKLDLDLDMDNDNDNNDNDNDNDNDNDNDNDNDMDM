# TSM King PRO v1.10.11.1

Package `co.strongteam.gwapovpn`, versionCode 36, versionName
`v1.10.11.1`. New live card in SP-DECODE: no prior card, supplied
entry, icon or decoder dir in remote CAT 140 (head `8a4f3ed5`, 181
apps / 326 formats, 103 supplied). The `.tsm` suffix is already
registered in file-formats (TSM TUNNEL, C0), so formats do not change.

## Files

| File | Description |
|---|---|
| `TSM_King_PRO.py` | Catalog: GET + full decryption (outer envelope and inner field envelopes). |
| `TSM_King_PRO_archivos.py` | `.tsm` profile files (same envelope, inner fields decoded). |
| `configfile.json` | Bundled asset from code 36 (self-test). |
| `manifest.json` | Integration manifest. |
| `test_tsm_king_pro.py` | Synthetic tests (round-trips, generic field scan, sealed counting). |
| `TSM_King_PRO.png` | Original 192x192 icon. |

## Catalog (verified 2026-12-18)

```
GET https://anuambiav2ray.xyz/api/app?json=306e72da5fbed8326225
User-Agent: TSM King PRO
```

`CU()` in `libgojni.so` builds exactly that request (no body, no
auth). Response HTTP 200 (990,149 bytes, deterministic, same sha256 in
two downloads): Base64 with a random marker letter inserted at index
3 (length 1 mod 4; `decrypt()` strips index 3). Envelope
`Base64(salt[16] || nonce[12] || AES-256-GCM(key, nonce, AAD=salt))`,
`key = Argon2id(password, salt, t=3, memory=8192 KiB, threads=1,
32 B)`. `KEY_LIVE` (32 B, .rodata 0x365df9, Encrypt/decrypt) opens
the live catalog and `.tsm` exports; `KEY_FIELD` (32 B, .rodata
0x365e19, EO/DO) opens `assets/configfile.json` (plain Base64, no
marker) and inner field envelopes. Both recovered by disassembly of
this APK; literal values live only in the scripts.

Live result: **Version 1.28, 62 Servers, 748 Networks**. 1,832
field-envelope locations (1,826 unique): **1,832/1,832 open, 0
sealed** (including 529 short 60-char envelopes - no length exclusion
beyond the 60-char envelope floor; no envelope-shaped strings remain
after decoding). Bundled asset `assets/configfile.json`: Version
1.01, 61 Servers, 739 Networks; 1,696 locations (1,690 unique),
1,696/1,696 open, 0 sealed. Every key preserved (generic recursive
scan, no whitelist).

No own text scheme: the manifest only declares the generic `v2rayng`
scheme; file import is `.tsm` (`application/x-tsm`, path `.*\.tsm`,
ConfigFileParser).

Pending: a real `.tsm` exported by the app on a phone for end-to-end
confirmation (round-trip is synthetic with the real method).
