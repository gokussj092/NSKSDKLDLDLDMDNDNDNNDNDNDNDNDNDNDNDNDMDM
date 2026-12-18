# Big Boss VPN "BigBoss_3"

Package `co.strongteam.jimztah`, versionCode 32, versionName
`BigBoss_3`. New app in SP-DECODE: no prior card, supplied entry, icon,
decoder dir or `.big` file route in CAT 140 (head `8a4f3ed5`, 181 apps /
326 formats, 103 supplied).

## Files

| File | Description |
|---|---|
| `Big_Boss_VPN.py` | Catalog/asset: full decryption (outer envelope and inner field envelopes); `--url` fetch if the endpoint ever comes up. |
| `Big_Boss_VPN_archivos.py` | `.big` profile files (same envelope, inner fields decoded). |
| `configfile.json` | Bundled asset from code 32 (self-test). |
| `manifest.json` | Integration manifest. |
| `test_big_boss_vpn.py` | Synthetic tests (round-trips, generic field scan, sealed counting). |
| `Big_Boss_VPN.png` | Original 192x192 icon. |

## Catalog: live endpoint dead, asset complete (verified 2026-12-18)

The app (Volley `StringRequest`, MainActivity `onResume`) does

```
GET https://strongteam.co/api/bigboss/?appcode=<current Version double>
```

That endpoint answers **HTTP 404 (Apache)** for every appcode
(32, 1.26, 1.0, 0, 0.0, 1, 2.0, empty) and User-Agent tried, and POST
also 404s, while sibling endpoints on the same host (e.g. Hassi)
answer 200 the same day. The live catalog is not deployed
server-side: **no live card** — supplied entry must be `FILE_ONLY`
with `requests: []` until the endpoint answers 200 and a live body
verifies with this decoder.

Bundled asset `assets/configfile.json` (27,024 B, plain Base64, no
marker letter): **Version 1.26, 1 Server, 9 Networks; 72 field
envelopes (72 unique), 72/72 open, 0 sealed** (generic recursive
scan, every key preserved, 104-char empty-plaintext envelopes
included).

Envelope `Base64(salt[16] || nonce[12] || AES-256-GCM(key, nonce,
AAD=none) ciphertext||tag || HMAC-SHA256(key, salt||nonce||ct||tag)[32])`,
`key = Argon2id(password, salt, t=3, memory=65536 KiB, threads=4,
32 B)`. Single 15 B password built from immediates in `EO()`/`DO()`
of this APK's `libgojni.so`; it opens catalog, asset, `.big` exports
and inner fields. Literal value lives only in the scripts.

No own text scheme: the manifest only declares the generic `v2rayng`
scheme; file import is `.big` (`application/x-big`, path `.*\.big`,
ConfigFileParser).

Pending: a real `.big` exported by the app on a phone for end-to-end
confirmation (round-trip is synthetic with the real method), and the
live endpoint coming up.
