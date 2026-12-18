# FLY NET VPN FlynetV4

Package `co.strongteam.civ3udp`, versionCode 112 (APKS filename says 1;
the manifest is authoritative). Prior SP-DECODE state: only the frozen C0
`ultra.py` `.flynet`/`.flynetvpn` file route with the same two format
passwords; no live card, no supplied integration, no icon, and the real
export suffix `.fly` was not registered. This build rotates nothing; it
adds the live card and `.fly`.

## Files

| File | Description |
|---|---|
| `FlyNet_VPN.py` | Catalog: GET + full decryption (outer envelope and inner field envelopes). |
| `FlyNet_VPN_archivos.py` | `.fly` profile files (`.flynet`/`.flynetvpn` aliases; same envelope, inner fields decoded). |
| `configfile.json` | Bundled asset from FlynetV4 (self-test). |
| `manifest.json` | Integration manifest. |
| `test_flynet_vpn.py` | Synthetic tests (round-trips, generic field scan, sealed counting). |

## Catalog (verified 2026-12-18)

```
GET https://strongteam.co/api/flynet/v1/
User-Agent: FLY NET VPN
```

No form body and no hash: `CU()` in `libgojni.so` sends a plain GET, and
the server answers 404 `Invalid App Code` unless the User-Agent is exactly
the app name (a Go-http-client agent or a POST hash both 404). Response
HTTP 200 `text/html` (255,704 bytes): Base64 with **no** marker letter.
Envelope `Base64(salt[16] || nonce[12] || AES-256-GCM(key, nonce,
AAD=salt))`, `key = Argon2id(password, salt, t=3, memory=8192 KiB,
threads=1, 32 B)`. `KEY_LIVE` (.rodata 0x34f94e, Encrypt/decrypt) opens
the live catalog and `.fly` exports; `KEY_FIELD` (.rodata 0x34c85f,
EO/DO) opens `assets/configfile.json` and inner field envelopes. Both are
the same constants already in the frozen C0 `ultra.py` flynetvpn profile.

Live result: **Version 2.19, 15 Servers, 232 Networks**. 699
field-envelope locations (699 unique): **699/699 open, 0 sealed**.
Bundled asset `assets/configfile.json`: Version 1.01, 13 Servers, 176
Networks; 130/130 field envelopes open. Every key preserved (generic
recursive scan, no whitelist).

No own text scheme: the manifest only declares the generic
`v2rayng://install-config` / `v2rayng://install-sub`; file import is
`.fly` (`application/x-fly`, ConfigFileParser).

Pending: a real `.fly` exported by the app on a phone for end-to-end
confirmation (round-trip is synthetic with the real method).
