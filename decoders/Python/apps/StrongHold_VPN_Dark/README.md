# StrongHold VPN Dark v1.11.23.1

Package `co.strongteam.dark`, versionCode 50. New live card in
SP-DECODE: no prior card, supplied entry, icon, decoder dir or
`.strong` file route in remote CAT 139 (178 apps / 324 formats /
100 supplied). Related but distinct: IRFAN VPN is
`com.jxgtm.stronghold`.

## Files

| File | Description |
|---|---|
| `StrongHold_VPN_Dark.py` | Catalog: POST + full decryption (outer envelope and inner field envelopes). |
| `StrongHold_VPN_Dark_archivos.py` | `.strong` profile files (same envelope, inner fields decoded). |
| `configfile.json` | Bundled asset from v1.11.23.1 (self-test). |
| `manifest.json` | Integration manifest. |
| `test_stronghold_vpn_dark.py` | Synthetic tests (round-trips, generic field scan, sealed counting). |
| `StrongHold_VPN_Dark.png` | Original 192x192 icon. |

## Catalog (verified 2026-12-18)

```
POST https://strongteam.co/api/strongholdvpndark/
Content-Type: application/x-www-form-urlencoded
User-Agent: Go-http-client/1.1
Body: hash=xsandokUpdatex&size=22.94
```

`CU()` in `libgojni.so` builds exactly that request: form
`hash="xsandokUpdatex"` plus `size` = base APK size in MiB with two
decimals (`getAppCode()`, 24,050,321 B -> 22.94), no auth. Response
HTTP 200 (424,549 bytes, deterministic, same sha256 in three
downloads): Base64 with a marker letter at index 3 (length 1 mod 4;
`decrypt()` strips index 3). Envelope
`Base64(salt[16] || nonce[12] || AES-256-GCM(key, nonce, AAD=salt))`,
`key = Argon2id(password, salt, t=3, memory=1024 KiB, threads=1,
32 B)`. `KEY_LIVE` (32 B, .rodata 0x36571b, Encrypt/decrypt) opens
the live catalog and `.strong` exports; `KEY_FIELD` (32 B, .rodata
0x36573b, EO/DO) opens `assets/configfile.json` (plain Base64, no
marker) and inner field envelopes. Both recovered by disassembly of
this APK; literal values live only in the scripts.

Live result: **Version 10.43, 23 Servers, 420 Networks**. 240
field-envelope locations (240 unique): **240/240 open, 0 sealed**.
`V2rayUUID` values (76/86 chars, Base64url) are plain tokens in this
catalog - they do not open with either key - so the 38/76 length
exclusion stands; hex-64 `SlowDNSKey` is plain too. Bundled asset
`assets/configfile.json`: Version 1.01, 8 Servers, 421 Networks;
61/61 field envelopes open. Every key preserved (generic recursive
scan, no whitelist).

No own text scheme: the manifest only declares the generic
`v2rayng` scheme; file import is `.strong`
(`application/x-strong`, path `.*\.strong`, ConfigFileParser).

Pending: a real `.strong` exported by the app on a phone for
end-to-end confirmation (round-trip is synthetic with the real
method).
