# Bee VPN v1.11.27.1

Package `co.strongteam.beevpn`, versionCode 67. Rotated-key update
verified live 2026-12-18 (before: v1.10.11.2, build 65, whose endpoint
and keys no longer open the current catalog/asset).

## Files

| File | Description |
|---|---|
| `Bee_VPN.py` | Catalog: POST + full decryption (outer envelope and inner field envelopes). |
| `Bee_VPN_archivos.py` | `.bee` profile files (same envelope; rotated keys first, pre-rotation fallback). |
| `manifest.json` | Integration manifest. |
| `test_bee_vpn.py` | Synthetic tests (round-trips, generic field scan, sealed counting). |

Python 3.10+, standard library only in the scripts (pure Argon2id +
AES-256-GCM); the worker uses argon2-cffi for the same primitive and
decrypts inner fields in parallel.

## Catalog (verified 2026-12-18)

```
POST https://strongteam.co/api/beevpnnew/
Content-Type: application/x-www-form-urlencoded
User-Agent: Go-http-client/1.1
Body: hash=xsandokUpdatexx
```

The pre-rotation body (`hash=xsandokUpdatex`, `/api/beevpn/`) gets
`403 {"success":false,"message":"Invalid hash"}` on the new endpoint.
Response HTTP 200 `text/plain`: Base64 with one marker character
inserted at index 3. Envelope:
`Base64(salt[16] || nonce[12] || AES-256-GCM(key, nonce, AAD=salt))`,
`key = Argon2id(password, salt, time=3, memory=1024 KiB, threads=1,
32 B)`. Rotated K1 = live catalog and `.bee` export; rotated K2 =
bundled asset, `.bee` import fallback and inner fields. The
pre-rotation pair (memory=8192 KiB) stays as fallback so build-65
catalogs and files still open.

Live result: **Version 1.59, 42 Servers, 674 Networks**. Most network
fields are plaintext in this generation. 348 envelope locations
(328 unique): 316 unique open, **12 unique stay sealed at 32
locations** (`Networks[14]` and the Kazakhstan block
`Networks[616-626]`: Payload/SNI/V2rayConfig/BugDNS/CustomProxy/
V2rayAddress/V2rayHost/V2raySNI). No key in this APK opens them; they
stay encoded as-is and are reported in `failed_fields` /
`decryptionStatus`. Every other field is complete and every key is
preserved (generic recursive scan, no whitelist). Bundled asset:
Version 1.01, 1 Server, 670 Networks (opens with rotated K2; its
single server's 6 field values open to a second envelope layer that
no key in the APK opens, and the same 12 network values stay sealed).

No own text scheme: the manifest only declares the generic
`v2rayng://install-config` / `v2rayng://install-sub`.

Pending: a real `.bee` exported by the app on a phone for end-to-end
confirmation (round-trip is synthetic with the real method).
