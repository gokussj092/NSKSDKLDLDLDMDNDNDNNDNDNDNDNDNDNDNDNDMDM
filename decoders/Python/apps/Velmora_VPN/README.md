# Velmora VPN v1.12.14.1

Package `com.jx.sockshttp`, versionCode 10 (APKS filename says 19; the
manifest is authoritative). Prior SP-DECODE state: only the frozen C0
`ultra.py` `.vel` file route with pre-rotation passwords and the old
endpoint `https://strongteam.co/api/velmora/` (now HTTP 403); no live
card, no supplied integration, no icon. This build rotated keys and
endpoint, verified live 2026-12-18.

## Files

| File | Description |
|---|---|
| `Velmora_VPN.py` | Catalog: POST + full decryption (outer envelope and inner field envelopes). |
| `Velmora_VPN_archivos.py` | `.vel` profile files (same envelope; rotated keys first, pre-rotation fallback). |
| `manifest.json` | Integration manifest. |
| `test_velmora_vpn.py` | Synthetic tests (round-trips, generic field scan, sealed counting). |

## Catalog (verified 2026-12-18)

```
POST https://strongteam.co/api/velmoravpnnew/
Content-Type: application/x-www-form-urlencoded
User-Agent: Go-http-client/1.1
Body: hash=xsandokUpdatex
```

Response HTTP 200 `text/plain` (656,541 bytes): Base64 with one marker
letter inserted at index 3. Envelope
`Base64(salt[16] || nonce[12] || AES-256-GCM(key, nonce, AAD=salt))`,
`key = Argon2id(password, salt, t=3, memory=1024 KiB, threads=1, 32 B)`.
Rotated K1 (libgojni.so `.rodata` 0x36570c) = live catalog and `.vel`
export; rotated K2 (0x36572c) = bundled asset, `.vel` import fallback
and inner fields. Pre-rotation pair (memory=8192 KiB, the `ultra.py`
passwords) stays as fallback so old `.vel` files still open.

Live result: **Version 1.06, 8 Servers, 712 Networks**. 74
field-envelope locations (74 unique): **74/74 open, 0 sealed**.
Bundled asset `assets/configfile.json`: Version 1.01, 2 Servers, 710
Networks, 18/18 field envelopes open. Every key preserved (generic
recursive scan, no whitelist).

No own text scheme: the manifest only declares the generic
`v2rayng://install-config` / `v2rayng://install-sub`; file import is
`.vel` (`application/x-vel`, ConfigFileParser).

Pending: a real `.vel` exported by the app on a phone for end-to-end
confirmation (round-trip is synthetic with the real method).
