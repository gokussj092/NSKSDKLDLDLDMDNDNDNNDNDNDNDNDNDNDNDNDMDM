# MT V2ray PRO v1.6

Package `dev.vpnempire.vpn`, versionCode 16, versionName `v1.6`. New
live card in SP-DECODE: remote CAT 139 (commit `5fe4979a`, 178 apps /
324 formats) has no `mt-v2ray-pro` card, supplied entry, icon, decoder
dir or `analysis/dev.vpnempire.vpn`. The `.mtv2ray`/`.mtv2raypro`
suffixes already exist as frozen C0 `ultra.py` file routes
(experimental synthetic) with the same endpoint and the same two
format passwords verified in this APK — no key rotation. This
supplied decoder adds the live card plus generic recursive field
decoding (nothing dropped); the C0 route stays as fallback.

## Files

| File | Description |
|---|---|
| `MT_V2ray_PRO.py` | Catalog: GET + full decryption (outer envelope and inner field envelopes). |
| `MT_V2ray_PRO_archivos.py` | `.mtv2ray`/`.mtv2raypro` profile files (same envelope, inner fields decoded). |
| `configfile.json` | Bundled asset from v1.6 (self-test). |
| `manifest.json` | Integration manifest. |
| `test_mt_v2ray_pro.py` | Synthetic tests (round-trips, generic field scan, sealed counting). |
| `MT_V2ray_PRO.png` | Original 192x192 icon. |

## Catalog (verified 2026-12-18)

```
GET https://strongteam.co/api/mtv2raypro/mtconfig.txt
User-Agent: MT V2ray PRO
```

`CU()` in `libgojni.so` builds exactly that request (no body, no
auth). Response HTTP 200 (957,785 bytes, sha256
`32dd9db82c04e177bf7cc1967bb36b3405b03351be291233fbccf578ff042247`):
Base64 **with** a random marker letter at index 3 (length 1 mod 4;
`decrypt()` strips it). Envelope
`Base64(salt[16] || nonce[12] || AES-256-GCM(key, nonce, AAD=salt))`,
`key = Argon2id(password, salt, t=3, memory=8192 KiB, threads=1,
32 B)`. `KEY_LIVE` (32 B, .rodata 0x3b35e5, Encrypt/decrypt) opens
the live catalog and `.mtv2ray` exports; `KEY_FIELD` (32 B, .rodata
0x3b3605, EO/DO) opens `assets/configfile.json` (plain Base64, no
marker) and inner field envelopes. Both recovered by disassembly of
this APK; literal values live only in the scripts.

Live result: **Version 2.15, 74 Servers, 742 Networks**. 1,844
field-envelope locations (1,838 unique): **1838/1838 unique open,
0 sealed** (generic recursive scan over every string, no whitelist,
every key preserved). Bundled asset `assets/configfile.json`:
Version 1.01, 1 Server, 1 Network; 17/17 field envelopes open.

No own text scheme: the manifest only declares the generic `v2rayng`
scheme; file import is `.mtv2ray` (`application/x-mtv2ray`, path
`.*\.mtv2ray`, ConfigFileParser). `.mtv2raypro` is the legacy suffix
already registered in file-formats (same keys/method).

Pending: a real `.mtv2ray` exported by the app on a phone for
end-to-end confirmation (round-trip is synthetic with the real
method).
