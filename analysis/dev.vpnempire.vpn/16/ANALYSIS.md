# MT V2ray PRO v1.6 — analysis

Package `dev.vpnempire.vpn`, versionCode 16, versionName `v1.6`.
StrongTeam/Sandok family: v2rayNG fork, Go core `libgojni.so`
(AndroidLibXrayLite), `assets/configfile.json` bundled catalog.

## Prior state (remote CAT 139, commit 5fe4979a, verified via API)

Tree (8,331 entries, not truncated) has no `mtv2ray`/`vpnempire`/
`MT_V2ray`/`mt-v2ray` path: no card, supplied entry, icon, decoder
dir or analysis. `supplied-integrations.json` (100 apps) and
`server-vpn-catalog.mjs` (CATALOG_VERSION 139) have no MT entry.
But `file-formats.json` (324 formats) already registers `mtv2ray`
(MT V2RAY) and `mtv2raypro` (MT V2RAY PRO), both frozen C0
`decoders/Python/ultra.py` routes (C0_FORMAT_MATRIX:
experimental_ultra_sandok_argon2id_synthetic), whose `mtv2raypro`
profile already carries this exact URL, User-Agent and both format
passwords. Verdict: NEW live card complete, method/keys NOT rotated
vs C0; integrating takes supplied 100->101, apps 178->179, formats
stay 324 (both suffixes already registered).

## Method (disassembly of this APK's libgojni.so)

Go pclntab at file offset 0x411960; `.text` file offset 0xf28e70
(VA 0xf2ce70), function offsets relative to text start. `CU`
(entry 0xb20b70): GET
`https://strongteam.co/api/mtv2raypro/mtconfig.txt` (49 chars,
.rodata 0x3cdf0c), header `User-Agent: MT V2ray PRO` (12 chars,
.rodata 0x391a47), no body; then `decrypt()` on the body and JSON
`Version` compare. `Encrypt`/`decrypt`: password 32 B (.rodata
0x3b35e5), Argon2id t=3, m=8192 KiB (x14=0x2000), p=1, key 32 B,
salt 16 B, nonce 12 B, AES-256-GCM AAD=salt,
Base64(salt||nonce||ct||tag) with a random marker letter inserted
at Base64 index 3 (`randomLetter()`, alphabet .rodata 0x3d0dd2;
`decrypt()` strips index 3). `EO`/`DO`: password 32 B (.rodata
0x3b3605, contiguous after KEY_LIVE), same Argon2id/GCM parameters,
plain Base64. Literal passwords live only in the decoder scripts.

## File / text

Manifest: `.mtv2ray` import (`application/x-mtv2ray`, path
`.*\.mtv2ray`, ConfigFileParser). No own URI scheme; only generic
`v2rayng`. `.mtv2raypro` is the legacy registered suffix (same
keys/method, C0 profile).

## HMAC audit

No HMAC in catalog/file integrity (AES-GCM tag + Argon2id only), none
evidenced for transport/auth in the analyzed functions.
