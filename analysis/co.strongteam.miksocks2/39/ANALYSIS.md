# Fix Tunnel VPN v3.01 — analysis

Package `co.strongteam.miksocks2`, versionCode 39, versionName `v3.01`
(the `_26_` in the APKS filename is not the versionCode). StrongTeam/
Sandok family: v2rayNG fork, Go core `libgojni.so` (AndroidLibXrayLite),
`assets/configfile.json` bundled catalog.

## Prior state (remote CAT 137, aae9f150, verified by API)

No `fix-tunnel-vpn` card, supplied entry, icon, decoder dir or
`analysis/co.strongteam.miksocks2/` in the remote tree (8,262 entries).
Only pre-existing traces: `file-formats.json` suffix `fix`
("FIX TUNNEL", offline+cloud) served by the frozen C0 ultra.py route.
Fx Tunnel (`com.fx.tunnel`, `.fxt`) is a different app. Verdict: NEW
live card, complete; formats stay 322, supplied 97->98, apps 175->176.

## Method (disassembly of this APK's libgojni.so)

Go pclntab at file offset 0x411900; text VA base 0xf2d920.
`CU` (0x1a4e480): GET `https://strongteam.co/api/fixtunnel/v1/fixv2.txt`
(48 chars, .rodata 0x3cd018), header `User-Agent: Fix Tunnel VPN`
(14 chars), no body; then `decrypt()` on the body and JSON `Version`
compare. `Encrypt`/`decrypt`: password 32 B at .rodata 0x3b35f9,
Argon2id t=3, m=8192 KiB (x14=0x2000), p=1, key 32 B, salt 16 B,
nonce 12 B, AES-256-GCM AAD=salt, Base64(salt||nonce||ct||tag) with a
random marker letter inserted at Base64 index 3. `EO`/`DO`: password
13 B at .rodata 0x392c64, same Argon2id/GCM parameters, plain Base64
(no marker). Literal passwords live only in the decoder scripts.

## File / text

Manifest: `.fix` import (`application/x-fix`, path `.*\.fix`,
ConfigFileParser). No own URI scheme; only generic `v2rayng`.

## HMAC audit

No HMAC in catalog/file integrity (AES-GCM tag + Argon2id only), none
evidenced for transport/auth in the analyzed functions.
