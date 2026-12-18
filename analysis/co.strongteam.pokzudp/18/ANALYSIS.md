# PTI PROXY VPN v18 — analysis

Package `co.strongteam.pokzudp`, versionCode 18, versionName `v18`.
StrongTeam/Sandok family: v2rayNG fork, Go core `libgojni.so`
(AndroidLibXrayLite), `assets/configfile.json` bundled catalog.

## Prior state (remote CAT 138, commit 48d922ff, per coordinator)

No `pti-proxy-vpn` card, supplied entry, icon, decoder dir or `.pti`
file route in CAT 138 (177 apps / 323 formats). Related but distinct:
RY Tunnel Lite is `co.strongteam.pokz` (different package, keys and
endpoint). Verdict: NEW live card, complete; integrating it takes
formats 323->324 (+`pti`), supplied +1, apps 177->178 (coordinator's
counts to confirm against the batch).

## Method (disassembly of this APK's libgojni.so)

Go pclntab at file offset 0x411900; `.text` VA 0x5258a0 (file
0x5218a0), function offsets relative to text start. `CU`
(VA 0x1016900): GET `https://strongteam.co/api/pti/v1/` (33 chars,
.rodata 0x367551), header `User-Agent: PTI PROXY VPN` (13 chars,
.rodata 0x347969), no body; then `decrypt()` on the body and JSON
`Version` compare. `Encrypt`/`decrypt`: password 17 B (.rodata
0x34c861 first 9 B + immediates), Argon2id t=3, m=8192 KiB
(x14=0x2000), p=1, key 32 B, salt 16 B, nonce 12 B, AES-256-GCM
AAD=salt, plain Base64(salt||nonce||ct||tag) with NO marker letter
(decrypt() is a plain Base64 decode). `EO`/`DO`: password 15 B built
entirely from immediates (same string minus the trailing `II`), same
Argon2id/GCM parameters, plain Base64. Literal passwords live only in
the decoder scripts.

## File / text

Manifest: `.pti` import (`application/x-pti`, path `.*\.pti`,
ConfigFileParser). No own URI scheme; only generic `v2rayng`.

## HMAC audit

No HMAC in catalog/file integrity (AES-GCM tag + Argon2id only), none
evidenced for transport/auth in the analyzed functions.
