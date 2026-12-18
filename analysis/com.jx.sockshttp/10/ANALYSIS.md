# Velmora VPN v1.12.14.1 (com.jx.sockshttp, code 10) — analysis

StrongTeam/Sandok family: v2rayNG fork (`com.v2ray.ang`), LSParanoid
string obfuscation (`Deobfuscator$VelmoraVPN$app`), Go core in
`libgojni.so` (AndroidLibXrayLite, project path `velmora/`).

Prior SP-DECODE state (remote head ac4ce37d, CAT 134): only the frozen
C0 `ultra.py` `.vel` file route (`VEL TUNNEL` in file-formats, 319
formats), pre-rotation passwords, inert endpoint
`https://strongteam.co/api/velmora/` (now HTTP 403). No live card, no
supplied integration, no icon, no text format.

This build: endpoint string in libgojni.so
`https://strongteam.co/api/velmoravpnnew/`, form hash `xsandokUpdatex`
(single x, unlike Bee's rotated xx). Rotated 32-char keys in `.rodata`
0x36570c (K1 live/export) and 0x36572c (K2 asset/fields), recovered by
candidate scan verified against the real asset/live envelopes.
Argon2id t=3, m=1024 KiB, AES-256-GCM AAD=salt, marker letter at
Base64 index 3 on the live body. Pre-rotation pair (m=8192 KiB) kept
as fallback.

Manifest: `.vel` import (`application/x-vel`, octet-stream,
`.*\.vel`, ConfigFileParser); only generic
`v2rayng://install-config` / `install-sub` schemes — no own text
scheme. Icon: adaptive, white background + xxxhdpi foreground.
