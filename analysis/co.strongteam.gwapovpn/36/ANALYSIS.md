# TSM King PRO v1.10.11.1 — analysis

Package `co.strongteam.gwapovpn`, versionCode 36, versionName
`v1.10.11.1` (binary manifest; label "TSM King PRO").
StrongTeam/Sandok family: v2rayNG fork, Go core `libgojni.so`
(AndroidLibXrayLite), `assets/configfile.json` bundled catalog.
Bundle `.apks`: base + split_config.arm64_v8a + es + xhdpi.

## Prior state (remote CAT 140, head 8a4f3ed5, per coordinator)

181 apps / 326 formats / 103 supplied. No `tsm-king-pro` card,
supplied entry, icon or decoder dir in CAT 140 (verified against the
CAT 140 overlay supplied/file-formats JSON: no tsm-king-pro/gwapo;
`.tsm` already registered as TSM TUNNEL, offline+cloud, C0).
Verdict: NEW live card, complete; integrating it takes supplied
103->104, apps 181->182, formats unchanged 326 (coordinator's counts
to confirm against the batch).

## Method (disassembly of this APK's libgojni.so)

ELF sections: `.rodata` VA=off 0x33da60, `.text` VA=off 0x523350;
`.gopclntab` header at file 0x13fdc60 (magic 0xfffffff1, go1.24.3),
entry offsets relative to `.text` VA. `CU` (VA 0x1015790): GET
`https://anuambiav2ray.xyz/api/app?json=306e72da5fbed8326225`
(59 chars, .rodata 0x387358), header `User-Agent: TSM King PRO`
(12 chars, .rodata 0x3470b1), no body; then `decrypt()` on the body
and JSON `Version` compare. `Encrypt`/`decrypt`: password 32 B
(.rodata 0x365df9), Argon2id t=3, m=8192 KiB (x14=0x2000), p=1,
key 32 B, salt 16 B, nonce 12 B, AES-256-GCM AAD=salt,
Base64(salt||nonce||ct||tag) with a random marker letter inserted at
index 3 (Encrypt appends randomLetter() there; decrypt() strips
index 3 before Base64 decode). `EO`/`DO`: password 32 B (.rodata
0x365e19, the 32 bytes right after KEY_LIVE), same Argon2id/GCM
parameters, plain Base64. Literal passwords live only in the decoder
scripts.

## File / text

Manifest: `.tsm` import (`application/x-tsm`, path `.*\.tsm`,
ConfigFileParser). No own URI scheme; only generic `v2rayng`.

## HMAC audit

No HMAC in catalog/file integrity (AES-GCM tag + Argon2id only), none
evidenced for transport/auth in the analyzed functions.
