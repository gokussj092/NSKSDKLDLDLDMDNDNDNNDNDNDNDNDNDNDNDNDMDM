# StrongHold VPN Dark v1.11.23.1 — analysis

Package `co.strongteam.dark`, versionCode 50, versionName
`v1.11.23.1`. StrongTeam/Sandok family: v2rayNG fork, Go core
`libgojni.so` (AndroidLibXrayLite), `assets/configfile.json`
bundled catalog.

## Prior state (remote CAT 139, per coordinator)

No `stronghold-vpn-dark` card, supplied entry, icon, decoder dir or
`.strong` file route in CAT 139 (178 apps / 324 formats / 100
supplied; supplied + file-formats + tree checked). Related but
distinct: IRFAN VPN is `com.jxgtm.stronghold` (different package,
keys and endpoint). Verdict: NEW live card, complete; integrating
it takes formats 324->325 (+`strong`), supplied 100->101, apps
178->179 (coordinator's counts to confirm against the batch).

## Method (disassembly of this APK's libgojni.so)

Go pclntab at file offset 0x13fbb00; `.text` VA 0x522100 (file
offset = VA), function offsets relative to text start. `CU`
(VA 0x10138d0): POST `https://strongteam.co/api/strongholdvpndark/`
(44 chars, .rodata 0x378fb6), form map `hash="xsandokUpdatex"`
(14 chars, .rodata 0x348bfe) plus `size` =
`FormatFloat(getAppCode(), 'f', 2, 64)` where `getAppCode()` is the
base APK size in MiB (bytes x 9.5367431640625e-07; 24,050,321 B ->
`22.94`), header `Content-Type: application/x-www-form-urlencoded`,
no User-Agent set (Go default `Go-http-client/1.1`); then
`decrypt()` on the body and JSON `Version` compare.
`Encrypt`/`decrypt`: password 32 B (.rodata 0x36571b), Argon2id
t=3, m=1024 KiB (x14=0x400), p=1, key 32 B, salt 16 B, nonce 12 B,
AES-256-GCM AAD=salt, Base64(salt||nonce||ct||tag) with a marker
letter inserted at index 3 (Encrypt appends `randomLetter` there;
decrypt strips index 3 when length is 1 mod 4). `EO`/`DO`: password
32 B (.rodata 0x36573b), same Argon2id/GCM parameters, plain
Base64. Literal passwords live only in the decoder scripts.

## File / text

Manifest: `.strong` import (`application/x-strong`, path
`.*\.strong`, ConfigFileParser). No own URI scheme; only generic
`v2rayng`.

## HMAC audit

No HMAC in catalog/file integrity (AES-GCM tag + Argon2id only),
none evidenced for transport/auth in the analyzed functions.
