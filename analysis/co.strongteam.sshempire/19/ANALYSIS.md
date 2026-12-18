# Bottle Tunnel VIP v1.7 — analysis

Package `co.strongteam.sshempire`, versionCode 19, versionName
`v1.7` (binary manifest). StrongTeam/Sandok family: v2rayNG fork,
Go core `libgojni.so` (AndroidLibXrayLite),
`assets/configfile.json` bundled catalog. Bundle `.apks`: base +
split_config.arm64_v8a + es + xhdpi.

## Prior state (remote CAT 140, head 8a4f3ed5, per coordinator)

181 apps / 326 formats / 103 supplied. No `bottle-tunnel-vip` card,
supplied entry, icon, decoder dir or `.bottle` file route in
CAT 140 (verified against the CAT 140 overlay supplied/file-formats
JSON and server-vpn-catalog/engine: no bottle/sshempire). Verdict:
NEW app, PARTIAL honest — method, asset and `.bottle` file format
complete, but the live catalog endpoint answered HTTP 404 at
analysis time, so no live envelope was obtained. Recommended
registration FILE_ONLY (formats 326->327 +`bottle`, supplied
103->104, apps unchanged 181) until the endpoint answers 200, then
flip to CONNECTED (apps 181->182). Coordinator's counts to confirm
against the batch.

## Method (disassembly of this APK's libgojni.so)

ELF sections: `.rodata` VA=off 0x387b60, `.gopclntab` 0x411960,
`.text` VA 0xf2dda0 (file off 0xf29da0); pclntab entry offsets are
relative to `.text` VA (header textStart 0). `CU` (VA 0x1a4e8f0):
GET `https://strongteam.co/api/bottletunnel/btv1.txt` (47 chars,
.rodata 0x3cbdec), header `User-Agent: Bottle Tunnel VIP`
(17 chars, .rodata 0x3986c6), no body; then `decrypt()` on the
body and JSON `Version` compare. `Encrypt`/`decrypt`: password
32 B (.rodata 0x3b35f0), Argon2id t=3, m=8192 KiB (x14=0x2000),
p=1, key 32 B, salt 16 B, nonce 12 B, AES-256-GCM AAD=salt,
Base64(salt||nonce||ct||tag) with a random marker letter inserted
at Base64 index 3 (`Encrypt` calls `randomLetter`, insert index 3;
`decrypt` strips index 3 when length % 4 == 1). `EO`/`DO`:
password 32 B (.rodata 0x3b3610, contiguous after the live key),
same Argon2id/GCM parameters, plain Base64, no marker. Literal
passwords live only in the decoder scripts.

## Live check (2026-12-18)

GET with the exact CU() request answered HTTP 404, 276 B
Apache/Cloudflare HTML page, twice (curl and decoder `--url`,
which reported DOWNLOAD_FAILED); the sibling Hassi endpoint
answered 200 (77,852 B) in the same session, so this is not a
network failure. No other strongteam.co/api URL exists in the dex
or libgojni strings. The app therefore runs on the bundled asset
(Version 1.01) until the vendor publishes btv1.txt.

## File / text

Manifest: `.bottle` import (`application/x-bottle`, path
`.*\.bottle`, ConfigFileParser); dex also carries `.bottle`. No
own URI scheme; only generic `v2rayng`.

## HMAC audit

No HMAC in catalog/file integrity (AES-GCM tag + Argon2id only),
none evidenced for transport/auth in the analyzed functions.
