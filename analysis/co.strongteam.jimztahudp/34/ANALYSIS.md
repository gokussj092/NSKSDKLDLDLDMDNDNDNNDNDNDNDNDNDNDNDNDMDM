# Hassi Tunnel VPN "Hassi v4" — analysis

Package `co.strongteam.jimztahudp`, versionCode 34, versionName
`Hassi v4` (binary manifest; label "Hassi v4", dex `v2rayNG/Hassi v4`).
StrongTeam/Sandok family: v2rayNG fork, Go core `libgojni.so`
(AndroidLibXrayLite), `assets/configfile.json` bundled catalog.
Bundle `.apks`: base + split_config.arm64_v8a + es + xhdpi.

## Prior state (remote CAT 139, head 5fe4979a, per coordinator)

178 apps / 324 formats / 100 supplied. No `hassi-tunnel-vpn` card,
supplied entry, icon, decoder dir or `.htv` file route in CAT 139
(verified against the CAT 139 overlay supplied/file-formats JSON:
no hassi/jimztah/htv). Verdict: NEW live card, complete; integrating
it takes formats 324->325 (+`htv`), supplied 100->101, apps 178->179
(coordinator's counts to confirm against the batch).

## Method (disassembly of this APK's libgojni.so)

ELF sections: `.rodata` VA=off 0x387040, `.gopclntab` 0x410dd0,
`.text` VA 0xf2c000 (file off 0xf28000); pclntab entry offsets are
relative to `.text` VA (header textStart 0). `CU` (VA 0x1a4c930):
GET `https://strongteam.co/api/hassi/hassi2.txt` (42 chars, .rodata
0x3c4e87), header `User-Agent: Hassi Tunnel VPN` (16 chars, .rodata
0x39613e), no body; then `decrypt()` on the body and JSON `Version`
compare. `Encrypt`/`decrypt`: password 23 B (.rodata 0x3a1db1),
Argon2id t=3, m=8192 KiB (x14=0x2000), p=1, key 32 B, salt 16 B,
nonce 12 B, AES-256-GCM AAD=salt, plain Base64(salt||nonce||ct||tag)
with NO marker letter (decrypt() is a plain Base64 decode).
`EO`/`DO`: password 21 B (.rodata 0x39e8fe, same string minus the
trailing `II`), same Argon2id/GCM parameters, plain Base64. Literal
passwords live only in the decoder scripts.

## File / text

Manifest: `.htv` import (`application/x-htv`, path `.*\.htv`,
ConfigFileParser); dex also carries `.htv`. No own URI scheme; only
generic `v2rayng`.

## HMAC audit

No HMAC in catalog/file integrity (AES-GCM tag + Argon2id only), none
evidenced for transport/auth in the analyzed functions.
