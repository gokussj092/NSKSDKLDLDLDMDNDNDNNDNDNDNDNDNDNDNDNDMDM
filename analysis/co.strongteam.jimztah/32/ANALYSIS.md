# Big Boss VPN "BigBoss_3" — analysis

Package `co.strongteam.jimztah`, versionCode 32, versionName
`BigBoss_3` (binary manifest; label "Big Boss VPN", dex
`v2rayNG/BigBoss_3`). StrongTeam/Sandok family: v2rayNG fork, Go core
`libgojni.so` (AndroidLibXrayLite), `assets/configfile.json` bundled
catalog. Bundle `.apks`: base + split_config.arm64_v8a + es + xhdpi.

## Prior state (CAT 140, head 8a4f3ed5, per coordinator)

181 apps / 326 formats / 103 supplied. No `big-boss-vpn` card,
supplied entry, icon, decoder dir or `.big` file route in CAT 140
(verified against the CAT 140 overlay supplied/file-formats JSON: no
bigboss/jimztah-without-udp/`big` suffix; Hassi is the different
package `co.strongteam.jimztahudp`). Verdict: NEW app, not a repeat;
file/asset complete, live catalog endpoint dead (below), so supplied
`FILE_ONLY`, no live card. Integrating it takes formats 326->327
(+`big`), supplied 103->104, apps unchanged (no card; coordinator's
counts to confirm against the batch).

## Method (disassembly of this APK's libgojni.so + dex)

ELF: `.rodata` VA=off 0x33c400, `.text` VA 0x5242c0 (file off
0x5202c0), `.gopclntab` (pcHeader) file off 0x13f5120 in
`.data.rel.ro`, 36,586 funcs, textStart 0 (entryoff + .text VA).
AndroidLibXrayLite exposes only `EO` (VA 0x1011650) and `DO`
(VA 0x1011b90) for crypto — no CU/Encrypt/decrypt. Both build the
same single 15 B password from immediates (mov/movk, stored at
offset 0 and unaligned offset 7), Argon2id t=3 (x13), memory
65536 KiB (x14=0x10000), threads 4 (x15), key 32 B, salt 16 B,
nonce 12 B. `EO` seals AES-256-GCM (AAD=none) and appends
HMAC-SHA256(key, salt||nonce||ct||tag); `DO` plain-Base64-decodes,
verifies that HMAC in constant time ("HMAC verification failed"),
then AES-GCM-opens with no AAD. Envelope:
`Base64(salt[16] || nonce[12] || ct||tag || HMAC[32])`, minimum
76 raw bytes / 104 Base64 chars (empty plaintext). Literal password
lives only in the decoder scripts.

Catalog fetch is in dex (classes3.dex): MainActivity `onResume`
coroutine builds `https://strongteam.co/api/bigboss/?appcode=` +
current catalog Version as a double and enqueues a Volley
StringRequest GET. Verified 2026-12-18: HTTP 404 (Apache) for
appcode 32/1.26/1.0/0/0.0/1/2.0/empty, several User-Agents, and POST;
sibling strongteam.co endpoints answer 200 the same day. Live
catalog not deployed server-side.

## File / text

Manifest: `.big` import (`application/x-big`, path `.*\.big`,
ConfigFileParser); dex also carries `.big`. No own URI scheme; only
generic `v2rayng`.

## HMAC audit

HMAC-SHA256 with the Argon2id-derived key over
salt||nonce||ciphertext||tag, verified constant-time in DO before
AES-GCM open. No other HMAC evidenced for transport/auth.
