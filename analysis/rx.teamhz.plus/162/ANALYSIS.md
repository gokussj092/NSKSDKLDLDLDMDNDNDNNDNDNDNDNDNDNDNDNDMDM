# TeamHz Plus 16.2/code 162 (`rx.teamhz.plus`) — CAT 164 update

Update of the integrated 16.1/code 161 partial card (not new, not a
repeat). Base remote `6674a67c`, CATALOG_VERSION stays 164, counts
unchanged 212 apps / 348 formats / 135 supplied / 151 text. Staging
only: no push, no deploy, no Play.

Splits extracted before analysis: base + arm64-v8a (all 19 native
libs, incl. `libhexsecure.so`) + es + xhdpi. Manifest: package
`rx.teamhz.plus`, versionName 16.2, versionCode 162, no custom
scheme/mime (only https/sms/tel + calendar insert).

Routes: file none (no import/export, no `.sks`; bundled
`assets/flags/lulu.png` v300/5 servers/82 leaves and `r4c8.dat`
v282/1 user/10 leaves still decode with the existing chain);
text `hexsecure://` already registered (2 embedded samples in the
16.2 native lib decode with the existing key; real link still
missing); cloud none found; live paired catalog re-fetched exact
(plain GET, no auth) 2026-12-20: servers Version 396/42, users
Version 406/1, 647 data leaf fields, 98 sealed per-server AEAD
fields reported via `decryptionStatus` — PARTIAL honest,
`(Parcial)` label, never presented complete. Alternate sources
remain unfetched (different unrecovered key, as in 161).

Play Integrity/AppCheck: SDK registrars are present in the dex, but
no app-code token request was found and the live catalog answers a
plain GET, so the catalog is not sealed by Play Integrity and no
phone catalog ZIP is needed. New 512x512 icon from
`assets/flags/icon.png`. No tokens/env.
