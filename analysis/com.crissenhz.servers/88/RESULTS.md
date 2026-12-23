# Results — CrissenHz Servers 8.8/code 88 (CAT 168, not deployed)

TeamHz-family white-label. Paired live sources identical to TeamHz
Plus (Firebase Remote Config): servers Version 396 (42 servers) +
users Version 406 (1 user).

Field layer deobfuscated from the 8.8 APK (GenCompat, plain Java,
control-flow flattened, no native code, no Play Integrity, nothing
device-bound): Base64url(crypt(Base64(AES-128-CBC/PKCS5 IV zero,
Caesar+7(plaintext))))), static server/user keys from <clinit>,
crypt = xorshift32(13/17/5) stream over the deriveKey() table.
Verified live 2026-12-22: 98/98 sealed fields open (ServerIP 38,
SNI 22, Payload 9, DNS/SlowDNS, UDP, proxy, V2Ray, user credentials),
0 sealed, complete. Card leaves PARTIAL_CATALOG_IDS; counts unchanged
(227 apps / 356 formats / 152 supplied / 158 text). A field that stops
opening degrades to honest partial instead of fabricated data.
TeamHz Plus entry unchanged (same paired catalog, separate decision).

.sks already registered (synthetic verified opening), hexsecure://
already registered; neither duplicated. No cloud, no tokens.
Missing: real .sks/hexsecure sample. Forensic verdict DOUBTFUL
(ANALYSIS.md). Not deployed (server nor bot).
