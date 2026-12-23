# CrissenHz Servers 8.8/code 88 — CAT 168

Package `com.crissenhz.servers`. TeamHz-family white-label: paired live
sources identical to TeamHz Plus, verified 2026-12-22 (servers Version
396, 42 servers + users Version 406, 1 user).

CAT 168 (not deployed): the 98 field values that stayed sealed since
CAT 164 now open. The field layer is plain Java in the app
(`GenCompat`, control-flow flattened, no native code, no Play
Integrity, nothing device-bound):
`Base64url(crypt(Base64(AES-128-CBC/PKCS5, IV zero, Caesar+7(plain)))))`
with static server/user keys recovered from `<clinit>` and a
deterministic xorshift32 `crypt()` stream over the `deriveKey()`
table. Live result: 98/98 open, 0 sealed, complete; the card leaves
`PARTIAL_CATALOG_IDS`. If a known field ever stops opening, the
decoder reports honest partial (`decryptionStatus`) instead of
fabricating data. TeamHz Plus keeps its own partial entry for now
(same paired catalog; separate decision).

`.sks` (already registered, synthetic verified) and `hexsecure://`
(already registered) are not duplicated; no real sample, no tokens,
no cloud. Not deployed.
