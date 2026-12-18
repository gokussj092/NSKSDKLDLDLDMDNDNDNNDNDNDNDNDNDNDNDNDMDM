# MM Tunnel v1.12.14.1 (code 58) — rotation update

Play APKS supplied by the owner. Manifest: package
`co.strongteam.marvsudp`, versionCode 58, versionName `v1.12.14.1`.
Already in the repo as MM Tunnel build 48 (remote head `8039dc12`,
CAT 135): same id `mm-tunnel`, same `.mmt` extension. This build
rotates the catalog endpoint and the field key.

## Confirmed in this build

- `libgojni.so` arm64 `.rodata`: `https://strongteam.co/api/mmtunnelnew/`
  and `hash=xsandokUpdatex` (same body as build 48). FILE_SECRET still
  at 0x365722; a new 32-byte field/asset key (`FIELD_SECRET_NEW` in the
  decoders) sits right after it at 0x365742. Values live only in the
  decoder constants.
- Envelope unchanged in shape: Base64 + ASCII marker at index 3
  (live/export), `salt[16] || nonce[12] || AES-256-GCM(AAD=salt)`,
  Argon2id t=3, p=1, 32 B. Rotation is the memory cost and the field
  key: live/export FILE_SECRET at m=1024 (was 16384), asset/fields
  FIELD_SECRET_NEW at m=1024 (was the 21-byte FIELD_SECRET at 16384).
  Pre-rotation combinations are kept as fallback, decided by GCM tag.
- File intent `.mmt` only (`application/x-mmt`, `.*\.mmt`,
  ConfigFileParser). Text only generic `v2rayng://`.
- Field layer: generic recursive scan of every key (no whitelist);
  SlowDNSKey hex-64 excluded as plaintext (it is also what several
  field envelopes decrypt to). Unresolved values stay encoded and are
  counted with locations in `decryptionStatus`.
- The 37 Egypt-network envelopes that never opened in build 48 still
  do not open with any key/memory combination in this APK (named
  candidates at m=1024/4096/8192/16384 checked); same for
  `Networks[765].V2rayAddress`. Short V2rayUUID tokens (<=76 chars)
  and SlowDNSKey hex-64 are plaintext lookalikes (JetRoi pattern),
  not envelopes.
