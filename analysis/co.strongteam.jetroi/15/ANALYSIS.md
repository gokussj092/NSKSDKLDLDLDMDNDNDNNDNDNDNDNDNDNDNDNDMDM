# BC Net Lite v1.11.27.1 (code 15) — JetRoi update

Play APKS supplied by the owner. Manifest: package
`co.strongteam.jetroi`, versionCode 15, versionName `v1.11.27.1`,
app_name "BC Net Lite". Already in the repo as JetRoi build 13
(CAT 129, remote head ac4ce37d CAT 134): same id `jetroi`, same
endpoint/body/rotated keys. This build confirms them directly and
renames the file extension.

## Confirmed in this build

- `libgojni.so` arm64 `.rodata`: `https://strongteam.co/api/bcnetlitenew/`,
  `hash=xsandokUpdatex`, rotated 32-byte format keys at 0x365646
  (live/export) and 0x365666 (asset/fields/files); values only in
  decoder `KEY_*_NEW` constants. Pre-rotation K1/K2 absent from this
  library, kept as fallback for old catalogs/.bccnet files.
- File intent `.bcnet` (`application/x-bcnet`, `.*\.bcnet`,
  ConfigFileParser); `.bccnet` was build 13 and stays supported.
  Text only generic `v2rayng://install-config/install-sub`.
- Envelope: Base64 + ASCII marker at index 3 (live/export),
  `salt[16] || nonce[12] || AES-256-GCM(AAD=salt)`, Argon2id
  t=3, m=1024 KiB, p=1, 32 B. Asset has no marker.
- Field layer: generic recursive scan of every key (no whitelist);
  envelope-shaped values opened with rotated field key first, then
  pre-rotation fallbacks; SlowDNSKey hex-64 excluded as plaintext.
  Unresolved values stay encoded and are counted with locations.
