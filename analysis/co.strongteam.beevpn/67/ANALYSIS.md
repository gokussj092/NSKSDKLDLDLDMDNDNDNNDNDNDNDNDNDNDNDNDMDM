# Bee VPN v1.11.27.1 (code 67) — rotated keys

Play APKS supplied by the owner. Manifest: package
`co.strongteam.beevpn`, versionCode 67, versionName `v1.11.27.1`.
File intent `.bee` (`application/x-bee`); text only generic
`v2rayng://` schemes. No Play Integrity gate on the catalog route
(the endpoint answers a plain POST; the old hash gets
`403 Invalid hash`).

## What rotated vs build 65

- Endpoint `POST https://strongteam.co/api/beevpnnew/` (was
  `/api/beevpn/`), form body `hash=xsandokUpdatexx` (was
  `hash=xsandokUpdatex`; the 15-byte length was confirmed by
  disassembling CU in `libgojni.so`, where the URL/hash string
  references and lengths sit next to the form construction).
- K1 (live/export) and K2 (asset/fields/import) are new 32-byte
  format constants in `libgojni.so` `.rodata`; Argon2id memory drops
  8192 -> 1024 KiB (same family rotation as AT NET CAT 129). Keys
  were located by scanning `.rodata` 32-char candidates against the
  real asset (K2) and live (K1) envelopes until the GCM tag verified
  (`tools/extract_keys.py`); literal values live only in the decoder
  `KEY_*_NEW` constants.
- Pre-rotation pair kept as fallback: build-65 catalogs/files open.

## Envelope (unchanged shape)

Base64 with one ASCII marker letter inserted at index 3 (live/export),
`Base64(salt[16] || nonce[12] || AES-256-GCM(key, nonce, AAD=salt))`,
`key = Argon2id(password, salt, t=3, m=1024 KiB, p=1, 32 B)`.
Asset has no marker and opens with K2.

## Field layer

Generic recursive scan of every key (no whitelist): envelope-shaped
values (>=60 chars, Base64, >=44 bytes decoded; SlowDNSKey hex-64 and
V2rayUUID excluded as plaintext by design) are opened with K2 rotated
first, then pre-rotation K2/K1 fallbacks. Unresolved values stay
encoded as-is and are counted with locations.
