# LAGOS VPN 4.0

Decoder stdlib (`lagos_vpn.py`): live catalog CONNECTED, `.sup` file
and `sup://` cloud. Credits: SP-DECODE / Ghost Developer (@GhostDeve).

- Catalog: GET GitHub raw `logosvpn` (no auth) -> Base64 -> XXTEA
  (non-standard delta) -> JSON; Servers/top-level strings AES-CFB128,
  Tweaks strings AES-CBC/PKCS7 (tweak `Flag` is plaintext in the app).
  Download APIs and ad IDs are stripped from the result.
- Live verified 2026-12-22: v2.2.2, 3 servers, 17 tweaks, 248 fields
  opened, 0 sealed. Seed v1.0.1: 1 server / 1 tweak, 0 sealed.
- File `.sup`: Base64(nonce[12] || AES-256-GCM("LAGOS VPN" + JSON)),
  key = 32 space bytes. Suffix shared with Click Tunnel `.sup`
  (different key/header): the bridge tries Lagos then Click and the
  GCM tag decides. Synthetic verified (24 fields, 0 sealed); a real
  exported sample is still missing.
- Cloud `sup://<20 lowercase alnum>`: Firebase Storage bucket
  `logos-8236b.firebasestorage.app`, object `sup:/<id>.asrewfsf`,
  downloaded by the c35 broker into the shared `.sup` worker.
  Public-read bucket verified (missing object -> 404); a real cloud
  key is still missing.
- Security forensic verdict: **UNSAFE** (see
  `analysis/com.logos.vpn/4/ANALYSIS.md`).
