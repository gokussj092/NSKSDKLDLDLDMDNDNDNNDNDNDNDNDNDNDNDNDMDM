# SSH Tunnel 4.7 / code 41 (com.coldplay.sshtunnel)

APK 109,242,083 B, SHA-256 7102284e1e46b81e8372e2db541430b292df456c4f5e60661afb6dc73bb7f0af.
Static analysis 2026-12-18 (jadx, ~/workspace/ssh-tunnel-playsmarty),
completed 2026-12-19 with a real .sshtun sample.

## Routes
- File: yes, .sshtun (application/x-sshtun, intent .*.sshtun).
  SSHT v2 envelope, Argon2id(65536 KiB,t=6,p=2,v19) over exporter
  passphrase (min 12, 16 locked, sent separately) + AES-256-GCM,
  AAD=40-byte header, space-padded JSON {v,name,locked,expires,
  created,fields} (C1994ue.h/d). Optional SSHD outer wrap binds to
  one recipient device (RSA-wrapped AES key, KeyStore private key,
  AbstractC0197Hi): unsupported variant, honest.
- Text: no own scheme. Only the cloud link pasted/opened.
- Cloud: https://vpn.playsmarty.uk/c/<43-char token>#<43-char key>;
  POST /api/config/publish {payload b64[,authorized_device_id]},
  reserve -> complete/cancel {token,claim_id}, revoke
  {token,manage_token}; key is a random 32-byte base64url passphrase
  in the fragment; device-bound variant requires device auth +
  hardware attestation. Single redeem, short expiry. NOT connected:
  fetching would burn the user's one-time config and the attestation
  variant cannot be satisfied server-side. Single-use link supplied
  earlier was never touched.
- Live catalog: none. No server list in app or server; only
  /updates/latest, /api/time, /api/device/, /api/config/.
  No catalog card, no supplied entry, Pedro sends nothing by channel.

## Sample
envoy1gbtest_0_no12.sshtun, 3,128 B: SSHT v2/kdf1, mem 65536, t6 p2,
3,072-byte padded plaintext. Envelope verified; exporter passphrase
was not supplied, so 0 fields opened (PASSWORD_REQUIRED). Synthetic
round-trip complete (8/8 fields), wrong passphrase rejected, SSHD
rejected as unsupported. Icon is adaptive/vector; no raster extracted.
