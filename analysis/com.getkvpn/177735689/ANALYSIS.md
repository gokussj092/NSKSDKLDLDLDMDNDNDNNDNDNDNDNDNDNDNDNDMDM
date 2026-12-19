# ANALYSIS — GTK VPN 1.0.1750 (2026-12-18)

- App: **GTK VPN** (`com.getkvpn`), version **1.0.1750**
  (versionCode 177735689). Existing CONNECTED card `gtk-vpn`
  (1.0.1708, CAT 107); this is an **update, not a new app**.
  APKS base + arm64/es/xhdpi splits; base.apk SHA-256
  `a455ec1d66461ac1f93b98100040a0f333d36d13f80aaef7060238a30e418424`.
- **Catalog route changed:** plain `GET /api/servers` now answers
  `{"ok": false, "outdated": true, "minVersion": "1.0.1723",
  "servers": []}` for every version (old broker = DECODE_FAILED).
  The app (hf.run) defaults to `https://gtkpro.xyz:9443`
  (gf.b/gf.c; the Gist still decodes to plain gtkpro.xyz, which
  the binary rejects as dynamic config) and requests
  `GET /api/servers?plan=<plan>[&device_id=...]` with
  `X-App-Version: 1.0.1750`, ephemeral EC P-256
  `X-Kx-Pub`/`X-Kx-Nonce`, `X-Lazy-Creds: 1`. GTKX box verified
  live twice without device_id: identical decrypted documents,
  **70 servers (53 free / 17 premium), 702 leaf fields, 0 sealed**.
- **Play Integrity:** list is lazy only; full credentials on
  `GET /api/servers/{id}/connect` after integrity challenge/verify
  (Standard Integrity token). Anonymous: 403
  `integrity_required`. **Pedro sends the full catalog from his
  phone via the channel** (app data / exported `.gtk`); partial
  honest, do not discard.
- **File route new:** `.gtk` export/import (fk0.e/pq2), generations
  v0 plain JSON, v1 PBKDF2-100k password, v2 fixed container key +
  SHA-256 XOR keystream, v4 HKDF-HMAC (master XOR longs +
  signing-cert SHA-256 + package [+ PBKDF2-310k password])
  AES-256-GCM over zlib JSON, header AAD; locked fields opened.
  Synthetic round-trips all generations; real sample missing.
- **Text:** no own scheme (only `market://`); generic
  vless/vmess/trojan/ss + `.ovpn` clipboard import already covered.
- **Cloud:** account/sponsor/premium-key endpoints only; no
  config-reference route.
- HMAC audit: catalog transport = HKDF-HMAC-SHA256 key derivation
  (GTKX) + AES-GCM integrity; file v4 = HKDF-HMAC-SHA256 + GCM AAD;
  no HMAC connection authentication found.
