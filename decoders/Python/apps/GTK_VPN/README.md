# GTK VPN 1.0.1750 — live catalog (GTKX lazy, partial) + .gtk files

- **App:** GTK VPN, package `com.getkvpn`, versionCode 177735689,
  versionName `1.0.1750`. APKS `GTK_VPN_1.0.1750_9_p9bz.apks`
  (base + arm64/es/xhdpi splits; base.apk SHA-256
  `a455ec1d…8424`). Update of the integrated 1.0.1708 card
  `gtk-vpn` (CAT 107); no new card/icon.
- **Catalog (live, verified 2026-12-18, PARTIAL honest):** the plain
  list is dead — `GET /api/servers` with only `X-App-Version`
  answers `{"ok": false, "outdated": true, "minVersion":
  "1.0.1723", "servers": []}` for every version, which is why the
  old broker failed. The app's real request is
  `GET https://gtkpro.xyz:9443/api/servers` with
  `X-App-Version: 1.0.1750`, ephemeral EC P-256
  `X-Kx-Pub`/`X-Kx-Nonce` and `X-Lazy-Creds: 1`; the GTKX box
  (ECDH + HKDF-SHA256 `GTK/servers/v2` + AES-256-GCM) opens to
  **70 servers (53 free, 17 premium)**, two fetches with identical
  decrypted documents, 702 leaf fields, 0 sealed. No `device_id`
  is needed for the list.
- **Play Integrity:** the list is lazy only
  (id/name/description/category/proto/host/port/order/minPlan/
  sponsor). Full credentials come from
  `GET /api/servers/{id}/connect`, gated by Play Integrity
  (challenge/verify with a Standard Integrity token first;
  anonymous live check: 403 `integrity_required`). The result
  carries `decryptionStatus.complete=false` with 70 unresolved
  credential sets. **Pedro: send the full catalog from the phone
  via the channel** (app data or an exported `.gtk`); do not
  discard this app.
- **Files (new):** `.gtk` export/import of own servers, four
  generations — v0 plain JSON, v1 PBKDF2 password, v2 fixed
  container key + XOR keystream, v4 HKDF (master XOR longs +
  signing-cert SHA-256 + package [+ PBKDF2 password]) AES-256-GCM
  over zlib JSON with the 34-byte header as AAD; locked fields
  (🔒 prefix, old encrypted envelopes) are opened. Password via
  stdin credentials. Synthetic round-trips verified; **real
  exported `.gtk` sample still missing**. Plain `.ovpn` import
  also exists (no proprietary suffix).
- **Text:** no own scheme (only `market://`); clipboard import of
  generic vless/vmess/trojan/ss links and `.ovpn` text is already
  covered generically.
- **Cloud:** account/sponsor/premium-key endpoints exist, but no
  config-reference cloud route to connect.
- **Decoders:** `GTK_VPN.py` (catalog + GTKX), 
  `server_catalog_decoder.py` (bridge), `GTK_VPN_archivos.py`
  (`.gtk` files). Result JSON is data only (no download APIs, no
  ad IDs).
