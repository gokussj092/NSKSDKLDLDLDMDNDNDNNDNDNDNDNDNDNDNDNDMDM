# VLX Tunnel VPN (ClickConnect) v1.11.24.2 — live catalog + `.vlx` + text links

- **App:** ClickConnect — Play listing now shows **"VLX Tunnel VPN"**,
  package `dev.jx.clickconnect`, by sando--k, 4.13★ / ~1,860 ratings,
  500,000+ installs, on Play since Aug 2020. APK analysed: v1.11.24.2
  (versionCode 19), arm64. Supplied id `vlx-tunnel-vpn`.
- **Revalidated 2026-12-18** against Pedro's APKS
  (`VLX_Tunnel_VPN_v1.11.24.2_2_aj0v.apks`): `base.apk` and the arm64
  split are byte-identical to the batch-32 analysis (only the density
  split differs, xhdpi vs xxhdpi), so package/version/keys are the
  same build. Live catalog now **Version 1.68: 30 servers, 736
  networks, 1,488 field-envelope occurrences (all unique), 0 sealed**,
  scanned over every string in the document — `decode_fields` no
  longer uses a field-name whitelist, so a future envelope under a
  new field name decodes or is reported sealed, never silently left
  encrypted, and no key is dropped. The bundled v1.01 asset opens
  15/15 envelopes (its 64-char hex `SlowDNSKey` is plaintext and is
  no longer misreported as a sealed field). `.vlx` field decoding is
  now recursive (nested profiles and catalog-shaped docs included).
  Still **no real exported `.vlx`** — that remains the only partial.
- **Catalog (live, verified 2026-12-07, batch 32):**
  `POST https://strongteam.co/api/vlxnew/` (headers
  `Content-Type: application/x-www-form-urlencoded`,
  `User-Agent: Go-http-client/1.1`; body `hash=xsandokUpdatex`).
  Response is a scheme-3 transport string (base64 with one random
  letter inserted at index 3) that decrypts to the catalog JSON.
  **Version 1.54: 31 servers, 715 networks, 1,142 DO + 173 SHA field
  decryptions, 0 sealed.** Servers by protocol: V2ray 12, OVPN 11,
  V2ray+DNSTT 4, UDP Hysteria 2, DNSTT 1, SSH 1. Networks by
  TunnelType: Http/Ws Proxy 352, SSL Direct 145, V2ray 102, SSL +
  Payload + WS 81, UDP Hysteria 29, Direct TCP 4, Slow DNS 2.
  Routes: OVPN 706, SSH 9. Bundled `assets/configfile.json` is older
  (v1.01, 16 servers, 731 networks), same schemes. 8 live V2ray
  servers share the placeholder UUID
  `12345678-1234-1234-1234567B9o` (decrypted value, as shipped).
- **Crypto (three schemes, all reversed from libgojni.so, Go 1.24.3):**
  1. **DO/EO** — catalog blob + most fields: blob = salt(16) +
     nonce(12) + ct + tag(16), base64. Key = argon2id(password, salt,
     time=3, mem=1024 KiB, threads=1, 32 B), AES-256-GCM, nonce =
     blob[16:28], AAD = blob[0:16].
  2. **SHA** — `ServerIPHost`, `V2rayUUID`, `V2raySNI`, `V2rayAddress`:
     blob = nonce(12) + ct + tag(16), base64. Key = SHA-256 of a fixed
     material string, AES-256-GCM, nonce = blob[0:12], no AAD.
  3. **Transport** — live API body and `.vlx` form A: base64 string
     with one random letter inserted at index 3; drop it, base64-decode,
     then scheme 1 with the transport password. The three passwords /
     key material are static, compiled-in app format constants
     (`.rodata`); they live only in `VLX_Tunnel_VPN.py` (see the
     dossier for derivation + SHA-256 fingerprints, never reprinted
     literals). Plaintext values pass through untouched.
- **Superseded (kept as fallback):** `GET
  https://strongteam.co/api/vlx/v1/` with User-Agent "VLX Tunnel VPN",
  Argon2id memory=8192 KiB, keys II (`VLXTeamTunnelVPNP@SSII`) and
  FIELD (`VLXTeamTunnelVPNP@SS`), no marker letter. Live then (2026-11-28):
  Version 23.794, 16 servers, 731 networks; 4,549/4,549 field envelopes
  opened with FIELD. The decoder still tries II/FIELD after DO/TRANSPORT
  so old blobs still open, but the broker no longer fetches the old
  endpoint. The supplied-integrations.json request entry must be updated
  to POST `.../api/vlxnew/` with body `hash=xsandokUpdatex`.
- **Timing (measured 2026-12-07, updated VLX module):** envelope open
  0.24 s; **full live-catalog decrypt sequential ~5.0 s** for all 1,315
  fields (1,142 DO + 173 SHA), 0 sealed — well inside the
  CATALOG_TIMEOUT_SECONDS=120 catalog budget (and inside the 20 s
  file/text cap too). The supplied bridge runs
  `decode_fields(workers=4)` (~3.0 s); sequential is already fast
  enough, the pool only helps on slower hardware. Requires argon2-cffi +
  pycryptodome (repo root requirements.txt); pure-stdlib Argon2id +
  AES-GCM remain as fallback in both scripts.
- **Files (`.vlx`, UNVERIFIED vs a real v1.11.24.2 export):** Form A
  (`Libv2ray.parseConfig`): file text is base64 → decode → scheme-3
  decrypt → config/profile JSON. Form B (fallback): file text is a
  scheme-1-encrypted (or plain) JSON of a single network profile
  (`Name`, `TunnelType`, `Payload`, `SNI`, …). Round-trip verified
  (encrypt a sample profile with the app's own EO/Encrypt
  constructions, decrypt it back through both forms), but **no real
  exported `.vlx` file exists** — a real export from the app is still
  needed to confirm end to end. The v14 muestra.vlx opened with the
  legacy II key.
- **Text:** `v2rayng://install-config?url=<uri>` and
  `v2rayng://install-sub?url=<url>` (`UrlSchemeActivity`, confirmed in
  the AndroidManifest; ACTION_SEND `text/plain` with a config URI is
  also accepted). URIs are standard v2rayNG: `vmess://`, `vless://`,
  `trojan://`, `ss://`. No new text module: `text_bridge.py` already
  routes `v2rayng://` to Tx Tunnel's `parse_v2rayng_link`, verified
  2026-12-07 with a synthetic VLX-style install-config link (decodes
  correctly); install-sub works too since CAT 109 fixed the Tx parser
  to accept the install-sub hostname form (verified end to end with
  decode_text). No text_bridge change is needed for install-config
  or install-sub.
- **Decoders:** `VLX_Tunnel_VPN.py` (catalog: `decode()`,
  `decode_with_key()`, `run()`, `decode_fields(workers=4)`,
  `fetch_catalog()` POST; pure-stdlib Argon2id + AES-GCM with
  fast-path) and `VLX_Tunnel_VPN_archivos.py` (`.vlx`: `decode()`,
  `decode_with_key()`, `run()`; Form A + Form B + plain JSON).
- **Icon:** `vlx-tunnel-vpn.png` (already in the repo).
- **Dossier:** worker A (batch 32 dossier, `analysis/`).
