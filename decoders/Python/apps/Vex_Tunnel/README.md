# Vex Tunnel 0.0.25

- App: Vex Tunnel, package `codes.juanscript.vextunnel`,
  versionName 0.0.25, versionCode 25 (AndroidManifest; 0.0.24 root
  capture `install_verified_version=24`; 0.0.25 revalidated
  2026-12-18, repetition, same method/keys). minSdk 32, targetSdk 36.
  No file intent-filter: the app has no own file extension.
- Decoder: `vex_tunnel.py` (requires `cryptography` for AES-256-GCM).
  CLI: `vextunnel://...` code, `--cloud CODIGO8`, `--catalog`
  (only with a valid Play Integrity session, see below).
- Icon: adaptive-icon foreground `@drawable/vex_tunnel_logo`
  (1254x1254 original); `Vex_Tunnel.png` is the 200x200 extract,
  SHA-256 `dd7ccd5af74a294a5f934c378d62a8dd17a676f4125962848cee2e5ee28c1dea`.

## Text `vextunnel://` — VERIFIED_REAL (variant 3, 2026-12-13)

```
vextunnel://<2|3|4>:<base64url sin padding>.<checksum16>
checksum = SHA-256(base64url ASCII) hex[:16]
binario  = int32BE(16)||salt[16]||int32BE(12)||iv[12]||
           AES-256-GCM(GZIP(JSON))
clave    = PBKDF2-HmacSHA256(password, salt, 120000, 32)
password = 2: fixed app secret
           3: fixed app secret + "|device-lock-v3"
           4: <share password> + "|payload-password-v4"
```

- Variants 2 and 3 always open (fixed app secret). Variant 4 needs
  the share password (PASSWORD_REQUIRED / AUTH_FAILED contract).
- Two real `vextunnel://3:` codes verified 2026-12-13: both open
  complete without any Android ID (kind `payload` v2, SSL Payload +
  Proxy, same content, different salt/IV). Variant 3 is NOT
  cryptographically device-bound; `allowed_device_ids`, when present,
  lives inside the JSON and is checked by the app on import — it does
  not prevent decryption. SP-DECODE decrypts variant 3 for anyone.
- Inner JSON kinds: `payload`, `transport` (SSH/OpenVPN with
  username/password/host/payload/ovpn profile), `xray` (id/UUID, SNI,
  ws host/path, shadowsocks method, hy2), `hysteria1`, `home_preset`,
  `dns_payload`. All fields in clear.

## Cloud code (8 characters) — VERIFIED_LIVE endpoint

```
GET https://www.juanscript.codes/api/transport/load
    ?code=<[A-Za-z0-9]{8}>&access_password=<fixed app secret>
+ device identity headers (no Play Integrity)
-> {"ok":true,"data":{...profile in clear...}}
```

- Verified live with a synthetic identity: unknown code returns
  `{"ok":false,"message":"No saved config"}` (HTTP 200), so it is
  integrable server-side.
- Discriminator (CAT 114): a bare 8-character code is ambiguous
  (HTTP Injector Cloud keys are bare alphanumerics), so SP-DECODE
  accepts the cloud code as **`vextunnel://cloud/<CODIGO8>`** in the
  cloud import and in Decode text, or with explicit
  `provider: "vex"` in the unified cloud endpoint. The broker
  (c35-provider, kind `vex`) pins the fixed host/path, validates the
  exact query, and hands the response to the worker as a
  `.vextunnel` carrier file. The app itself has no file extension;
  `.vextunnel` is the SP-DECODE carrier (precedent `.tut`/`.stp`),
  and the same route opens a saved `vextunnel://` code from a file.
- Cloud profile shape: SSH/OpenVPN direct fields; Xray/Hysteria with
  `mode="__xray_cloud_v1__"` and the kind JSON inside `payload`
  (also returned parsed as `payload_json`). Policies
  `allow_reshare`, `delete_on_import`, `import_expires_at`,
  `allowed_device_ids` are preserved as-is.

## Live catalog — NOT integrated (honest limit)

- `GET https://www.juanscript.codes/api/catalog?users=92&xray_payload_proxy=1`
  returns plain JSON, but requires a Play Integrity session bound to
  the device (`POST /api/integrity/challenge` ->
  `integrity_required=true`; real token exchanged at
  `/api/integrity/verify` for a `session_token`, default 432000 s).
  Verified live: no identity headers -> `403
  device_identity_required`; a session from another device ->
  `403 device_identity_mismatch`. It cannot be downloaded
  server-to-server without a real Android device attesting, so there
  is **no catalog card** in SP-DECODE. The decoder keeps
  `fetch_catalog()` for use with an already-valid session only.
- Root-capture catalog (analysis only, not shipped): 1 server,
  70 prebuilt + 8 xray templates (placeholder `[host]`, no account
  credentials), 4 third-party entries sealed in the capture
  (AndroidKeyStore AES-GCM, key not exportable).

## Integration (CAT 114)

- Supplied entry `vex-tunnel` with no requests (no card, no broker
  catalog), text prefix `vextunnel://`, carrier extension
  `vextunnel`; branch `Vex_Tunnel` in `supplied_bridge.file_decode`
  (text and file share it). Text formats: `vextunnel://` (text) and
  `vextunnel://cloud/` (cloud). File format `vextunnel` with
  `password` credential field (variant 4).
- Cloud broker: c35 kind `vex` + c3 text intercept +
  `vex-cloud` operator switch (c12). Standard
  vless/vmess/trojan/ss links and raw Xray JSON stay on the generic
  SP-DECODE routes.
