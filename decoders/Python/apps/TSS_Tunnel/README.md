# TSS TUNNEL TS 1.2090 — live catalog + stored `v2.json` + `.ovpn`

- **App:** TSS TUNNEL, package `com.tss.tunnel`, versionCode 18,
  versionName `TS`. An ics-openvpn fork (`prince.open.vpn.*`) with
  an HTTP-injector payload layer.
- **Catalog (live):** the app fetches it with a plain GET, no
  headers, no body, no auth:
  `GET https://habibipro.xyz/api/app?json=3ec1d9e370d9e45a9748`
  with `User-Agent: Dalvik/2.1.0 (Linux; U; Android 14)` — the
  Dalvik UA the app's own `HttpURLConnection` sends; the server
  (Cloudflare) answers 403 to a bare Python-urllib UA. Response:
  HTTP 200, a single-line Base64 blob. Outer layer: XXTEA
  (delta 2656512433), key `"Princie!"` zero-padded to 16 bytes.
  Inner layer: top-level `Username` / `Password` are
  `Base64(XXTEA(...))` with the same key and decrypt to the shared
  VPN credentials. Every other field is plain text.
- **Live verification 2026-11-30:** catalog Version **11.138**,
  **32 free servers** (princecf 11, princews 10, princehttp 10,
  princeudp 1), Premium/Vip/Private 0, **1712 payloads**,
  **0 encoded values remain** (`--check-catalog`); encrypt
  round-trip byte-identical. The literal value `"Pulled"` in
  payload host/port is the app's own placeholder (take host/port
  from the selected server at connect time), not encryption.
- **Auto-fill (Pedro's decision, 2026-11-29):** the live catalog's
  per-server `username`/`password` are empty strings; the shared
  credentials live only in the top-level `Username`/`Password`.
  `server_catalog_decoder.run()` fills empty per-server credentials
  from those top-level ones after decoding, so the server-side
  `auth-user-pass` is complete. A per-server credential that is
  already set is **never overwritten**. The top-level
  `Username`/`Password` stay in the result as the catalog provides
  them. Implemented in `server_catalog_decoder.autofill_server_credentials()`.
- **Decoders:** `tss_tunnel.py` (standalone: `--catalog`,
  `--check-catalog`, `--file` / `--encrypt` for the stored
  `v2.json`, `--parse-ovpn`, `--build-ovpn`; stdlib only) holds
  the verified algorithms; `server_catalog_decoder.py` is the
  bridge adapter (`run(data: bytes) -> str`, no network I/O).
- **Stored catalog file:** the app saves the still-encrypted blob
  to its private file `v2.json` (or falls back to the `v2.json`
  asset). The bundled asset decodes to Version 9.150, 28 servers,
  1361 payloads. `v2.json` is internal app storage, not a
  user-exported format — no file-formats entry.
- **`.ovpn`:** standard OpenVPN profiles (generic format,
  deliberately NOT registered). The app imports `.ovpn` files and
  writes one per catalog server from its asset template
  `prince.ovpn`. `tss_tunnel.py` parses a standard `.ovpn` and can
  rebuild one from a catalog server + payload (placeholders
  `[host]`, `[port]`, `[host_port]`, `[protocol]`, `[method]`,
  `[raw]`, `[real_raw]`, `[cf]`, `[cr]`/`[lf]`/`[crlf]`/`[lfcr]`,
  `[split]`, `[instant_split]` substituted as the injector does).
- **Text links:** none exist — no custom URI scheme in the
  manifest, no vmess/vless/trojan/ss handling. Nothing to register.
- **Bridge:** `server_catalog_decoder.run(bytes)` decodes
  broker-downloaded catalog bytes (no network in `run()`).
- **Icon:** `tss-tunnel.png`, 512×512, from `base.apk`.
- **Limits:** the catalog churns (bundled asset v9.150 vs live
  v11.138; credentials rotate). If the key/credentials rotate, the
  decoder fails loudly (`XXTEA decrypt failed`) rather than
  silently returning garbage. A dead `link_update` Pastebin URL
  found in resources returns 404 and is not used for the catalog.
