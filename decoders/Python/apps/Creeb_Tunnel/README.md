# CreebTunnel 2.8 — bundled + live MTK catalog + `.cret`

- **App:** CreebTunnel, package `dev.creebtunnel.app`, versionCode 20,
  versionName `2.8` (revalidated 2026-12-18; assets and keys unchanged
  from 2.6). Phone catalog v8.9: 21 servers/100 networks, 2,140 fields,
  290/290 sealed fields open with XXTEA key `"shan"` + 7 nested V2rayID
  (second XXTEA layer + `decodeID` shift), 0 sealed. Text: `shanS://`
  (server) / `shanP://` (network); cloud: Firebase Storage ID + `.cret`
  (not connected). Live GET retested exact 2026-12-18: server closes
  without reply from the sandbox; no Play Integrity/session. XAPK `CREEB_TUNNEL_2.6_APKPure.xapk` (52,551,197 B,
  SHA-256 `05fd5ba8df0a9d1c75f817ccaa7bc458c00631eada631e63436d72ad7654d250`,
  matches APKPure). VpnService + Xray core (`libgojni.so`), Hysteria2,
  OpenVPN, SlowDNS. All native libs live in the arm64 split.
- **Catalog (bundled, verified):** `assets/creebtun.hs` (FileName
  `shanz`, Version 1.1: 1 placeholder server + 1 placeholder network)
  and `assets/shanConfig.zip` → `mtk.hs` (FileName `MtkNEw`, Version
  1.0.2: **12 real servers + 10 real networks**). Both reproduced byte
  for byte from the XAPK.
- **Catalog (live):** the MTK config URL is recovered and verified by
  construction:
  `GET https://box5gspeedpro.mvpn-tunnel.click/uploads/json/7ff3f67a7d2caa8e38e2.json`
  (`User-Agent: Mozilla`, `Accept-Language: en-US,en;q=0.8`,
  `Referer: google.com`; response raw JSON or one Z5 layer). The live
  download was **not** confirmed from a normal network: the sandbox
  blocks it (TLS handshake completes, then "Empty reply from server").
  A run from a normal network is still pending.
- **Crypto:** XXTEA delta 772515655 key `"shan"` (server fields);
  AES-256-CBC IV 0, key SHA-256(password), keys `"mtk"` /
  `"tknetwork1987"`; Z5 = invisible-hex (U+2000–U+200F) → Base64 →
  AES-256-CBC, key SHA-256 of the UPPERCASE hex of `"shan"`, IV 0
  (double layer for `creebtun.hs`, single for `.cret` import, with
  optional `"Telegram@noob_xman"` watermark strip). AES-256-CBC in
  pure Python, verified against PyCryptodome.
- **Honest limit:** 10 fields of the `shanz` config do not open with
  any key in the APK (config_url, cloud_get_api, cloud_post_api,
  ServerIP/ServerCloudFront/ServerHTTP/Username/Password of the
  placeholder server, FLAG and SquidProxy of the network). The key is
  not in the APK (5,633 deobfuscated strings tried as keys across
  XXTEA/AES/ChaCha/XOR, 0 hits); at least one value (`"9applogo"`) is
  hand-written filler, not ciphertext. The live MTK config opens 100%.
- **Decoders:** `Creeb_Tunnel.py` (catalog + live + files; stdlib,
  `--self-test`) holds the verified algorithms;
  `server_catalog_decoder.py` is the bridge adapter (`run(data) ->
  str`, no network I/O; strips the vendor endpoints `config_url`,
  `account_api`, `cloud_get_api`, `cloud_post_api` from the result);
  `Creeb_Tunnel_archivos.py` is the standalone `.cret` / `.hs`
  file decoder (stdlib, `--self-test` with a real-method round-trip).
- **Files:** `.cret` (one Z5 layer; plain JSON also accepted). No
  `.sks`.
- **Text:** no own URI scheme (no custom scheme in the manifest). The
  V2Ray servers are plain `vless://` links with a `[v2_id]`
  placeholder resolved inside the app.
- **Relation to CREEB_VPN:** same developer lineage (Shan Devz /
  @noob_xman; same "KobZ" OpenVPN CA as BeeVPN), but a **different
  app**: different package, crypto generation and file format
  (`.cret` + AES/Z5 `shan`/`mtk` vs `.crev` + XXTEA `crev`/DEV_CREEB).
  Verified: the CREEB_VPN decoder does **not** open CreebTunnel blobs.
- **Dossier:** `analysis/dev.creebtunnel.app/16/`.
