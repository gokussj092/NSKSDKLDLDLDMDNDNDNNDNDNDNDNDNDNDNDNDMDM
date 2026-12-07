# FNF VPN Pro 2.0 — live catalog + `.fnf` files

- **App:** FNF PRO VPN, package `noob.fnfvpn.pro`, versionCode 2,
  versionName `2.0` (from the APK manifest; the "Build version 1" the
  app shows is an internal counter, not the versionCode), minSdk 24,
  targetSdk 36. A v2rayNG fork (`com.noobdev.v2ray`). Supplied id
  `fnf-vpn-pro`. Play last update 2025-12-05.
- **Catalog (live, verified):**
  `GET https://juanscript.codes/api/json/iAna6qqv8bJaoeyZHSGPu5DzX1oaWhvFHSMzujkhUsFxaKebnGYzEf0uCcxpAP4T`
  (plain GET, no custom headers, no body; HttpURLConnection sends its
  default Dalvik User-Agent — the endpoint 403s the Python-urllib UA,
  so the client sends the Dalvik UA and retries 3 times, with a curl
  fallback for truncated chunked responses). Response is one base64
  string (the encrypted catalog). **Version 1.1.57: 23 servers
  (13 free + 10 VIP by name), 118 tweaks, 0 sealed.** 905 strings
  reviewed: 669 decrypted (270 mode 0, 399 mode 1) and 236
  plaintext-by-design (118 TweakId 32-hex + 118 Flag `NOOB_DEV`).
  Servers: GLOBAL SERVER (IP-01..03), DNSTT SERVER (ip-01/02), GLOBAL
  SSH SERVER (01/02), GLOBAL UDP MODE (01/02), Dynamic Server V1–V3,
  CLOUDFRONT SERVER, VIP CLOUD GCP (01) + VIP CLOUD GVP (02) + VIP
  CLOUD GCP (03–10). NoobLevel 0 on all 23; AutoLogin true on 10.
  The update-check endpoint (`jezvpn.xyz/api/app?...`) carries no
  entry for `noob.fnfvpn.pro` and contributes no servers.
- **Crypto — NoobCrypt (native libovpn3.so, reimplemented in pure
  Python, verified byte-for-byte against the Unicorn emulator
  oracle):** whole blob mode 5 = AES-256-XTS (64-byte key, IV = first
  16 bytes = tweak, CTS on the final partial block); server fields
  and Version/URLs/ad IDs mode 0 = AES-256-GCM (IV data[0:12], ct
  data[12:-16], tag data[-16:]); tweak fields mode 1 = AES-256-CBC/
  PKCS7 (IV data[0:16], ct data[16:]). Modes 3 (ChaCha20-Poly1305)
  and 4 (ChaCha20) exist in the native code but no catalog field
  uses them. Keys are fixed constants folded out of `.rodata`; they
  live only in `FNFVPNPro.py` (see the dossier for derivation, never
  reprinted literals).
- **Timing (measured 2026-12-07, staged module):** live fetch +
  decrypt **3.9 s** (network-bound; the decrypt itself is ~0.5 s on
  the saved blob) — well inside the CATALOG_TIMEOUT_SECONDS=120
  catalog budget and the 20 s file cap. Requires pycryptodome only
  (AES-GCM/CBC/XTS + ChaCha20); no Argon2id.
- **Files (`.fnf`, UNVERIFIED vs a real file):** base64 of
  NoobCrypt mode-1-encrypted UTF-8 text: `FNF PRO VPN` + one JSON
  object. Some profile JSON string values are themselves
  mode-0-encrypted, so the decoder tries mode 0 then mode 1 on
  every string value and keeps the original when it does not open.
  Round-trip 2/2 on synthetic configs built from real live-catalog
  profiles, but **no real exported `.fnf` file exists** — a real
  export from the app is still needed to confirm end to end.
  The `.fnf` suffix collides with the frozen C0 XOR-family route
  (`decoders/Python/xor_family.py`, synthetic generic engine); the
  supplied FILE_ROUTE takes priority for `.fnf`, and `engine.py`
  `_C8_GENERIC_FALLBACK` keeps the C0 route as a retry for non-FNF
  `.fnf` files (same pattern as `.bee`/`.eut`/`.wyr`/`.tcx`).
- **Text:** none of its own — no custom URI scheme exists. The app
  imports standard `vmess://`, `vless://`, `trojan://`, `ss://`
  links by paste/QR (no intent-filter in the manifest, so the OS
  does not route them); SP-DECODE generics already decode those.
  `FNFVPNPro_texto.py` is the standalone parser for them. Nothing
  to register.
- **Decoders:** `FNFVPNPro.py` (bridge adapter:
  `parse_catalog_blob()` + `decode(data) -> dict` for the supplied
  bridge — strips `DefUpdateURL`/`updater` from the result, cf. the
  Click_Tunnel branch — plus `fetch_live_catalog()` with the Dalvik
  UA + retries + curl fallback; no network I/O in `decode()`) and
  `FNFVPNPro_archivos.py` (`.fnf` worker adapter: `decode_fnf()` +
  `decode()`; `encode_fnf()` reproduces the export path).
- **Icon:** `FNF_VPN_Pro.png` (192×192 RGBA, extracted from the APK
  `mipmap-xxxhdpi/ic_launcher.png`).
- **Dossier:** worker C (batch 33 dossier, `analysis/noob.fnfvpn.pro/2/`).
  The `_selftest` profile in `FNFVPNPro_archivos.py` uses synthetic
  values only (sanitized per repo policy §3 — the batch-33 script
  built it from a real live-catalog server).
