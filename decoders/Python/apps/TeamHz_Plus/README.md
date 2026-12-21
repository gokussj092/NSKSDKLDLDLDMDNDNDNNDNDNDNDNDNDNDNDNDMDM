# TeamHz Plus 16.2 — live catalog (paired) + `hexsecure://`

- **App:** TeamHz Plus, package `rx.teamhz.plus`, versionCode 162,
  versionName `16.2`. APKS `TeamHz_Plus_16.2_15_hmiw.apks`
  (46,757,617 B, SHA-256
  `65c38b3c2b002020b948297f9ceaa0bea9bc769f1602bc08da78b431c08177a1`;
  base + arm64-v8a/es/xhdpi splits). Update of the integrated
  16.1/code 161 card, same tanda CAT 164, not deployed.
  Suggested by Walter Sanson.
- **Catalog (live, verified):** Firebase Remote Config (project
  `teamhzpro`) resolves two URLs, fetched as PAIRED_SOURCES:
  `Servers30Oct` →
  `https://raw.githubusercontent.com/alisa-gits/All-in-One/refs/heads/main/alisaww.json`
  (**Version 396, 42 servers**) and `teamusers30Oct` →
  `.../archivo.json` (**Version 406, 1 user "miami"**). Re-fetched live 2026-12-20 for 16.2:
  servers Version 396 (42), users Version 406 (1), 647 data leaf
  fields, 98 sealed (partial honest, `(Parcial)` label). Container: custom 16-char hex alphabet
  → Base64 → AES-256-CBC (key SHA-256 of the UPPERCASE hex of
  `"#HzPRO@WWMTP+apps!!"`, IV 16 zero bytes).
- **Bundled assets (same chain):** `assets/flags/lulu.png` (Version
  300, 5 servers) and `assets/flags/r4c8.dat` (Version 282, 1 user
  "sourceus"), decoded by `TeamHz_Plus_archivos.py --apk`.
- **Field layer — NOT solved:** the connection fields inside the
  decrypted catalogs are themselves encrypted Base64url blobs
  (libsodium ChaCha20-Poly1305 AEAD, `nonce||ct||tag`; the 32-byte key
  is a `substr` of a string the native code never identifies). 98
  sealed values in the live catalog. `server_catalog_decoder.run()`
  keeps them as stored and reports them in `decryptionStatus`; the
  result is PARTIAL (`ENCRYPTED_FIELDS_PENDING`, same pattern as MM
  Tunnel / Katiba VPN). The alternate alexa53 sources use the same
  container with a different, unrecovered key and are not fetched.
- **`hexsecure://`:** ChaCha20-Poly1305 (IETF, nonce 12 + tag 16,
  Base64url body), key = 32-byte blob at `libhexsecure.so` 0x17e5e.
  Verified against the 2 embedded sample links in the 16.2
  `libhexsecure.so` (same key/method as 16.1).
  No real link sample from the app yet; the manifest has no
  `hexsecure://` intent filter, so the import flow is paste-inside-
  the-app (unconfirmed). `text_decoder.py` is the text-bridge adapter.
- **Files:** none — the app has no file import/export.
- **Decoders:** `TeamHz_Plus.py` (catalog + live + hexsecure;
  PyCryptodome) holds the verified algorithms;
  `server_catalog_decoder.py` is the bridge adapter (`run(data) ->
  str`, no network I/O; accepts the paired bundle or a single servers
  blob); `TeamHz_Plus_archivos.py` decodes bundled assets and
  hexsecure links.
- **Dossier:** `analysis/rx.teamhz.plus/162/`.
