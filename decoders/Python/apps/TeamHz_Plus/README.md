# TeamHz Plus 16.1 — live catalog (paired) + `hexsecure://`

- **App:** TeamHz Plus, package `rx.teamhz.plus`, versionCode 161,
  versionName `16.1`. XAPK `TeamHz_Plus_16.1_APKPure.xapk`
  (73,949,463 B, SHA1 `58fc8f7ced793717d794a37572126cbfa504cfeb`,
  matches APKPure). Suggested by Walter Sanson.
- **Catalog (live, verified):** Firebase Remote Config (project
  `teamhzpro`) resolves two URLs, fetched as PAIRED_SOURCES:
  `Servers30Oct` →
  `https://raw.githubusercontent.com/alisa-gits/All-in-One/refs/heads/main/alisaww.json`
  (**Version 393, 42 servers**) and `teamusers30Oct` →
  `.../archivo.json` (**Version 406, 1 user "miami"**). Re-fetch
  2026-12-03 byte-identical. Container: custom 16-char hex alphabet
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
  Verified against all 6 embedded sample links
  (`HexTunnelDevz`, `JotchuaDevz19AZ`, `9fa7da74…` ×2, `a73f92a1` ×2).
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
- **Dossier:** `analysis/rx.teamhz.plus/161/`.
