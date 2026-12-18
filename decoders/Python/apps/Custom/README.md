# Custom 1.4 — live plain-text catalog + `.cst` files + proprietary links

- **App:** Custom, package `xyz.arjienx.custom`, versionCode 525 (builds 455/475 also decode),
  versionName 1.4, by Arjienx.
- **Catalog (live):** the app's "Arjienx Imports" list is a plain-text
  file, not an encrypted endpoint:
  `GET https://cdn.jsdelivr.net/gh/arjienx/imports@main/custom`
  with `User-Agent: Mozilla/5.0`, 10 s timeouts, manual redirects
  (max 6), HTTPS only, body truncated to 1 MiB. One proprietary link
  per line.
- **No catalog version:** the file carries no version marker; it
  changes when the GitHub repo `arjienx/imports` changes. That is the
  app's own behaviour. Precedent: DGM Tunnel (CAT 103) is also a
  public feed served as a card.
- **Live verification 2026-11-28:** 7 links, 7 profiles decoded —
  6 backend templates (custom/dnstt/slipstream × gtm/pisowifi) +
  1 real OVPN profile ("[JP] TNT No Load"). The catalog holds no
  user/password credentials, so the complete copy and the redacted
  copy are the same document.
- **Live verification 2026-12-07 (CAT 110, feed migrated to CST1):**
  12 lines, 11 `arjienx://C1...` links decoded — 6 backend templates
  + 5 real profiles ([JP] TNT No Load, [JP] STS No Load, [JP] DITO -
  Viberout, [JP] DITO - Unli Social - tiktok.xxx, [JP] DITO - Unli
  Social - api24.xxx) — and **1 sealed (line 8)**: its HMAC tag does
  not verify with any known cert, so it is excluded from the result
  and was never investigated further. The decoder skips sealed lines
  instead of failing the whole catalog. The feed rotates: re-checked
  2026-12-07 ~02:20, 13 lines, none opening with the release cert
  (feed re-sealed under an unknown cert).
- **Live verification 2026-12-18 (CAT 131, build 525):** CST1
  envelope gained a flags byte after the magic and the master-secret
  second table rotated (seeds, first table and cert material
  unchanged); locked links append `.` + base64url plain-JSON metadata,
  preserved as `linkMetadata`. Real `.cst` sample decodes complete
  (profile v6, 0 sealed); live feed **14/14 lines decode** (8 backend
  templates + 6 real profiles, 146 fields). Build 475 envelopes still
  open via HMAC-selected fallback.
- **`.cst` files:** magic `CC 5A E1 07`, version `01`, salt 32 B,
  nonce 12 B, AES-256-GCM (AAD = the 49 header bytes). Plaintext:
  uint32 BE length + raw DEFLATE of the import text, padded to a
  multiple of 64. The master key is **static and embedded** (3
  ChaCha-like streams → SHA-256 ×2048 → manual HKDF), so any `.cst`
  decrypts **without a password** — there is deliberately no
  password flow in `file_decoder.py`. Verified with the real sample
  `__OVPN_STS_NoLoad_0_q450.cst` (profile "🇮🇩OVPN×STS×NoLoad",
  host `smtn.surf2sawa.org`, DIRECT_PAYLOAD).
- **`.cst` files, CST1 (build 475, CAT 110):** magic ASCII `CST1`,
  salt 16 B + IV 16 B, AES-256-CTR (no padding) + HMAC-SHA256 tag
  (last 32 B), minimum length 68 B, no padding to a multiple of 64.
  Plaintext is the import text as-is (no length prefix, no DEFLATE).
  A `.cst` holds one CST1 envelope whose text is usually one
  `arjienx://C1...` link; the link is itself a CST1 envelope whose
  text is the JSON v5 profile. Key derivation: static master secret
  (reconstructed from two 5-word seeds + two embedded tables) →
  `PRK = HMAC-SHA256(secret, pkg + "|" + cert)` (cert = SHA-256 hex
  of the release signing certificate) → `K1/K2 = HMAC-SHA256(PRK,
  0x01/0x02 ‖ salt)`. See `cst1_decoder.py` (delivered verbatim,
  batch 31). Verified with the 2 real samples
  `__Vless_Dito_LUPS_DataMaxx_6_5qrs.cst` and
  `__Vless_STS_NoLoad_NewHost_2_cprb.cst` (both VLESS profiles,
  HMAC tag verifies). The 475 APK no longer reads the old format,
  but this decoder keeps it: old `.cst` files still open (same
  `decrypt_cst_bytes()` dispatches on the magic). The decoder
  covers build 475; `versionCode` stays 455 (the old-format
  reference build; the app's own tests pin it).
- **Text schemes:** `arjienx://`, `custom://`, `dnstt://`,
  `slipstream://` — same obfuscated JSON (`z<1-6>` Base64url + XOR
  level + raw DEFLATE; `<1-6>` without inflate; bare Base64) plus
  the new `C1` form (`arjienx://C1...` CST1 envelope → JSON v5).
  Xray schemes are identified only; SP-DECODE generics decode them.
- **Bridge:** `server_catalog_decoder.run(bytes)` decodes
  broker-downloaded catalog bytes (no network in `run()`).
  `codec.py` holds the verified algorithms; `file_decoder.py` is
  the engine adapter (`.cst`, no password); `text_decoder.py` is
  the text adapter (4 schemes).
- **Bot:** text handlers in `spdecode/handlers/extra_text_protocols.py`,
  file route `.cst` in `cloud/workers/python/engine.py`
  (`_C8_FILE_ENGINES`). No catalog entry is added to the bot.
- **Icon:** `custom.png`, 512×512.
- **Limits:** `libcustom.so` / `libnettool.so` are UPX-packed and were
  NOT unpacked (anti-analysis); the `.cst` cipher is 100 % Java, so
  this does not affect the decoders. The "ONE .CST FILE"
  multi-config export is unconfirmed (no sample yet); the decoder
  already parses multi-link plaintext line by line. `entries.json`
  (AndroidKeyStore, per-device) is not recoverable and is not touched.
