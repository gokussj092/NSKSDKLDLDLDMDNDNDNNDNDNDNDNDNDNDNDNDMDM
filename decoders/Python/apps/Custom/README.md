# Custom 1.4 — live plain-text catalog + `.cst` files + proprietary links

- **App:** Custom, package `xyz.arjienx.custom`, versionCode 455,
  versionName 1.4, by Arjienx.
- **Catalog (live):** the app's "Arjienx Imports" list is a plain-text
  file, not an encrypted endpoint:
  `GET https://cdn.jsdelivr.net/gh/arjienx/imports@main/custom`
  with `User-Agent: Mozilla/5.0`, 10 s timeouts, manual redirects
  (max 6), HTTPS only, body truncated to 1 MiB. One
  `arjienx://z<level><base64url>` link per line.
- **No catalog version:** the file carries no version marker; it
  changes when the GitHub repo `arjienx/imports` changes. That is the
  app's own behaviour. Precedent: DGM Tunnel (CAT 103) is also a
  public feed served as a card.
- **Live verification 2026-11-28:** 7 links, 7 profiles decoded —
  6 backend templates (custom/dnstt/slipstream × gtm/pisowifi) +
  1 real OVPN profile ("[JP] TNT No Load"). The catalog holds no
  user/password credentials, so the complete copy and the redacted
  copy are the same document.
- **`.cst` files:** magic `CC 5A E1 07`, version `01`, salt 32 B,
  nonce 12 B, AES-256-GCM (AAD = the 49 header bytes). Plaintext:
  uint32 BE length + raw DEFLATE of the import text, padded to a
  multiple of 64. The master key is **static and embedded** (3
  ChaCha-like streams → SHA-256 ×2048 → manual HKDF), so any `.cst`
  decrypts **without a password** — there is deliberately no
  password flow in `file_decoder.py`. Verified with the real sample
  `__OVPN_STS_NoLoad_0_q450.cst` (profile "🇮🇩OVPN×STS×NoLoad",
  host `smtn.surf2sawa.org`, DIRECT_PAYLOAD).
- **Text schemes:** `arjienx://`, `custom://`, `dnstt://`,
  `slipstream://` — same obfuscated JSON (`z<1-6>` Base64url + XOR
  level + raw DEFLATE; `<1-6>` without inflate; bare Base64).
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
