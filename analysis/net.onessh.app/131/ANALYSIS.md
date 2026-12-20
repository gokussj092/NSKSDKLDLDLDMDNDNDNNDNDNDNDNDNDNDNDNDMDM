# OneSSH 3.1.31 (code 131) — analysis

Update of the integrated OneSSH 3.0/code 3 (CAT 117/118). Same package
`net.onessh.app`, minSdk 23 (was 24), target 34, same engines
(JSch SSH, libxray, libedge QUIC/H3, libhev-socks5-tunnel), same cfg
JSON fields (22 exported fields), still no server catalog and no
catalog card.

## What changed

- Export format `fmt=2` / OSX2 replaces OSX1 for new exports:
  `OSX2 | flags | key_id(8) | nonce(12) | ct_len | AES-256-GCM ct |
  wrapped_count | [HWID + RSA-OAEP wrap]... | ECDSA P-256 signature`.
  The content key is no longer derivable from the APK-embedded
  master32. It is wrapped to the importing phone's registered device
  RSA key (AndroidKeyStore `onessh_device_v2`) or fetched from
  `/api/wrap/<key_id>?d=<HWID>` after device registration at
  `/api/device` (optional hardware attestation challenge
  `onessh-reg-v1:<hwid>`). Exporter password wraps the content key
  further via HKDF info `onessh-lock-v2-pw`. Same ECDSA public key
  as OSX1 signs the envelope.
- Cloud fetch now also returns a `wrap` for the registered device;
  a `register` response triggers device registration and one retry.
- New `/api/notice` and `/api/update` checks (news + in-app update
  download), header `X-OneSSH-Device` on cloud calls.
- Anti-tamper checks (Frida/Xposed/substrate, modified-app message)
  gate locked profiles; WebSocket transport strings added.

## Routes

- File `.onessh`: OSX1/open complete (22 cfg fields, 0 sealed);
  OSX2 recognized, signature verified, honest partial offline
  (`ENCRYPTED_FIELDS_PENDING`, every cfg field sealed) because the
  content key is device-bound. Real OSX2 sample 2026-12-20:
  signature valid, flags 0 (no exporter password), 0 wrapped-key
  entries, 819-byte ciphertext.
- Text: `onessh://`, `onex://`, `onessh-lock://` unchanged schemes;
  OSX2 text returns the same honest partial.
- Cloud: explicit links only, unchanged; bare codes never claimed.
- Live catalog: none exists; nothing to download, no counts, no
  channel ZIP needed from Pedro.
