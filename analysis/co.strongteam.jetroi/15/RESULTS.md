# Results — 2026-12-18

- Live: POST /api/bcnetlitenew/ `hash=xsandokUpdatex` -> HTTP 200,
  515,985 bytes, SHA-256 `3d96ddb85aa5e029...`. Decoded complete:
  **Version 1.26, 15 Servers, 500 Networks**, 14 top keys, 24 server
  keys, 23 network keys, 11,872 scalar fields, nothing dropped.
- Field envelopes: 130 locations, 130 unique, **130/130 open,
  0 sealed**. Remaining envelope-shaped plaintext is only
  SlowDNSKey hex-64 (15, by design).
- Asset build 15: Version 1.01, 13 Servers, 495 Networks; 6 envelope
  locations, 6/6 open, 0 sealed.
- Tests: `test_jetroi_bcnet.py` 6/6 OK (synthetic (rotated marker,
  pre-rotation fallback, .bcnet/.bccnet files, plain JSON, generic
  scan preserves unknown keys, sealed counted not dropped).
- Real `.bcnet` sample: still missing (synthetic round-trip only).
- Remote before this staging: head `ac4ce37d` (CAT 134), JetRoi
  build 13 metadata, extensions only `bccnet`, formats 319.
  Staging updates version/extension/icon and formats 319 -> 320.
