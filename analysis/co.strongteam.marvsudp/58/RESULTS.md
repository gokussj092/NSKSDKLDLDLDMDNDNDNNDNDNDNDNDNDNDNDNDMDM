# Results — 2026-12-18

- Live: POST /api/mmtunnelnew/ `hash=xsandokUpdatex` -> HTTP 200,
  964,169 bytes, SHA-256 `e3c9be69...2922d` (verified twice: curl and
  decoder `--url`). Decoded: **Version 4.11, 34 Servers, 866
  Networks**, 14 top keys, 25 server keys, 23 network keys, 20,609
  scalar fields, nothing dropped.
- Field envelopes: 509 locations, 509 unique, **471 open, 38 sealed**
  (37 Egypt Payload/SNI/CustomProxy + `Networks[765].V2rayAddress`).
  Partial honest, sealed kept encoded
  and reported with locations.
- Asset build 58: Version 3.01, 22 Servers, 820 Networks; 44 envelope
  locations, 7 open / 37 sealed (same Egypt subset).
- Tests: `test_mm_tunnel_v58.py` 6/6 OK (rotated export, pre-rotation
  export, rotated + old asset, rotated field envelope with hex-64
  plaintext preserved, sealed counted not dropped, plain JSON).
  Decoder self-tests OK (asset 3.01, 22/820).
- Real `.mmt` sample: still missing (synthetic round-trip only).
- Remote before this staging: head `8039dc12` (CAT 135), MM build 48
  metadata, endpoint `/api/mmtunnel/`, formats 320, supplied 95.
  Staging changes version/endpoint/icon only; counts unchanged.
