# Results — 2026-12-18

- Live: POST /api/velmoravpnnew/ hash=xsandokUpdatex → HTTP 200,
  656,541 bytes. Decoded Version **1.06**, **8 Servers**,
  **712 Networks**; **74** field-envelope locations (74 unique),
  **74/74 open, 0 sealed** (generic recursive scan, no whitelist).
- Asset `assets/configfile.json`: Version **1.01**, **2 Servers**,
  **710 Networks**; **18/18** field envelopes open, 0 sealed.
- Old endpoint /api/velmora/ → HTTP 403 (both hash variants).
- Old ultra.py passwords do not open asset/live (rotated keys).
- Tests: 6/6 synthetic (rotated marker, pre-rotation fallback,
  archivos rotated+old, plain JSON, generic scan, sealed counted).
- Pending: real exported `.vel` sample.
