# Results — 90NET VPN 3.0 (code 30), verified 2026-12-18

| Route | State | Evidence |
|---|---|---|
| Catalog live | CONNECTED, complete | GET 200 twice, 202,480 B, same SHA-256; Version 4.0.64; 37 servers / 115 networks; 1,820/1,820 fields open, 0 sealed |
| Catalog seed | complete | `res/raw/noobdev.js` Version 1.0.1; 1/1; 29/29 fields, 0 sealed |
| File `.90net` | synthetic verified | deterministic round-trip: CBC mode 1 outer, GCM mode 0 inner, nested Server CFB, password gate; real sample missing |
| Text scheme | none offline | no own decodable text format in manifest/code |
| Cloud `90net://` | exists in app, not connected | Firebase Storage object id; needs gateway resolver + real link; not registered |

Counts before/after (staging overlay on CAT 142): apps 182 → 183,
formats 328 → 329, supplied 106 → 107, text formats 120 unchanged.
`CATALOG_VERSION` and the undeployed-count file are the coordinator's
to bump once; this staging does not touch them. No push, no deploy.
