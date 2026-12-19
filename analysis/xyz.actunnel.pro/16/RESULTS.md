# RESULTS — Ac Tunnel Pro 1.6 / code 16 (2026-12-18)

| Route | State | Evidence |
|---|---|---|
| Live catalog | **CONNECTED, complete** (VERIFIED_REAL) | GET fixed URL (OkHttp, no auth) twice: HTTP 200, 998.956 B, SHA-256 `b44bb2cd…eeb8a`; Version **23.85**, **18 servers / 1.241 networks**, generic scan **6.211/6.211 fields, 0 sealed** |
| Bundled catalog | complete (VERIFIED_REAL) | `res/aa/e.js` Version 1.0, 1/1, 35 leaves, 12/12 fields, 0 sealed |
| Text `actunnelpro://` | VERIFIED_SYNTHETIC | clipboard Share Config profile, round-trip + mode 1/2 inner fields; **real link missing** |
| File `.js`/`.rj` | VERIFIED_SYNTHETIC | catalog-update import content (bare mode-0 envelope), round-trip; generic suffixes, **no registrable suffix**; **real file missing** |
| Cloud | NOT_PRESENT | no reference scheme; Firebase messaging only |
| Play Integrity / local-only | does not block | anonymous GET 200 complete; **Pedro does not need to send the catalog via channel** |

Distinct from AC TUNNEL VPN (`com.boss.actunnelvpn`, live 404,
card untouched). Counts with this staging: apps 191→192,
supplied 115→116, formats 336 (unchanged), text 126→127.
No push, no deploy, no CAT bump in this staging.
