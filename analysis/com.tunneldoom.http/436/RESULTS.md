# Results — TunnelDOOM VPN 4.3.6 (build 436)

## Status: VERIFIED (catalog) / PENDING (.sks real sample)

| Check | Result |
|---|---|
| Live catalog 2026-12-18, twice | HTTP 200, 648,860 B, identical SHA-256 `2c7191b0…32788`, Version 560, 398 servers |
| Generic field scan | 5,174 locations / 478 unique envelopes, 5,174 open, 0 sealed |
| Plain lookalikes | 4 server Names Base64-shaped after whitespace strip; do not authenticate, left plain |
| Bundled asset | `res/raw/noobdev.txt` byte-identical to 435, Version 3, 1 server, 13/13 fields |
| Icon | byte-identical to integrated icon, not in overlay |
| `.sks` file | legacy Fenix parser, synthetic only; real export still missing |
| Text / cloud | no proprietary scheme, no individual cloud import identified |

Negative cases: garbage/truncated catalog -> DecodeError; a sealed known
field -> partial honest `decryptionStatus` (complete:false,
unresolvedFields, field paths, no values), rest of catalog complete.
