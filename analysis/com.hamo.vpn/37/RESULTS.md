# Results — MNR TUNNEL PLUS 3.7 (37), 2026-12-18

| Route | Status | Evidence |
|---|---|---|
| Live catalog | CONNECTED, complete | Plain GET `plusfast`, HTTP 200 twice, identical 2,248,522 B, SHA-256 `775fff1cdf21c8d637a02bfc7ab8aa3fcec01f016965739c43fa594f2d775a52`; Version 19.2, 31 servers / 101 networks, 737/737 fields open, 0 sealed |
| Bundled asset | complete | `assets/config/config.json` Version 13.9, 13/94, 507/507, 0 sealed (unchanged from build 36) |
| File `.stp` | synthetic verified | Local and cloud profile schemas sealed with the real envelope (OpenSSL oracle) round-trip whole, incl. MyPass/DeviceID/ExpireDate; real exported `.stp` still missing |
| Text (clipboard) | synthetic verified | Same ciphertext as `.stp`, no prefix; registered route unchanged |
| Cloud `mnrtunneludp://` | exists, already connected | Export/import code and bucket unchanged in build 37; no real reference supplied, so no live Firebase download was attempted or claimed |
| Generic scan | verified | Nested unknown carrier opens; a sealed carrier is left encoded and reported in `decryptionStatus`; download/ad keys dropped from result JSON |

Counts unchanged: 183 apps / 329 formats / 107 supplied / 120 text.
No new card, suffix, supplied entry or text prefix.
