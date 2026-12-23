# RESULTS — MobiVPN CAT 168 (2026-12-22, not deployed)

| Route | State | Evidence |
|---|---|---|
| Text mobi:// v1/v2/v3 | VERIFIED_SYNTHETIC, complete, 0 sealed | Codec from app code; synthetic round-trips 3/3; real code missing |
| File | NOT_APPLICABLE own extension | Paste-code import only; .mobi/.juan already JuanScript |
| Cloud | NOT_CONNECTED | Cloud import code in UI; real code missing |
| Live catalog | PLAY_INTEGRITY_REQUIRED, sealed | Play Integrity session + RSA sealed_connection; no bypass; Pedro sends catalog from phone |
| Icon | VERIFIED | res/mipmap-xxxhdpi-v4/round.png 1254 -> 192 |
| Forensic | DOUBTFUL | See ANALYSIS.md |

Counts: apps 225->226, formats 355, supplied 150->151, text 157.
