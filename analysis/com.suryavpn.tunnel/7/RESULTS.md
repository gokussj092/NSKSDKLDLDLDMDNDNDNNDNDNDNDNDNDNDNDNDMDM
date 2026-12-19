# RESULTS — Surya Tunnel 1.7 (code 7)

| Route | Status | Evidence |
|---|---|---|
| File `.st`/`.sa` | VERIFIED_SYNTHETIC (1.7) / VERIFIED_REAL (1.6 samples) | SPN1 v3/v2/v1 + SPW1 round-trips; intent-filters `.sa`/`.st`; real 1.7 sample missing |
| Text SVPN1:-SVPN4: | VERIFIED_SYNTHETIC | Same envelope code as 1.6; round-trips; real link missing |
| Cloud | EXISTS_NOT_CONNECTED | User-pasted Cloud Sync URL, default empty; no ID to connect |
| Live catalog | VERIFIED_ABSENT | No vendor catalog URL in APK; no card |

Tests: decoder `--selftest` 13/13; `tests.test_surya_sa` in
testtree (engine .sa V3/SPW1/garbage + shc/ssp + sealed honest).
Sealed `_locked` stays encoded, `decryptionStatus.complete=False`.
