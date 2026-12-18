# Results — 2026-12-18

- Live: POST /api/beevpnnew/ `hash=xsandokUpdatexx` -> HTTP 200,
  783,173 bytes. Decoded: **Version 1.59, 42 Servers, 674 Networks**,
  top keys complete (Version/ReleaseNotes/Telegram/WhatsApp/Facebook/
  DefOVPNUser/DefOVPNPass/HysteriaUser/HysteriaOBFS/DefaultOVPNCert/
  isTimerOn/timetoadd/Servers/Networks), server keys 24, network
  keys 23, nothing dropped.
- Field envelopes: 348 locations, 328 unique, **316 unique open**,
  **12 unique sealed at 32 locations** (Networks[14].Payload/SNI/
  V2rayConfig; Networks[616-626] Kazakhstan Payload/SNI/V2rayConfig/
  BugDNS/CustomProxy/V2rayAddress/V2rayHost/V2raySNI). Partial honest:
  sealed values remain encoded, reported via failed_fields /
  decryptionStatus. Remaining envelope-shaped plaintext after decode
  is only SlowDNSKey hex-64 (42, by design) plus the 32 sealed.
- Asset: Version 1.01, 1 Server, 670 Networks; 42 envelope locations
  (22 unique), 10 unique open, same 12 unique sealed (32 locations);
  the single server's 6 opened values are a second envelope layer no
  APK key opens.
- Old endpoint still serves Version 6.28 outer envelope with the
  pre-rotation K1 (fallback verified); it is not the current catalog.
- Tests: `test_bee_vpn.py` 6 passed (rotated marker, pre-rotation
  fallback, archivos rotated/old/FIELD, plain JSON, generic scan
  preserves unknown keys, sealed counted not dropped).
- Real `.bee` sample: still missing (synthetic round-trip only).
