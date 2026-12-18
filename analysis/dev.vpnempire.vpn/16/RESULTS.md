# Results (2026-12-18)

- Live: GET https://strongteam.co/api/mtv2raypro/mtconfig.txt,
  User-Agent `MT V2ray PRO`. HTTP 200, 957,785 B, sha256
  `32dd9db82c04e177bf7cc1967bb36b3405b03351be291233fbccf578ff042247`.
  Base64 with marker letter at index 3 (length 1 mod 4).
  Version **2.15**, **74 Servers / 742 Networks**,
  **1838/1838 unique field envelopes open, 0 sealed** (1,844
  locations; generic recursive scan over every string, no whitelist,
  nothing dropped). Second `--url` download verified same
  Version/counts.
- Asset `configfile.json`: Version 1.01, 1/1, 17/17 fields open
  (plain Base64, KEY_FIELD).
- Decoder `--url --fields-partial --workers 4` on the saved body
  verified end-to-end (2.15, 74/742, fields_failed 0, no
  decryptionStatus); result JSON carries catalog data only.
- Synthetic tests 8/8; catalog + file self-tests OK.
- Pending: real `.mtv2ray` exported on a phone (synthetic round-trip
  only).
- Status: VERIFIED (live complete) / file VERIFIED_SYNTHETIC.
