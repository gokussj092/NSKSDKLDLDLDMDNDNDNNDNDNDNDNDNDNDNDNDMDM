# Results (2026-12-18)

- Live: POST https://strongteam.co/api/strongholdvpndark/, body
  `hash=xsandokUpdatex&size=22.94`, Content-Type
  application/x-www-form-urlencoded, User-Agent
  `Go-http-client/1.1`. HTTP 200, 424,549 B, sha256
  `d0ec774826ec4cf507427fe9d36dec1e6a13713749dc05066518b0edae0b1991`
  (identical in three downloads). Base64 with marker letter at
  index 3. Version **10.43**, **23 Servers / 420 Networks**,
  **240/240 field envelopes open, 0 sealed** (240 locations, 240
  unique; generic recursive scan, nothing dropped; V2rayUUID
  76/86-char Base64url values are plain tokens - they do not open
  with either key - so the 38/76 exclusion stands; the 23 hex-64
  SlowDNSKey values are plain, correctly not counted as envelopes).
- Asset `configfile.json`: Version 1.01, 8/421, 61/61 fields open.
- Decoder `--url --fields-partial --workers 4` verified end-to-end
  (10.43, 23/420, fields_failed 0, no decryptionStatus).
- Synthetic tests 8/8; catalog + file self-tests OK.
- Pending: real `.strong` exported on a phone (synthetic
  round-trip only).
- Status: VERIFIED (live complete) / file VERIFIED_SYNTHETIC.
