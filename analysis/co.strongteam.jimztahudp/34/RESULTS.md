# Results (2026-12-18)

- Live: GET https://strongteam.co/api/hassi/hassi2.txt, User-Agent
  `Hassi Tunnel VPN`. HTTP 200, 77,852 B, sha256
  `e6be501b3fedf190e31fbe2ca6f99c01f3a9c7553b72c656b80ba4a9099b1e60`
  (identical in two downloads). Plain Base64, no marker letter.
  Version **11.4**, **2 Servers / 65 Networks**,
  **302/302 field envelopes open, 0 sealed** (302 locations, 302
  unique; generic recursive scan, nothing dropped; includes 95 short
  60-char envelopes; no envelope-like strings remain after decoding).
  Field keys seen: Payload/SNI/V2rayConfig/V2rayAddress/V2rayHost/
  V2raySNI x47 each, server fields x2 each.
- Asset `configfile.json`: Version 1.01, 1/66, 22/22 fields open.
- Decoder `--url --fields-partial --workers 4` verified end-to-end
  (11.4, 2/65, fields_failed 0, no decryptionStatus).
- Synthetic tests 8/8; catalog + file self-tests OK.
- Pending: real `.htv` exported on a phone (synthetic round-trip only).
- Status: VERIFIED (live complete) / file VERIFIED_SYNTHETIC.
