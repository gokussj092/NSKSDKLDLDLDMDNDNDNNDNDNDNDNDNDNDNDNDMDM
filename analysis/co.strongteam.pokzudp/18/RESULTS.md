# Results (2026-12-18)

- Live: GET https://strongteam.co/api/pti/v1/, User-Agent
  `PTI PROXY VPN`. HTTP 200, 398,764 B, sha256
  `c5bf477a2bc3441a035c3ed2f8d9398cc80c63fd83243feb1fa0dd4dbf25f322`
  (identical in two downloads). Plain Base64, no marker letter.
  Version **1.72**, **19 Servers / 242 Networks**,
  **1749/1749 field envelopes open, 0 sealed** (1,749 locations,
  1,749 unique; generic recursive scan, nothing dropped; includes
  60-char V2rayUUID envelopes in 12 of 19 servers; the 19 hex-64
  SlowDNSKey values are plain, correctly not counted as envelopes).
- Asset `configfile.json`: Version 1.01, 17/68, 182/182 fields open.
- Decoder `--url --fields-partial --workers 4` verified end-to-end
  (1.72, 19/242, fields_failed 0, no decryptionStatus).
- Synthetic tests 8/8; catalog + file self-tests OK.
- Pending: real `.pti` exported on a phone (synthetic round-trip only).
- Status: VERIFIED (live complete) / file VERIFIED_SYNTHETIC.
