# Results (2026-12-18)

- Live: GET https://strongteam.co/api/fixtunnel/v1/fixv2.txt,
  User-Agent `Fix Tunnel VPN`. HTTP 200, 326,741 B, sha256
  `d451529ec9c24d7b24bcb191d93fc7c86b877e7fa9a19117ab0ce5a07fe395d0`
  (identical in two downloads). Base64 marker at index 3.
  Version **2.50**, **17 Servers / 248 Networks**,
  **909/909 field envelopes open, 0 sealed** (generic recursive scan,
  nothing dropped; includes two 76-char V2rayUUID envelopes).
- Asset `configfile.json`: Version 1.01, 13/223, 436/436 fields open.
- Decoder `--url` fetch verified end-to-end (2.50, 17/248).
- Synthetic tests 8/8; catalog + file self-tests OK.
- Pending: real `.fix` exported on a phone (synthetic round-trip only).
- Status: VERIFIED (live complete) / file VERIFIED_SYNTHETIC.
