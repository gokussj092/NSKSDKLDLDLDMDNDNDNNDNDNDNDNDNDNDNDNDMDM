# Results (2026-12-18)

- Live: `GET https://strongteam.co/api/bigboss/?appcode=<Version>`
  (Volley, appcode = current catalog Version double). **HTTP 404**
  for every appcode/User-Agent tried and for POST, while sibling
  strongteam.co endpoints answer 200. No live catalog, no live card;
  supplied must be `FILE_ONLY` with `requests: []` until the endpoint
  answers 200 and a live body verifies.
- Asset `configfile.json` (27,024 B, plain Base64, no marker):
  Version **1.26**, **1 Server / 9 Networks**, **72/72 field
  envelopes open, 0 sealed** (72 locations, 72 unique; generic
  recursive scan, nothing dropped; 104-char empty-plaintext
  envelopes included; no envelope-like strings remain after
  decoding, verified via decoder `--fields-partial --workers 4`,
  fields_failed 0).
- Synthetic tests 8/8; catalog + file self-tests OK.
- Pending: real `.big` exported on a phone (synthetic round-trip
  only); live endpoint coming up.
- Status: FILE_ONLY complete (asset+file) / live endpoint 404 honest.
