# Reproduce

Catalog (live, exact app request):
  GET https://raw.githubusercontent.com/spkhexx/vpnupdates/main/update-v16.json
  (plain GET, no custom headers/auth/body; 15 s timeouts in the app)
Then `server_catalog_decoder.py` (no args downloads the same URL) or
`run(data)` offline. Expected: version 0.2, 6 servers, 189 tweaks,
0 sealed, no ad IDs/download APIs in the JSON. Counts drift as the
provider republishes; version/servers/tweaks are the live values.

Embedded: extract `res/raw/tekidoer.js` from base.apk, decode with
`codec.decode_catalog` -> version 0.0, 1/1, url_updater update-v16.json
(stripped from result, present in the raw blob).

File: `file_decoder.py profile.aro`. APVC magic selects v2; legacy
v15/v13 envelopes by GCM tag. Synthetic v2/fa3 fixtures are built in
`tests/test_austroplus20.py` with the exact dc0/fa3 algorithms.
