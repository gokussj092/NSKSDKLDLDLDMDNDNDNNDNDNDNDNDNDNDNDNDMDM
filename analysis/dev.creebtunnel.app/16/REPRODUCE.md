# REPRODUCE — CreebTunnel 2.6

Environment: Python 3.12.3 (venv `~/workspace/http-custom-update/venv`,
PyCryptodome 4.4.0 for test fixtures only; the decoders themselves
are stdlib-only). Paths below are repo-relative.

## 1. App-dir tests (synthetic fixtures only, no network)

```bash
python -m unittest tests.test_creeb_tunnel -v
# Expected: 7 passed
```

Fixtures: synthetic MTK doc (FileName MtkNEw, Version 1.0.2, 1 server
+ 1 network, hosts test.invalid) as raw JSON and as one Z5 layer
(built with the app's own inverse: AES-256-CBC key SHA-256 of the
UPPERCASE hex of "shan", IV 0 -> Base64 -> invisible-hex alphabet),
with and without the "Telegram@noob_xman" watermark.

## 2. Bundled assets (out-of-band, from the XAPK)

```bash
python3 decoders/Python/apps/Creeb_Tunnel/Creeb_Tunnel.py --self-test
python3 decoders/Python/apps/Creeb_Tunnel/Creeb_Tunnel_archivos.py --self-test
# Expected: round-trip .cret (con/sin watermark) OK; creebtun.hs real OK.
# The archivos self-test reads the real asset at
# ~/workspace/batch28-six-apps/creeb-tunnel/work/extracted/assets/creebtun.hs
```

## 3. Live catalog (out-of-band; needs a normal network)

The sandbox blocks the download (TLS completes, then "Empty reply").
From a normal network:

```bash
curl -s -A "Mozilla" -H "Accept-Language: en-US,en;q=0.8" -H "Referer: google.com" \
  "https://box5gspeedpro.mvpn-tunnel.click/uploads/json/7ff3f67a7d2caa8e38e2.json" \
  -o /tmp/creeb-live.blob
python3 decoders/Python/apps/Creeb_Tunnel/server_catalog_decoder.py /tmp/creeb-live.blob
# Expected: the decoded MTK config (FileName MtkNEw), vendor endpoints stripped.
```

## 4. `.cret` file (synthetic round-trip)

```bash
python3 decoders/Python/apps/Creeb_Tunnel/Creeb_Tunnel_archivos.py --self-test
# Expected: round-trip .cret (con/sin watermark) OK.
```
