# REPRODUCE — TSS TUNNEL TS 1.2090

Environment: Python 3.12.3, standard library only (no third-party
dependencies). Paths below are repo-relative; from this staging
root they work identically (the staging tree mirrors the repo
layout).

## 0. No format keys

TSS Tunnel has no format key to configure: the XXTEA key is
static and embedded in the code, the catalog needs no auth, and
there are no proprietary links or file formats. Nothing to
configure.

## 1. App-dir tests (synthetic fixtures only, no network)

```bash
python3 -m unittest discover \
  -s decoders/Python/apps/TSS_Tunnel/tests -v
# Expected: 10 passed
```

Fixtures: a synthetic catalog (`synthetic_catalog.json`, plaintext)
and its encrypted blob (`synthetic_catalog.blob`, built with
`tss_tunnel.py`'s own encrypt path), all TEST-NET (`192.0.2.x`)
and fake passwords. No keys, no real credentials, no live bytes.

## 2. Stored catalog file `v2.json` (bundled asset, out-of-band)

```bash
python3 decoders/Python/apps/TSS_Tunnel/tss_tunnel.py --file \
  ~/workspace/batch22-work/tss-tunnel/jadx-out/resources/assets/v2.json
# Expected: Version 9.150, 28 servers, 1361 payloads.
```

## 3. Live catalog (out-of-band)

```bash
python3 decoders/Python/apps/TSS_Tunnel/tss_tunnel.py --check-catalog
# Expected: Version 11.141 (churned from 11.138 during batch22),
# 32 free servers, 0 Premium/Vip/Private, 1713 payloads,
# "OK: no encoded value remains".
```

Broker-style (what `server_catalog_decoder.run()` receives — the
blob is fetched with the Dalvik UA, never by the decoder):

```bash
curl -s -A "Dalvik/2.1.0 (Linux; U; Android 14)" \
  "https://habibipro.xyz/api/app?json=3ec1d9e370d9e45a9748" \
  -o /tmp/tss-catalog.blob
python3 decoders/Python/apps/TSS_Tunnel/server_catalog_decoder.py \
  /tmp/tss-catalog.blob
# Expected: the decoded catalog only (Version, servers, payloads,
# top-level Username/Password), no download APIs, no diagnostics.
# Every Free_servers entry carries the shared credentials
# (auto-fill, Pedro's decision 2026-11-29).
```

## 4. `.ovpn` parse / build

```bash
python3 decoders/Python/apps/TSS_Tunnel/tss_tunnel.py --parse-ovpn \
  ~/workspace/batch22-work/tss-tunnel/jadx-out/resources/assets/prince.ovpn
# Expected: directives + inline <ca> block.
python3 decoders/Python/apps/TSS_Tunnel/tss_tunnel.py --build-ovpn \
  --server-index 0 --payload-index 0
# Expected: a usable standalone .ovpn (6 remote lines for server #0
# + substituted payload comment). Fetches the live catalog.
```
