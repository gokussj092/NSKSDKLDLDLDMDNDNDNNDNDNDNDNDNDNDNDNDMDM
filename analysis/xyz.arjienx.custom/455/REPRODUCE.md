# REPRODUCE — Custom 1.4

Environment: Python 3.12.3; `cryptography` (AESGCM) or
`pycryptodome` (AES.MODE_GCM) for the `.cst` files. Verified with
the venv at `~/workspace/http-custom-update/venv/bin/python`
(cryptography 50.0.2, pycryptodome 4.4.0; the worker image pins
pycryptodome 3.23.0 — the AES-GCM calls used are the same, but the
coordinator should run the worker suite against 3.23.0). Paths
below are repo-relative; from this staging root they work
identically (the staging tree mirrors the repo layout).

## 0. No format keys

Custom has no format key to configure: the `.cst` master key is
static and embedded in the code, the catalog needs no auth, and
the links carry no password layer. Nothing to configure.

## 1. App-dir tests (synthetic fixtures only, no network)

```bash
~/workspace/http-custom-update/venv/bin/python -m unittest discover \
  -s decoders/Python/apps/Custom/tests -v
# Expected: 21 passed
```

Fixtures: a synthetic profile (`synthetic_profile.json`), a
synthetic catalog (`synthetic_catalog.txt`), synthetic links
(`synthetic_links.txt`, including one `vless://` line that must be
skipped), a synthetic `.cst` (`synthetic.cst`, one link), a
synthetic multi-link `.cst` (`synthetic_multi.cst`) and a truncated
`.cst` (`truncated.cst`), all TEST-NET (`192.0.2.x`) and test
passwords. No keys, no real credentials, no live bytes.

## 2. Real `.cst` file (out-of-band, never stored in the repo)

```bash
~/workspace/http-custom-update/venv/bin/python \
  decoders/Python/apps/Custom/file_decoder.py \
  ~/workspace/user/files/__OVPN_STS_NoLoad_0_q450.cst
# Expected: exit 0, 1 profile, remarks "🇮🇩OVPN×STS×NoLoad",
# host smtn.surf2sawa.org, tunnel OVPN, DIRECT_PAYLOAD.
# (The real sample stays in the batch work dir / user files.)
```

Or with the codec CLI:

```bash
~/workspace/http-custom-update/venv/bin/python \
  decoders/Python/apps/Custom/codec.py cst \
  ~/workspace/user/files/__OVPN_STS_NoLoad_0_q450.cst
~/workspace/http-custom-update/venv/bin/python \
  decoders/Python/apps/Custom/codec.py selftest
# Expected: selftest 3/3 OK (.cst sample + link round-trip +
# live catalog).
```

## 3. Live catalog (out-of-band)

```bash
~/workspace/http-custom-update/venv/bin/python \
  decoders/Python/apps/Custom/codec.py catalog
# Expected: 7 links, 7 profiles decoded (6 backend templates +
# 1 real OVPN profile "[JP] TNT No Load").
```

Broker-style (what `server_catalog_decoder.run()` receives):

```bash
curl -s -A "Mozilla/5.0" \
  https://cdn.jsdelivr.net/gh/arjienx/imports@main/custom \
  -o /tmp/custom-catalog.txt
~/workspace/http-custom-update/venv/bin/python \
  decoders/Python/apps/Custom/server_catalog_decoder.py \
  /tmp/custom-catalog.txt
# Expected: the decoded catalog only (app + 7 profiles), no
# download APIs, no diagnostics.
```

## 4. Proprietary links

```bash
~/workspace/http-custom-update/venv/bin/python \
  decoders/Python/apps/Custom/text_decoder.py \
  'arjienx://z1...'
# Expected: the decoded profile JSON (app + 1 profile).
```
