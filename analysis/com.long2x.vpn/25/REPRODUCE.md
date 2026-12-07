# REPRODUCE — LONGX2 VPN 4.1

Environment: Python 3.12.3, standard library only. Paths below are
repo-relative.

## 1. App-dir tests (synthetic fixtures only, no network)

```bash
python -m unittest tests.test_longx2_vpn -v
# Expected: 7 passed
```

Fixtures: synthetic profiles (hosts test.invalid) wrapped with the
envelope's own inverse (`fuji_envelope.encode_envelope`, FJC1/FJF1
with deterministic salts). No live bytes, no real credentials.

## 2. Real `.fj` file (out-of-band, local only — never committed)

```bash
python3 decoders/Python/apps/LONGX2_VPN/file_decoder.py \
  ~/workspace/longx2-check/trojan---sg.fj
# Expected: TROJAN - SG, address natsukawa.fujivpn.site, port 443.
```

## 3. Real `longx2://` link (out-of-band, local only — never committed)

```bash
python3 decoders/Python/apps/LONGX2_VPN/file_decoder.py \
  "$(cat ~/workspace/longx2-check/link.txt)"
# Expected: SSH profile APPLE-GREEN, host 162.159.140.159:80.
# (file_decoder.py main() accepts a file path; for a link use
# decode_text() via the text bridge or a small Python call.)
```

## 4. Catalog (out-of-band only — the live repo is empty)

```bash
python3 decoders/Python/apps/LONGX2_VPN/catalog.py --help
# Documents the observed endpoints; decodes a FUJI blob supplied
# out of band. It never fetches.
```
