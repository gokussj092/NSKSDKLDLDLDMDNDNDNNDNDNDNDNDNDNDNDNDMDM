# REPRODUCE — GTK VPN 1.0.1708

Environment: Python 3.12.3 (venv `~/workspace/http-custom-update/venv`,
PyCryptodome 4.4.0 — required by the decoder for the GTKX path).
Paths below are repo-relative.

## 1. App-dir tests (synthetic fixtures only, no network)

```bash
python -m unittest tests.test_gtk_vpn -v
# Expected: 5 passed
```

Fixtures: synthetic 2-server document with the same shape as the
live feed (hosts test.invalid). No live bytes, no real credentials.

## 2. Live catalog (out-of-band)

```bash
curl -s -H "X-App-Version: 1.0.1708" \
  "https://gtkpro.xyz/api/servers" -o /tmp/gtk-live.json
python3 decoders/Python/apps/GTK_VPN/server_catalog_decoder.py /tmp/gtk-live.json
# Expected: {"ok": true, "count": 80, "servers": [...]} (50 free + 30 premium).
```

## 3. GTKX handshake path (out-of-band, lazy list only)

```bash
python3 decoders/Python/apps/GTK_VPN/GTK_VPN.py --kx
# Expected: the lazy list (id/name/description/category/proto/host/port/minPlan/sponsor/order).
```
