# REPRODUCE — FNF VPN Pro v2.0

Environment: Python 3.12.3; `pycryptodome` for NoobCrypt
(AES-256-GCM/CBC/XTS, ChaCha20). The text-link decoder
(`FNFVPNPro_texto.py`) is pure stdlib. Verified with the venv at
`~/workspace/.venv-mehaf/bin/python` (pycryptodome 4.6.0; the worker
image pins pycryptodome 3.23.0 — the AES/ChaCha calls used are the
same, but the coordinator should run the worker suite against
3.23.0). Paths below are repo-relative; the dossier lives in the
repo at `analysis/noob.fnfvpn.pro/2/` (`decoders/Python/apps/FNF_VPN_Pro/`,
`tests/test_fnfvpnpro.py`).

## 0. No keys to configure

The NoobCrypt keys (`KEY_01`, `KEY_5`) are static compiled-in app
format constants; they live in the decoder scripts themselves (as
in the shipped decoders), not in environment variables. They open
no account and no server: they are the app's own file/catalog
format. The dossier tests use synthetic values only (see
`tests/fixtures/`).

## 1. Dossier tests (synthetic fixtures only, no network)

```bash
~/workspace/.venv-mehaf/bin/python -m unittest discover \
  -s analysis/noob.fnfvpn.pro/2/tests -v
# Expected: 20 passed in < 5 s.
```

Fixtures: a synthetic catalog (`tests/fixtures/synthetic_catalog.json`,
fields sealed with the format keys at test time, whole blob sealed
with mode-5 XTS at test time) and a synthetic `.fnf` profile
(`tests/fixtures/synthetic_fnf.json`, sealed with the format key at
test time). All hosts are `test.invalid`; all credentials are
synthetic. No keys, no real credentials, no live catalog bytes.

## 2. Live catalog (out-of-band, never stored in the repo)

Fetch exactly as the app does (plain GET, Dalvik User-Agent, no
body) and decode the saved blob with the staged script:

```bash
~/workspace/.venv-mehaf/bin/python \
  decoders/Python/apps/FNF_VPN_Pro/FNFVPNPro.py --live
# Expected: Version "1.1.57", 23 servers, 118 tweaks, 0 sealed.
# (The live Version and counts change over time if the author updates
# the catalog.)
```

Or save the blob first (the endpoint 403s the Python-urllib UA, so
use curl with the Dalvik UA or the script's own fetch):

```bash
curl -s -A "Dalvik/2.1.0 (Linux; U; Android 14; Redmi 14C Build/UP1A.231005.007)" \
  "https://juanscript.codes/api/json/iAna6qqv8bJaoeyZHSGPu5DzX1oaWhvFHSMzujkhUsFxaKebnGYzEf0uCcxpAP4T" \
  -o /tmp/fnf_live_blob.txt
~/workspace/.venv-mehaf/bin/python \
  decoders/Python/apps/FNF_VPN_Pro/FNFVPNPro.py --parse /tmp/fnf_live_blob.txt
```

The same entry points the supplied bridge uses (no network I/O):

```python
from decoders.Python.apps.FNF_VPN_Pro import FNFVPNPro
catalog = FNFVPNPro.parse_catalog_blob(open("/tmp/fnf_live_blob.txt").read())
# or: FNFVPNPro.fetch_live_catalog() -> dict
```

## 3. `.fnf` file (round-trip only — no real sample exists)

Encode a synthetic profile with the decoder's own inverse and decode
it back (this is what `tests/test_fnfvpnpro.py` does; the staged CLI
also has `--selftest`):

```bash
~/workspace/.venv-mehaf/bin/python \
  decoders/Python/apps/FNF_VPN_Pro/FNFVPNPro_archivos.py --selftest
# Expected: selftest OK: encode/decode round-trip 2/2
~/workspace/.venv-mehaf/bin/python - <<'EOF'
import json, sys
sys.path.insert(0, "decoders/Python/apps/FNF_VPN_Pro")
import FNFVPNPro_archivos as f
doc = json.load(open("analysis/noob.fnfvpn.pro/2/tests/fixtures/synthetic_fnf.json"))
blob = f.encode_fnf(doc)
open("/tmp/synth.fnf", "w").write(blob)
print(f.decode_fnf(open("/tmp/synth.fnf").read()) == doc)  # True
EOF
~/workspace/.venv-mehaf/bin/python \
  decoders/Python/apps/FNF_VPN_Pro/FNFVPNPro_archivos.py /tmp/synth.fnf
# Expected: the profile JSON.
```

## 4. Text links (synthetic only)

```bash
~/workspace/.venv-mehaf/bin/python \
  decoders/Python/apps/FNF_VPN_Pro/FNFVPNPro_texto.py \
  'vless://11111111-2222-3333-4444-555555555555@test.invalid:443?security=tls#SYNTHETIC'
# Expected: the parsed link fields (uuid/host/port/name/params).
```

## 5. What is NOT reproducible (documented, not integrated)

No real `.fnf` file exported by the app has ever been observed, so
the file decoder cannot be confirmed end to end yet. A real export
would be decoded with the command in §3 and must yield
`FNF PRO VPN` + JSON. The live catalog bytes are not stored in the
repo (out-of-band fetch only, §2).
