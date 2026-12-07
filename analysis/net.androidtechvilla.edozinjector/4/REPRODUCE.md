# REPRODUCE — Edoz Injector v1.71

Environment: Python 3.12.3; `pycryptodome` for AES-256-CBC (the
`.zoba` decoder is pure stdlib). Verified with the venv at
`~/workspace/.venv-mehaf/bin/python` (pycryptodome 4.6.0; the worker
image pins pycryptodome 3.23.0 — the AES-CBC calls used are the same,
but the coordinator should run the worker suite against 3.23.0).
Paths below are repo-relative; the dossier lives in the repo at
`analysis/net.androidtechvilla.edozinjector/4/` (`decoders/Python/apps/Edoz_Injector/`,
`tests/test_edoz_injector.py`).

## 0. No keys to configure

The catalog password (`securedjson`) and the `.zoba` XXTEA key
(`technore_008515`) are static compiled-in app format constants;
they live in the decoder scripts themselves (as in the shipped
decoders), not in environment variables. They open no account and
no server: they are the app's own file/catalog format. The dossier
tests use synthetic values only (see `tests/fixtures/`).

## 1. Dossier tests (synthetic fixtures only, no network)

```bash
~/workspace/.venv-mehaf/bin/python -m unittest discover \
  -s analysis/net.androidtechvilla.edozinjector/4/tests -v
# Expected: 17 passed in < 2 s.
```

Fixtures: a synthetic catalog (`tests/fixtures/synthetic_catalog.json`,
sealed with the format password at test time) and a synthetic `.zoba`
profile (`tests/fixtures/synthetic_zoba.json`, sealed with the format
XXTEA key at test time). All hosts are `test.invalid`; all credentials
are synthetic. No keys, no real credentials, no live catalog bytes.

## 2. Live catalog (out-of-band, never stored in the repo)

Fetch exactly as the app does (plain GET, no headers, no body) and
decode the saved blob with the staged script:

```bash
curl -s "https://raw.githubusercontent.com/chrisrepair/Updates/refs/heads/main/Chizzy%20Tribe%20VPN%20V1" \
  -o /tmp/edoz_live_blob.txt
~/workspace/.venv-mehaf/bin/python \
  decoders/Python/apps/Edoz_Injector/EdozInjector.py /tmp/edoz_live_blob.txt
# Expected: Version "1.71", 15 servers, 30 tweaks, 0 sealed.
# (The live Version and counts change over time if the author updates
# the public repo.)
```

The same entry points the supplied bridge uses (no network I/O):

```python
from decoders.Python.apps.Edoz_Injector import EdozInjector
doc = EdozInjector.decode(open("/tmp/edoz_live_blob.txt", "rb").read())
# or: EdozInjector.run(data) -> JSON string
```

Timing measured 2026-12-07: `run()` on the live blob (159,621 chars)
**0.006 s**; the live re-fetch itself took 0.76 s (network).

## 3. `.zoba` file (round-trip only — no real sample exists)

Encode a synthetic profile with the decoder's own inverse and decode
it back (this is what `tests/test_edoz.py` does; the staged CLI has
no `--encode`/`--selftest` flags — see RESULTS.md):

```bash
~/workspace/.venv-mehaf/bin/python - <<'EOF'
import json, sys
sys.path.insert(0, "decoders/Python/apps/Edoz_Injector")
import EdozInjector_archivos as f
doc = json.load(open("analysis/net.androidtechvilla.edozinjector/4/tests/fixtures/synthetic_zoba.json"))
blob = f.zoba_encrypt_text(json.dumps(doc, ensure_ascii=False))
open("/tmp/synth.zoba", "w").write(blob)
print(f.decode(open("/tmp/synth.zoba", "rb").read()) == doc)  # True
EOF
~/workspace/.venv-mehaf/bin/python \
  decoders/Python/apps/Edoz_Injector/EdozInjector_archivos.py /tmp/synth.zoba < /dev/null
# Expected: the profile JSON. (The CLI drains stdin for engine
# credentials, so close/redirect stdin or it waits for input.)
# Raw XXTEA bytes (no base64) are accepted the same way (fallback
# mirroring frozen C0 decoders/Python/zoba.py).
```

## 4. What is NOT reproducible (documented, not integrated)

No real `.zoba` file exported by the app has ever been observed, so
the file decoder cannot be confirmed end to end yet. A real export
would be decoded with the command in §3 and must yield the JSON
shape in ANALYSIS.md §2. No `.ezi` handling exists in this version,
and there is no text-link scheme to reproduce.
