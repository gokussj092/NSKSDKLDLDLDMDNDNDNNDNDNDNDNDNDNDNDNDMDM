# REPRODUCE — 1FTunnel 0.7.18

Environment: Python 3.12.3; `pycryptodome` for `codec.py`
(`1FTunnel.py` is pure stdlib). Verified with the venv at
`~/workspace/http-custom-update/venv/bin/python` (pycryptodome
4.4.0; the app `requirements.txt` pins `>=3.20,<4`, the worker
pin is 3.23.0 — the AES-GCM calls used are the same, but the
coordinator should run the worker suite against 3.23.0). Paths
below are repo-relative; from this staging root they work
identically (the staging tree mirrors the repo layout).

## 1. Self-test (synthetic fixtures only, no network)

```bash
~/workspace/http-custom-update/venv/bin/python \
  decoders/Python/apps/OneFTunnel/1FTunnel.py --self-test
# Expected: 14/14 OK, "SELF-TEST: TODO OK" — including
# "1FT1 v7 CFG1 (SlowDNS)" and "1FT1 v8 CFG1 (XRAY_HEADERS)".
```

Fixtures: the synthetic vectors are embedded in the script
(`_V6_1FTNL`, `_V7_1FTNL`, `_V8_1FTNL`, `_V3_1FTNL`,
`_LOCKED_V2`, `_LB_1FTLB`); all use example hosts
(`*.ejemplo.test` / `*.example.invalid`) and synthetic passwords.
No keys, no real credentials, no live bytes.

## 2. Real sample (out-of-band, never stored in the repo)

```bash
~/workspace/http-custom-update/venv/bin/python \
  decoders/Python/apps/OneFTunnel/1FTunnel.py --file \
  ~/workspace/batch22-work/1ftunnel/sample.1ftnl
# Expected: exit 0, payloadVersion 7, VMESS type, SlowDNS present,
# authenticated True — matching batch22-work/1ftunnel/result.json
# on payloadVersion/name/xray/slowDns/authenticated.
# (The real sample stays in the batch work dir.)
```

## 3. Repo golden vectors v1–v5 (regression)

```bash
~/workspace/http-custom-update/venv/bin/python - <<'EOF'
import importlib.util, json
spec = importlib.util.spec_from_file_location(
    "codec", "decoders/Python/apps/OneFTunnel/codec.py")
codec = importlib.util.module_from_spec(spec); spec.loader.exec_module(codec)
vecs = json.load(open("tests/golden/oneftunnel_vectors.json"))
for v in vecs:
    assert codec.decode(codec.unwrap(v["wire"]),
                        password=v["password"] or None) == v["expected"], v["label"]
print(f"GOLDEN: {len(vecs)}/{len(vecs)} exact")
EOF
# Expected: GOLDEN: 15/15 exact (envelopes v1/v2/v3 x CFG1 v1-v5).
```

## 4. Diff check (v1–v6 path untouched)

```bash
diff -u <remote-head>/decoders/Python/apps/OneFTunnel/1FTunnel.py \
  decoders/Python/apps/OneFTunnel/1FTunnel.py
diff -u <remote-head>/decoders/Python/apps/OneFTunnel/codec.py \
  decoders/Python/apps/OneFTunnel/codec.py
# Expected: only docstrings/version strings, INJECT_MODES +=
# "XRAY_HEADERS", gate range(1,7) -> range(1,9), synthetic _V7/_V8
# vectors + self-test checks, and (codec.py only) the SlowDNS
# comment v6 -> v6+. Any other code change in the v1-v6 path is a
# STOP condition.
```

## 5. Compile check

```bash
~/workspace/http-custom-update/venv/bin/python -m py_compile \
  decoders/Python/apps/OneFTunnel/1FTunnel.py \
  decoders/Python/apps/OneFTunnel/codec.py \
  cloud/workers/python/engine.py
# Expected: exit 0. Remove any __pycache__ created under patch/.
```
