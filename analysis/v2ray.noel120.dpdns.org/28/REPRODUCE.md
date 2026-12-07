# REPRODUCE — Amber V2Ray 1.8.0-autoupdate

Environment: Python 3.12.3 (`~/workspace/http-custom-update/venv/bin/python`),
pycryptodome 4.4.0 (repo pin 3.23.0 in `requirements.txt`). Node 24.22.1
for the web tests. Paths below are repo-relative unless marked local-only.

## 1. App-dir tests (synthetic fixtures only, no network)

```bash
python -m unittest tests.test_amber_v2ray -v
# Expected: 5 passed
```

Fixtures: synthetic profiles (hosts test.invalid) encrypted with the
decoder's own inverse (AES-256-GCM, static app key, deterministic
12-byte IV). No live bytes, no real credentials.

## 2. Real `.amberv2ray` files (out-of-band, local only — never committed)

```bash
python3 decoders/Python/apps/Amber_V2Ray/file_decoder.py \
  ~/workspace/user/files/stsnoloadl_amber3days_0_dc84.amberv2ray
python3 decoders/Python/apps/Amber_V2Ray/file_decoder.py \
  ~/workspace/user/files/trial_amber3days_5_r55p.amberv2ray
# Expected: VLESS sts.amberss.site:443, 3-day trial profiles
# stsnoloadl_amber3days + trial_amber3days, GCM tags verify.
```

Or through the real worker route (same expectation):

```bash
python3 -c "
import sys; sys.path.insert(0, '.')
from cloud.workers.python import engine
for f in ['stsnoloadl_amber3days_0_dc84.amberv2ray',
          'trial_amber3days_5_r55p.amberv2ray']:
    r = engine.decode_file('amberv2ray',
        open('/home/hatch/workspace/user/files/' + f, 'rb').read())
    print(f, r['status'], r['structuredJson']['profile']['name'])
"
```

## 3. Catalog (NOT verified — do not retry blindly)

```bash
# Checked live 2026-12-06: raw.githubusercontent.com -> 404,
# api.github.com/repos/noelrubio143/ambernew/contents/config.json -> 403.
# The repo looks private or the file is not at that path. No retry
# without Pedro obtaining access or a config.json sample.
```

## 4. Icon source

```bash
aapt2 dump resources ~/workspace/user/files/AMBERV2RAY_18_7xeg.apk \
  | grep -A6 'resource 0x7f0c0000 mipmap/ic_launcher'
# xxxhdpi -> res/o-.png (192x192 RGBA PNG) ->
# cloud/web/public/server-vpn-icons/amber-v2ray.png
# SHA-256 6f4c35b50a36f5b3fad507d8f50adf08654546a290a711eb0cc605009eef2391
```
