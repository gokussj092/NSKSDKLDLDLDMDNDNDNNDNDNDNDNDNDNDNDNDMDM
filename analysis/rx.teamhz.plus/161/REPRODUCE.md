# REPRODUCE — TeamHz Plus 16.1

Environment: Python 3.12.3 (venv `~/workspace/http-custom-update/venv`,
PyCryptodome 4.4.0 — required by the decoder). Paths below are
repo-relative.

## 1. App-dir tests (synthetic fixtures only, no network)

```bash
python -m unittest tests.test_teamhz_plus -v
# Expected: 9 passed
```

Fixtures: synthetic servers/users docs (Version 393 / 406, 1 server +
1 user, hosts test.invalid) encrypted with the app's own container
(custom-hex alphabet -> Base64 -> AES-256-CBC, key SHA-256 of the
UPPERCASE hex of "#HzPRO@WWMTP+apps!!", IV 16 zero bytes). Sealed
field values are realistic 36-char Base64url blobs ending in "-J".

## 2. Bundled assets (out-of-band, from the XAPK)

```bash
python3 decoders/Python/apps/TeamHz_Plus/TeamHz_Plus_archivos.py --apk \
  ~/workspace/batch28-six-apps/apk/TeamHz_Plus_16.1_APKPure.xapk
# Expected: lulu.png Version 300 (5 servers), r4c8.dat Version 282 (1 user).
```

## 3. Live catalog (out-of-band)

```bash
curl -s "https://raw.githubusercontent.com/alisa-gits/All-in-One/refs/heads/main/alisaww.json" -o /tmp/teamhz-servers.blob
curl -s "https://raw.githubusercontent.com/alisa-gits/All-in-One/refs/heads/main/archivo.json" -o /tmp/teamhz-users.blob
python3 -c "
import base64, json
bundle={'kind':'spdecode-teamhz-plus-catalogs-v1','catalogs':{
 'servers':base64.b64encode(open('/tmp/teamhz-servers.blob','rb').read()).decode(),
 'users':base64.b64encode(open('/tmp/teamhz-users.blob','rb').read()).decode()}}
open('/tmp/teamhz-bundle.json','wb').write(json.dumps(bundle).encode())
"
python3 decoders/Python/apps/TeamHz_Plus/server_catalog_decoder.py /tmp/teamhz-bundle.json
# Expected: provider teamhz-plus, complete true, servers Version 393 (42),
# users Version 406 (1), decryptionStatus complete false, 98 unresolvedFields.
```

## 4. `hexsecure://` (synthetic round-trip)

```bash
python3 decoders/Python/apps/TeamHz_Plus/text_decoder.py \
  "hexsecure://$(python3 -c "from decoders.Python.apps.TeamHz_Plus.TeamHz_Plus import hexsecure_encode; print(hexsecure_encode(b'HexTunnelDevz'))")"
# Expected: {"scheme": "hexsecure", "plaintext": "HexTunnelDevz"}
```
