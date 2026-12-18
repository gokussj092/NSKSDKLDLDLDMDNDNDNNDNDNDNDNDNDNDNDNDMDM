# Reproduce

```sh
# venv with argon2-cffi + pycryptodome (e.g. ~/workspace/http-custom-update/venv)
python3 -m unittest tests.test_irfan_vpn -v
python3 decoders/Python/apps/IrfanVPN/irfanvpn.py --self-test
python3 decoders/Python/apps/IrfanVPN/irfanvpn.py --download --out /tmp/catalog.json
python3 decoders/Python/apps/IrfanVPN/file_decoder.py sample.irfan
```

Live download is a single GET with `User-Agent: IRFAN VPN` to the
fixed catalog URL; the script retries and falls back to curl because
the chunked response can cut mid-body. Do not commit the downloaded
or decrypted catalog.
