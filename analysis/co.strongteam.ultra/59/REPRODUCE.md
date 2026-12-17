# Reproduce

```bash
pip install argon2-cffi cryptography pycryptodome
# Embedded catalog (from the APK assets, kept outside Git):
python tools/decrypt_ultra.py <configfile.json>
# Live remote catalog (kept outside Git):
curl -A "Ultra Tunnel" -o ultrav3.txt https://strongteam.co/api/ultrasystem/ultrav3.txt
python tools/decrypt_ultra.py ultrav3.txt remote
# Repo codec cross-check (offline, prints counts only via comparison):
python decoders/Python/apps/Ultra_Tunnel/server_catalog_decoder.py ultrav3.txt > /tmp/out.json
# File decoder tests:
PYTHONPATH=. python -m unittest tests.test_ultra_tunnel -v
```

Decrypted output contains live server credentials: keep it outside
Git and delete it after verification.
