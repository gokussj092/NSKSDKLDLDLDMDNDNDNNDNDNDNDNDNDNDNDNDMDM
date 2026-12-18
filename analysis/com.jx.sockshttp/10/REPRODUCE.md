# Reproduce

```bash
python3 decoders/Python/apps/Velmora_VPN/Velmora_VPN.py --url -o catalog.json
python3 decoders/Python/apps/Velmora_VPN/Velmora_VPN.py configfile.json -o asset.json
python3 -m unittest discover -s decoders/Python/apps/Velmora_VPN -p 'test_*.py'
```

Fast path (argon2-cffi + PyCryptodome) recommended for field
envelopes; pure-stdlib Argon2id/AES-GCM fallback is built in.
