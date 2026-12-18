# Reproduce

```bash
python -m pip install -r decoders/Python/apps/AboWaged_VPN/requirements.txt
python decoders/Python/apps/AboWaged_VPN/server_catalog_decoder.py        # both live sources
python decoders/Python/apps/AboWaged_VPN/server_catalog_decoder.py --source servers
python decoders/Python/apps/AboWaged_VPN/server_catalog_decoder.py --source udp
python decoders/Python/apps/AboWaged_VPN/file_decoder.py perfil.awg
python -m unittest tests.test_abowaged_vpn   # from repo root
```

Identity check: SHA-256 of `base.apk` inside the supplied APKS equals
the integrated build's hash in `MANIFEST.json`. Live bodies and the APKS
stay out of the repo.
