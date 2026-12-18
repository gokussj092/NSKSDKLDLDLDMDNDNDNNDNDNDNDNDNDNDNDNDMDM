# Reproduce

Decoder is standard-library only (Python >= 3.10):

```bash
cd decoders/Python/apps/NinetyNet_VPN
python3 NinetyNet_VPN.py --self-test        # bundled seed, 1/1, 29/29
python3 NinetyNet_VPN.py --url              # live catalog, 37/115
python3 NinetyNet_VPN_archivos.py --self-test  # synthetic .90net
python3 NinetyNet_VPN_archivos.py --file x.90net [--password ...]
python3 -m unittest tests.test_ninetynet_vpn   # from repo root
```

Analysis tools used (dex string/method recovery, LSParanoid
resolution, binary manifest parsing) are described in
`tools/README.md`; the APKS and live body are not committed.
