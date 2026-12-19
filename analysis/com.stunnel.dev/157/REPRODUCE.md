# Reproduce

```bash
python3 decoders/Python/apps/MSY_VPN/msyvpn.py --self-test
python3 decoders/Python/apps/MSY_VPN/msyvpn.py --download
python3 -m unittest tests.test_msy_vpn_tunnel -v
```
