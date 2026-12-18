# Reproducir

```bash
python3 -m unittest tests.test_reg_tunnel_vpn -v
python3 decoders/Python/apps/REG_Tunnel_VPN/REG_Tunnel_VPN.py --self-test
python3 decoders/Python/apps/REG_Tunnel_VPN/REG_Tunnel_VPN_archivos.py --self-test
# Vivo (explícito, red):
python3 decoders/Python/apps/REG_Tunnel_VPN/REG_Tunnel_VPN.py --url -o /tmp/reg.json
```
