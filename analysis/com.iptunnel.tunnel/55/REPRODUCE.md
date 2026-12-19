# Reproducir

```bash
python3 decoders/Python/apps/IP_Tunnel/IP_Tunnel.py --self-test
python3 decoders/Python/apps/IP_Tunnel/IP_Tunnel_archivos.py --self-test
python3 decoders/Python/apps/IP_Tunnel/IP_Tunnel.py --url --summary
# esperado hoy: HTTP 401 missing_session (Play Integrity/sesión)
python3 -m unittest tests.test_ip_tunnel
```
