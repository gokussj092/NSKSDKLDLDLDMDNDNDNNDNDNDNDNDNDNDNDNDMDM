# REPRODUCE

```bash
python3 decoders/Python/apps/TCx_Tunnel/TCx_Tunnel.py --self-test
python3 decoders/Python/apps/TCx_Tunnel/TCx_Tunnel_archivos.py --self-test
python3 decoders/Python/apps/TCx_Tunnel/TCx_Tunnel.py   # vivo: CATALOG_DEAD 404, exit 2
python3 -m unittest tests.test_tcx_tunnel_plus -v
```

Identidad: manifest binario del APKS (package/versionCode/versionName),
certificado `META-INF/BNDLTOOL.RSA` (SHA-256 = semilla del decoder),
strings dex (`classes5.dex`, `a.rlb`, `custom_payload`) e
intent-filters del manifest. Sin APK ni perfiles reales en el repo.
