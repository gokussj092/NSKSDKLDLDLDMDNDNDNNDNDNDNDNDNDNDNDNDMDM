# Reproducir

1. Verificar SHA-256 del `.apks` y de `base.apk` contra MANIFEST.json.
2. Descargar el updater fijo registrado con UA `MD PROXY VPN` y
   decodificar con `MD_Proxy_VPN.codec.decode_catalog`.
3. Ejecutar `python3 -m unittest tests.test_cat164_mdproxy`.
