# Reproducir — HTTP FenixVPN 21.7/code 203

```bash
# Identidad
aapt2 dump badging base.apk        # com.fenix.vpn 21.7/203, minSdk 32, target 36
aapt2 dump xmltree --file AndroidManifest.xml base.apk

# Catálogo vivo y usuarios (GET públicos fijos del decoder)
python server_catalog_decoder.py > servidores.json   # Version 1596, 303
python server_catalog_decoder.py --users > usuarios.json

# Assets incluidos, sin red
unzip -p base.apk assets/flags/config.png > config.png
python server_catalog_decoder.py config.png
unzip -p base.apk assets/flags/usr.png > usr.png
python server_catalog_decoder.py usr.png

# Tests sintéticos (sin red)
python -m unittest tests.test_http_fenixvpn -v
```

No se incluye el APK ni ninguna descarga real en el repo.
