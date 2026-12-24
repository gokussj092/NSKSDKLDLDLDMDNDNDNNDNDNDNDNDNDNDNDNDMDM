# LITRON VPN (com.fleet.vpn) 3.6.4, code 32 - REPETITION, format changed

Ya estaba en CAT 168 (227 apps) como litron-vpn CONNECTED versionCode 25
con https://godtechprime.github.io/latestv2ray.txt (nibble-carrier +
AES-256-CBC godtech25). Esa URL hoy sirve Version 310, 8 servidores /
56 networks, todos nombrados "Delete this old version": la card actual
esta sirviendo un catalogo de baja. No debe seguir CONNECTED asi.

3.6.4 (mismo firmante ead8ad35... que 3.5.9/25):
- Nuevo catalogo https://godtechprime.github.io/litron365.txt y asset
  assets/config/config.json, formato LTZ3: + Base64. Sobre de 62 B + padding PKCS#7
  (raw = 30 cabecera/IV + ct + 32 MAC), plaintext gzip JSON {Version,ReleaseNotes,
  IsTimer,Servers,Networks}.
- Apertura solo nativa: util/Box.o ([B[B)[B en libltbox.so (67 KB,
  stripped, RegisterNatives), con anti-tamper: lee /proc/self/maps,
  abre base.apk y su APK Sig Block 42, verifica directorio de datos
  /data/user/0/com.fleet.vpn (uid/modo), archivos ltbox.trip/mark y
  evento Firebase cfg_open. Etiquetas internas ltz3/v1, LTZ3-ENC,
  LTZ3-MAC. res.bin (LTZ3 tipo 2) no es necesario para abrir tipo 1
  (probado con res anulado).
- Prueba en vivo 2026-12-24 emulando la libreria nativa propia
  (Unicorn ARM64, JNIEnv falso): litron365 HTTP 200, 7,726 B ->
  Version 345, 8 servidores, 86 networks, 1,977 hojas, 0 sellados.
  Asset -> Version 317, 8/86. Servidores GERMANY, FRANCE, CANADA,
  UNITED KINGDOM, Spectranet 1/2, Ghana 1/2.
- Decoder Python puro LTZ3 LISTO 2026-12-24 (server_catalog_decoder.py,
  open_ltz3): sobre LTZ3: Base64 [ver|tipo|app_id|flags|reservado|IV|
  AES-256-CBC(gzip JSON)|HMAC-SHA256], subclaves HKDF-Expand desde
  master por app/tipo (etiquetas ltz3/v1, LTZ3-ENC, LTZ3-MAC), luego
  carrier godtech25. Live litron365 HTTP 200: Version 345, 8/86,
  1977 hojas, 0 sellados. Asset 317 8/86 0 sellados; res.bin tipo 2
  tambien abre 0 sellados. Propuesta: CONNECTED con litron365.
  Archivo/texto/nube: sin extension ni esquema propio.
  Falta muestra real LTZ3 de usuario.
