# Nitro Vpn (com.nntrio.vpn) 7.0.0, code 7

Nueva en SP-DECODE (no estaba en CAT 168, 227 apps; familia
godtech/skyproject, mismo esquema que Litron, paquete distinto).

- Live: GET https://raw.githubusercontent.com/godtechprime/nntrio/refs/heads/main/config
  (sin auth, ConfigUpdate). Cuerpo Base64 AES-256-CBC/PKCS7,
  clave SHA-256("godtech25"), IV cero -> JSON
  {Version,IsTimer,ReleaseNotes,Servers[]}. Campos
  ServerHost/Username/Password/Payload/SNI/ProxyIP/ChaveKey/
  NameServer/DNS con SHA-256(8 espacios), IV cero
  (util/AESCrypt, util/ConfigUtil, util/ServerActivity).
- Verificado 2026-12-24: vivo HTTP 200, 3.544 B, Version 1.3.1,
  6 servidores (todos TunnelType 0), 57 hojas, 24 campos
  cifrados abiertos, 0 sellados. Asset assets/config/config.json:
  Version 1.1.2, 1 servidor (TunnelType 5), 10 hojas, 3/3 abiertos.
- Archivo: la app importa el mismo cuerpo cifrado (requestCode
  550 -> Config.json), sin extension propia; decode() abre ese
  cuerpo. Falta muestra real importada por un usuario.
- Texto/nube: sin esquema propio en manifiesto (solo https/sms/tel
  de librerias); no hay nitro:// ni descarga por codigo.
