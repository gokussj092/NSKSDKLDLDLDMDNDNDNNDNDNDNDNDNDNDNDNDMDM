# FastCrypt VPN (com.mavenx.fastcrypt) 1.0.7, code 7

Nueva en SP-DECODE (no estaba en CAT 168, 227 apps; misma familia
MavenX que MavenX Shield com.mavenx.eaxeg, paquete distinto).

- Live: GET https://invent.kde.org/-/snippets/3556/raw/master/fastcrypt
  (sin auth). Cuerpo Base64 AES-256-CBC/PKCS7, clave
  SHA-256("Annor$999"), IV cero -> JSON {Version,IsTimer,
  ReleaseNotes,Servers[]}. Campos ServerHost/Username/Password/
  Payload/SNI/ProxyIP/ChaveKey/NameServer/DNS con
  SHA-256(8 espacios), IV cero (util/AESCrypt, util/ConfigUtil,
  adapter/ServerDialog$Server.edit, util/ServerActivity).
- Verificado 2026-12-24: vivo HTTP 200, 68,992 B, Version 1.1.3,
  112 servidores, 1,057 hojas, 508 campos cifrados abiertos,
  0 sellados. Asset assets/config/config.json: 112 servidores,
  0 sellados. TunnelType 0/1/2/3/4/5 presentes, sin 6 (V2Ray Json).
- Archivo: la app importa el mismo cuerpo cifrado (Config.json),
  sin extension propia; decode() abre ese cuerpo. Falta muestra
  real exportada/importada por un usuario.
- Texto/nube: sin esquema propio en manifiesto (solo https/sms de
  librerias); no hay fastcrypt:// ni descarga por codigo.
