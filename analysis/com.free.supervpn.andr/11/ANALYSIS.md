# VPN - 2027 1.1.1 (com.free.supervpn.andr, code 11) - analisis CAT169

Estado: NUEVA, live descifrado COMPLETO, catalogo PARCIAL
HONESTA (config de sesion unica efimera, broker firmado).
Sin push ni deploy. minSdk 32, targetSdk 36, base.apk SHA-256
3620487066feeb8ce6360c86b4949b8b33c890cdbc2fcb069817148a50fa5dfe.

- Live completo: GET firmado boot.fastun.us/v1/config/sz0e,
  HTTP 200, 3.264 B, trailer MD5 OK, JSON Xray 74 hojas,
  3 inbounds, 4 outbounds (2 servidores reales S0/S1),
  6 reglas de routing, 0 sellados.
- Cuerpo guardado previo (3.264 B) abre igual, 74 hojas,
  0 sellados; difiere solo el puerto de S0 -> efimero.
- Archivo/texto/nube propios: no (genericos v2rayNG).
- Decoder: VPN_2027/vpn_2027.py (stdlib, AES-128 puro de
  respaldo; secreto HMAC solo desde env, fail-closed).
- Integracion: supplied-entry.json CONNECTED + partial=true,
  vpn2027Signed=true; requiere broker + secreto en servidor.
  Sin secreto configurado debe quedar deshabilitada, nunca
  presentarse como catalogo completo de servidores.
