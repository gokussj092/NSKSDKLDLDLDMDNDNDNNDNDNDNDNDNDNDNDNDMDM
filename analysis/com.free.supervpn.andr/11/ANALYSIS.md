# VPN - 2027 1.1.1 (com.free.supervpn.andr, code 11) - analisis CAT169

Estado: NO INTEGRADA por orden de Pedro (2026-12-24): solo
entrega una config de sesion efimera, sin lista de servidores.
Analisis/forense unicamente, fuera del catalogo CAT 169.
Sin push ni deploy. minSdk 32, targetSdk 36, base.apk SHA-256
3620487066feeb8ce6360c86b4949b8b33c890cdbc2fcb069817148a50fa5dfe.

- Live completo: GET firmado boot.fastun.us/v1/config/sz0e,
  HTTP 200, 3.264 B, trailer MD5 OK, JSON Xray 74 hojas,
  3 inbounds, 4 outbounds (2 servidores reales S0/S1),
  6 reglas de routing, 0 sellados.
- Cuerpo guardado previo (3.264 B) abre igual, 74 hojas,
  0 sellados; difiere solo el puerto de S0 -> efimero.
- Archivo/texto/nube propios: no (genericos v2rayNG).
- Decoder/broker: retirados de CAT 169 por orden de Pedro;
  no queda integrada en la app ni en el catalogo.
