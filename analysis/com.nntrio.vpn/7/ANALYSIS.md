# Nitro Vpn 7.0.0 (com.nntrio.vpn, code 7) - analisis CAT169

Estado: NUEVA COMPLETA (live + asset + archivo mismo cuerpo).
Sin push ni deploy. minSdk 23, targetSdk 37, base.apk SHA-256
3295a7a9fd2848bfcd9d3d82b55e48c48950fbb6c3ac9c5432b1b026b8f9f47b.

- Live completo: GET godtechprime/nntrio config, HTTP 200,
  3.544 B, Version 1.3.1, 6 servidores, 57 hojas,
  24 campos cifrados abiertos, 0 sellados.
- Asset: Version 1.1.2, 1 servidor, 10 hojas, 3/3 abiertos.
- Archivo: mismo cuerpo (import requestCode 550), sin extension;
  falta muestra real. Texto/nube: no.
- Decoder: Nitro_VPN/nitro_vpn.py (stdlib, AES-256 puro de
  respaldo). Integracion: supplied-entry.json CONNECTED.
