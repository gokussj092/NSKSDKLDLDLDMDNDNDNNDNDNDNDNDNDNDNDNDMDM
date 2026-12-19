# RH SECURE VPN Rk1 (com.rkbuild.rhsecurevpn, code 1)

- Catalogo vivo completo verificado 2026-12-19: Version 1.30,
  14 servidores / 178 redes / 0 SSL, 394 campos internos XXTEA
  abiertos, resultado 2.421 campos hoja, 0 sellados.
- Descarga: GET al `update_api` por defecto
  (`bd-rh-team.xyz/api/app?json=...`), sin autenticacion ni
  cabeceras propias (JsonManager.ServerUpdate). Sin Play
  Integrity/AppCheck en la app ni en la ruta: Pedro no envia
  catalogo por canal.
- Formato: pares de caracteres de bloque -> Base64 ->
  AES-256-CBC/PKCS7 IV cero (utils/Utils.Parser + BAES), clave
  primaria con reserva, JSON en claro y legado Util.Parser
  aceptados. Escaneo generico recursivo XXTEA de campos internos
  (con re-cifrado de control); resultado sin APIs de
  descarga/login, credenciales del panel ni anuncios.
- Archivo: importacion offline `.rj`/`.js` con el mismo sobre;
  sufijos genericos/compartidos, sin formato nuevo. Texto: sin
  prefijo propio. Nube: no hay nube de configuraciones.
- Seed incluido (`res/raw/servers.js`): Version 1.0, 4/80/0,
  174 abiertos, 0 sellados.
- Falta archivo RH real (Pedro lo enviara); verificado con seed,
  cuerpo vivo como archivo y round-trips sinteticos 9/9.
