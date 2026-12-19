# AC TUNNEL VPN 1.5 / código 15 (`com.boss.actunnelvpn`) — parcial honesto

- Archivo: `.actun` (intent `.*\.actun` en manifiesto), decoder existente,
  sintético verificado, falta muestra real exportada de 1.5.
- Texto: `actunnelvpn://`, mismo decoder, falta enlace real de 1.5.
- Nube: `acvpn://` puntero offline; no contiene el perfil, no conectada.
- Catálogo semilla del APK (`res/aa/e.js`, 1,516 bytes): decodifica completo
  con el codec de 1.4 — Version 1.0, 1 servidor / 1 red, 35/35 campos hoja,
  0 sellados. Icono `res/o/cp.png` idéntico al de 1.4 (SHA `daa28153…`).
- Catálogo vivo conocido: HTTP 404 verificado 2026-12-18.
- ZIP de datos recibido (`com.mxdev.tunnel_0_c5uv.zip`): es de OTRA app
  (`com.mxdev.tunnel`, Mx-Build36 / código 36), primer arranque 17:40,
  sin catálogo ni preferencias de app (solo anuncios/Firebase/WebView).
  No sirve como catálogo descargado de AC TUNNEL.
- Pendiente: datos de `com.boss.actunnelvpn` tras abrir la app y actualizar
  servidores, o archivo de actualización `.js`/`.rj`, para el catálogo real
  del canal. Sin tarjeta supplied nueva ni cambio de conteos; overlay de
  staging solo actualiza manifest/test a 1.5. No push, no CAT.
