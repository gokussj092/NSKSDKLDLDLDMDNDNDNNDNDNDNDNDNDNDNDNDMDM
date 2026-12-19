# Fx Tunnel 4.8 — revalidación 2026-12-18

APKS recibido: `Fx_Tunnel_4.8_27_ujom.apks` (39.701.734 B,
SHA-256 `9be3f1acfe5bdaf3cb7a82b5e2d0a8b82ef25923131dd17adb8e42e9d68ab0c6`).
Los 4 splits son byte-idénticos a los del APKS analizado el
2026-11-17 (`Fx_Tunnel_4.8_3_5n8f.apks`): base.apk SHA-256
`e8873104e07e32d576373b36ebcbd884f53969c529e2ce84121bd2636ebed786`,
arm64 `884ad2b0…`, es `b7bc066f…`, xhdpi `e8a656b3…`. Solo difieren
las marcas de tiempo del zip. Es la misma build 4.8/code 39
(`com.fx.tunnel`) ya integrada: supplied `fx-tunnel` FILE_ONLY,
`.fxt` en engine, icono y decoder en el repo (head CAT 148
`34abfa8a`). Sin rotación de claves ni de método.

## bundled.json: discrepancia encontrada (NO tocado)

El decoder del repo (fix CAT 107, SHA-256 `6d093e20…`) regenera el
catálogo incluido desde este base.apk con Username/Password =
`tanginaka`/`tanginaka`. El `bundled.json` que está en el repo
(SHA-256 `f8c3a909…`, 631.119 B) todavía trae esos dos campos
sellados como blob XXTEA (`zsqaS2Xni5AiP3Z/iFsBMg==`): es la única
diferencia contra la regeneración (2 campos de 15.148 hojas).
El mecanismo para servir bundled.json sigue siendo decisión
abierta de Pedro (2026-11-17: servir el JSON ya descifrado
directo; addendum 2026-12-06 lo deja abierto). Esta revalidación
NO modifica bundled.json ni el registro: si Pedro decide servirlo,
hay que regenerarlo antes con el decoder actual o servirá las
credenciales compartidas selladas.

## Rutas

- Archivo `.fxt`: ya registrado (engine C8), sintético 5/5 +
  asset `server.psi` (22 entradas) verificados en 2026-11-17;
  self-test re-ejecutado 2026-12-18 OK. Falta muestra `.fxt` real.
- Texto: sin esquema propio (textPrefixes []), nada que registrar.
- Nube: sin share por código/cuenta/créditos en 4.8; nada que conectar.
- Catálogo: incluido v10288 completo (29 libres, 1.353 payloads,
  15.148 hojas, 0 sellados tras el fix). En vivo: URL del updater
  no recuperable del APK estático (UI LIAPP, OpenVPNClient ausente
  de los DEX); supplied FILE_ONLY, sin tarjeta viva. No es puerta
  Play Integrity: es URL no recuperada. Si en el teléfono la app
  actualiza servidores, Pedro puede enviar el catálogo descargado
  por el canal; también serviría capturar la URL del updater.

HMAC: sin HMAC de archivo/catálogo/transporte/conexión observado
(XXTEA/XOR de formato, sin MAC), igual que el expediente 39.
