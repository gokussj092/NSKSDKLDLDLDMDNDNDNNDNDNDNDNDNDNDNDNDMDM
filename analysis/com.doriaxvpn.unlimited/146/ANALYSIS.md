# HTTP Conexión 1.4.6/code146 — CAT 169 misma tanda (sin desplegar)

Repetición de la tarjeta `http-conexion` (1.2.9/code129, catálogo 107,
244 servidores). Conteos sin cambio: 232 apps/tarjetas, 359 formatos,
158 supplied, 162 textos; `CATALOG_VERSION` sigue 169.

## Qué cambió

- El catálogo live ya no es el glyph/CBC legado (`/new` +
  `gretta_pass`): es un único archivo firmado/sellado
  `catalog_v3.hxc3` en raw.githubusercontent.com/soportecrisdev/Gen
  (mirror jsDelivr), idéntico byte a byte al `assets/base_v3.hxc3`
  del APK. Firebase Remote Config se sigue resolviendo y hoy
  `ockla_url` apunta a ese mismo HXC3, así que la ruta antigua, sin
  este cambio, descargaba el HXC3 y el decoder legado lo rechazaba.
- HXC3: cabecera `HXC3` + u16 v3 + u32 versión de catálogo, salt 32,
  nonce 12, AES-256-GCM (AAD = 54 B de cabecera), firma Ed25519 final
  sobre todo lo anterior. Clave: PBKDF2-HMAC-SHA256 120.000 desde la
  contraseña maestra nativa + HKDF-SHA256 (salt del archivo, info
  `HXC3|v3|<versión>|<binding>|<cert esperado>`). Plano: gzip JSON
  `{Version, ReleaseNotes, Servers[]}` y, dentro, la misma capa GCM/
  ROT34 por campo del legado.
- El material nativo (`CrisSecNative`/`libcrissec.so`, 8 KB) se
  recuperó estáticamente: chunks en `.rodata` con XOR condicional
  0/1 según coincida el SHA-256 del certificado de firma y no haya
  `TracerPid` (anti-debug); si no coincide, el material sale alterado
  en el bit bajo. Sin root, sin captura en vivo, sin bypass de Play
  Integrity. Los valores viven solo en el env protegido
  `SPDECODE_HTTP_CONEXION_HXC3_SECRET` / ZIP privado, nunca en
  git/chat/reporte. Sin ese env la tarjeta queda deshabilitada
  (fail-closed, patrón Singapore Plus).
- Broker: resuelve Firebase como antes; si Firebase no responde usa
  la URL HXC3 por defecto de la app. HXC3 se abre en Node y al worker
  va solo el JSON exterior abierto (bundle v2); el glyph legado
  seguiría yendo con `gretta_pass` (bundle v1). El decoder Python
  abre los campos GCM y también acepta HXC3 binario/`HXC3B64:` con
  el env presente.
- Icono sin cambio: el `ic_launcher.png` del APK es idéntico al de
  la tarjeta (449.874 B, 618×613).

## Rutas

- Archivo: sin ruta de usuario (sin import/export propio). HXC3 es
  el contenedor interno del catálogo, no un formato registrado.
- Texto: sin esquema/deep-link de usuario; `HXC3B64:` es
  almacenamiento interno, no un texto registrado.
- Nube por ID: no hay endpoint de config por ID/UUID/link. Lo cloud
  es catálogo global + archivo `Security` + Firebase Remote
  Config/FCM + validación VIP contra la VPS elegida.
- Live: GET público sin cuenta, HTTP 200, 212.374 B, catálogo
  **v157, 308 servidores, 14.178 hojas** (5.271 no vacías tras abrir
  campos), **3.223 campos GCM abiertos + 2 `ServerIP` en claro**
  (filas AmneziaWG/Slipstream), **0 sellados**. 8 servidores marcados
  premium y 289 free, pero sus datos vienen dentro del catálogo y se
  entregan completos; no se quita ningún campo del resultado.
  Protocolos presentes en los datos: SSH/SSL/payload, UDP/Hysteria/
  ZIVPN, SlowDNS, BHTTP/XHTTP, HCR, AmneziaWG, Slipstream, TCP
  directo, FastDNS, entre otros (16 motores en la app).

## Forense — DUDOSA

Firmado Ghost Developer (@GhostDeve) / SP-DECODE. Nadie paga por este
análisis, no se recomienda otra app; el usuario elige.

- Permisos innecesarios para una VPN: `READ_PHONE_NUMBERS`,
  `READ_PHONE_STATE`, `READ_EXTERNAL_STORAGE`, además de AD_ID y
  Topics de AdServices. Una VPN no necesita tu número de teléfono ni
  leer tu almacenamiento.
- Rastreo/publicidad: Firebase (Analytics, Crashlytics, FCM, Remote
  Config) y AdMob con ID publicitario y Topics, pese a la promesa de
  cero registro. La app puede saber instalación, uso y fallos, y la
  publicidad puede perfilarte.
- Red: `usesCleartextTraffic=true` (tráfico HTTP sin cifrar
  permitido) y validación VIP/usuario contra VPS por HTTP plano en
  parte del flujo; tu IP real y el servidor elegido son visibles
  para el operador, como en cualquier VPN, pero aquí además hay
  canales sin TLS.
- Superficie exportada: `MainReceiver` exportado sin permiso con
  acciones de parar/reiniciar el servicio, volcado de diagnóstico y
  añadir tiempo; otra app podría invocarlas.
- Opacidad: licencia PairIP, motores nativos cerrados
  (`libcrisprotect.so`, `libcrissec.so`) y catálogo sellado; no se
  puede auditar todo lo que hacen los motores. Sin malware evidente
  en el análisis estático.
- Datos que salen: identificadores de instalación Firebase/FCM,
  eventos de uso y fallos, ID publicitario, token de dispositivo VIP
  y consultas de IP pública/DoH. El catálogo de servidores va
  firmado y cifrado en tránsito (HTTPS) y en reposo (HXC3).

Veredicto: **dudosa**. Funciona como VPN y el catálogo va bien
protegido, pero pide permisos que no necesita, rastrea con
Firebase/AdMob contra su promesa y expone un receptor de control sin
permiso. Si la usas, deniega teléfono/almacenamiento y asume que el
operador ve tu IP y tu uso.

## Pendiente

- Muestras faltantes: ninguna para la ruta live (verificada real).
  No hay muestra de archivo/texto porque la app no ofrece esa ruta.
- Para desplegar CAT 169: instalar
  `SPDECODE_HTTP_CONEXION_HXC3_SECRET` en el env protegido del VPS
  (ZIP privado) y desplegar server+bot con el sí de Pedro. Sin el
  env, la tarjeta queda deshabilitada a propósito.
