# ANALYSIS — Edoz Injector v1.71 (`net.androidtechvilla.edozinjector`, code 4)

- **App:** Edoz Injector, now renamed **Chizzytribe VPN** (same package),
  by Chrisrepair Technology. versionCode 4, versionName
  "Edoz Injector Reloaded", minSdk 21, targetSdk 35. Play last update
  2025-11-19; 10,000+ installs, 4.25★.
- **APK analizado:** XAPK de APKPure
  (`https://d.apkpure.net/b/XAPK/net.androidtechvilla.edozinjector?version=latest`,
  50,649,647 bytes, SHA-256
  `ce5586efe332b1c0612bff19f17ff4f93fa522d9fbad7f715f1bde815c1fad3e`).
  Base APK `net.androidtechvilla.edozinjector.apk` (22,123,437 B, SHA-256
  `c25e38da5d33c6ef015fed6254a307acd1d8c782879d0848145276ea8f215c44`)
  + `config.arm64_v8a.apk` (all native libs) + config.en/fr/mdpi.
- **Fecha:** 2026-12-07
- **Alcance:** catálogo en vivo + archivos `.zoba`. Sin push, sin
  despliegue desde este trabajo.
- **Veredicto: VERIFIED_LIVE — el catálogo en vivo abre completo
  (Version 1.71, 15 servidores, 30 tweaks, 0 valores sellados). El
  descifrador de archivos `.zoba` está construido y verificado por
  round-trip sintético (3/3), pero es UNVERIFIED contra un archivo
  `.zoba` real exportado por la app (no existe ninguna muestra).**

> Esta es una app NUEVA en el repo, distinta de `EDOZ_Tunnel`
> (`net.androidtechvilla.edoztunnel`, v3.7/code 28) y de
> `EDOZ_Tunnel_Pro` (`net.androidtechvilla.edoztunnelpro`): mismo
> autor, paquete y formato de archivo diferentes. No se toca ninguno
> de los dos.

## 1. Catálogo en vivo — VERIFIED_REAL

- **Observación:** `GET
  https://raw.githubusercontent.com/chrisrepair/Updates/refs/heads/main/Chizzy%20Tribe%20VPN%20V1`
  con Apache DefaultHttpClient, **sin headers personalizados, sin
  User-Agent, sin body**. Respuesta leída como ISO-8859-1. Al aceptar,
  la cadena cruda sustituye la fila id=1 DATA en `system.db`
  (`tcodes_table`); en el primer arranque se guarda el `assets/defconf`
  incluido (Version 1.0: 4 servidores, 9 tweaks).
- **Verificación en vivo 2026-12-07:** Version **1.71**, **15
  servidores**, **30 tweaks** (11 con payload), **0 sellados**. Re-fetch
  el mismo día: misma Version, mismos conteos. `run()` sobre el blob
  en vivo (159,621 caracteres): **0.006 s**.
- **Formato del sobre:** OpenSSL `Salted__` (magic 8 B + salt 8 B),
  **AES-256-CBC, EVP_BytesToKey/MD5 (1 iteración)**, contraseña
  `securedjson` (Apache Commons SSL
  `OpenSSL.decrypt("aes256", "securedjson".toCharArray(),
  Base64.decode(str))`, clase `c4.AbstractC0262h.a`). Verificado con
  el CLI de openssl y con `tools/EdozInjector.py`. Las constantes
  `vpnudp` / `vpnudp1` (doble base64, misma clase) NO son contraseñas:
  son las cadenas HUDP obfs/auth por defecto.
- **Contenido:** tras el único descifrado todo es texto claro, salvo
  dos campos base64 estándar por servidor (`TCPCertificate` /
  `UDPCertificate` = configs OpenVPN en claro, decodificadas a texto
  en el resultado). El JSON tolera comas finales (org.json); el
  fichero en vivo trae una tras el último Server y tras el último
  Tweak — el script las elimina antes de `json.loads`.
- **Servidores:** Germany, United States, United Kingdom, Canada,
  Cloudfront Server 1 - SSH, France, Singapore, Australia,
  Netherlands, South Africa, USA (2nd), Psiphon Server 1/2/3, Random
  Server 1. Solo los servidores 1, 2 y 8-USA llevan V2Ray/VMess/VLess/
  Trojan (los tres comparten los mismos endpoints:
  vmess `chizzyv2ray1.dozapp.xyz:443`, vless y trojan con sus propios
  IDs/contraseñas — ver el informe del lote, no este expediente).
  WSDomain `chizzyws.dozapp.xyz`. Los hosts SSH son IPs públicas o
  `*.dozapp.xyz`.
- **Tweaks (30, todos Country `tcodes`):** Proto Websocket SSH/SSL,
  Proto UDP Hasteria, Fast TCP/UDP, V2ray 1, Vless 1, Trojan 1, All
  Country Free 1/2/3, google FastDNS/TrojanDNS/DNS, cloudflare DNS,
  Psiphon Tunnel, CF 1/2, Proto SSH/SSL/SlowDNS/Trojan, Nigeria MTN
  Unlimited Slow DNS 1, MTN Tiktok Bundle CF, Proto V2ray mpu, Nigeria
  GLO Unlimited Slow DNS 1/2. 11 tweaks tienen Payload no vacío
  (plantillas en claro con placeholders `[crlf]`/`[ws]`/`[host]`, o
  URIs vmess/vless/trojan).
- **Límite conocido:** el catálogo vive en un repo público de GitHub
  (`chrisrepair/Updates`); el autor puede rotar la contraseña o la URL
  en cualquier momento — el script entonces falla con error claro
  (bad padding / no-Salted) en vez de inventar datos.

## 2. Archivos `.zoba` — VERIFIED_SYNTHETIC (round-trip 3/3), UNVERIFIED vs real

- **Formato:** texto base64 de JSON UTF-8 cifrado con **XXTEA, delta
  NO estándar -1704280** (0xFFE5FEA8 como u32; bytecode dex verificado
  con androguard en `LJ3/l;`, métodos m/r), rondas estándar 6 + 52/n,
  clave UTF-8 `"technore_008515"` rellenada/truncada a 16 bytes con
  ceros. Import: texto del fichero → `J3.l.n(text,
  "technore_008515")` → JSON. Export: JSON → `J3.l.s(json,
  "technore_008515")` → bytes guardados como `<nombre>.zoba`.
- **El descifrador acepta además bytes XXTEA crudos** (sin base64),
  mismo fallback que la ruta C0 congelada `decoders/Python/zoba.py`
  (que intenta Base64 y si falla usa bytes crudos). Es necesario
  porque las rutas de fichero supplied no tienen reintento de
  fallback C0; este descifrador debe ser al menos tan capaz como
  `zoba.py` con `.zoba` reales. La ruta C0 `zoba.py` usa el mismo
  KEY y el mismo DELTA — verificación independiente del formato.
- **JSON en claro (lo que construye el export):** campos de tweak
  (Direct, Websocket, Bug, OVPN, Trojan, V2Ray, Vless, WS, DNS,
  DNSAddress, SSL, Payload, CPort, Name, CustomProxy, ProxyHost,
  ProxyPort) + objeto opcional `Server` (Name, Type, SSHHost, SSHPort,
  DropBear, SSLPort, ProxyPort, Username, Password) + ExpireDate,
  HWID, MobileData, BlockRoot, Note. Al importar, la app rechaza el
  fichero cuando HWID está fijado y difiere de la huella del
  dispositivo (MD5 de campos Build), cuando ExpireDate ya pasó, o
  cuando BlockRoot está fijado y el dispositivo tiene root.
- **Verificación:** round-trip cifrar→descifrar 3/3 en configs
  sintéticas, y `--encode` → decode con JSON byte-idéntico en el
  trabajo del lote 32. **Pero ningún `.zoba` real ha sido observado
  jamás**, así que el descifrador es UNVERIFIED. Lo que lo
  confirmaría: cualquier `.zoba` real exportado por la app (o del
  grupo t.me/chizzytribe) — descifrarlo debe dar el JSON de arriba.
- **No hay manejo `.ezi` en esta versión** (cero coincidencias en las
  fuentes decompiladas); `.ezi` aparece solo en listados antiguos de
  la tienda. Sin `.sks`.

## 3. Enlaces de texto — ninguno (hallazgo verificado, no hueco)

- **No existe esquema URI propio** (ni `edoz://` ni `zoba://` ni
  similar). SplashActivity solo responde a ACTION_VIEW para esquemas
  `file`/`content` con ruta `.*.zoba`. Nada que registrar.

## 4. Splits y librerías nativas

- `base.apk`: SIN librerías nativas. `config.arm64_v8a.apk`: TODAS
  las librerías nativas, incluido `libgojni.so` (37 MB, Go/V2Ray),
  `libtechnoreudp.so` (24 MB), `libstartdns.so`, `libovpncli.so`,
  `libdns.so`, `libsshtun2socks.so`, `libtun2socks.so`, `libpdnsd.so`,
  `libmmkv.so`, `libconscrypt_jni.so`, `libtoolChecker.so`. Ninguna
  interviene en el descifrado del catálogo (OpenSSL AES-CBC en Java)
  ni del `.zoba` (XXTEA en Java, `J3.l`).
- Icono: el APK solo trae JPEG (`res/drawable/ic_launcher.jpg`,
  1080×1080, bytes idénticos al `icon.png` del XAPK, que también es
  datos JPEG pese al nombre). Convertido sin pérdida a PNG con PIL
  para el entregable; los bytes fuente no cambian.

## 5. Auditoría HMAC (sección 2.2 de la política)

| Ámbito | Estado | Evidencia |
|---|---|---|
| Archivo/catálogo | NOT_OBSERVED | Integridad por padding PKCS#7 de AES-CBC (el descifrado falla si el blob se altera); no hay HMAC |
| Transporte VPN | No observado | Los protocolos se describen en el catálogo; no se trazó ningún handshake |
| Autenticación de conexión | NOT_OBSERVED | Ningún HMAC autoriza el establecimiento de la conexión; las credenciales son usuario/contraseña del catálogo. No se intentó ningún login en vivo |

La presencia de AES-256-CBC prueba confidencialidad del sobre, no
autenticación de conexión. No se guardan claves de sesión, tokens ni
credenciales reales en este expediente.

Registro `connection_authentication` (MANIFEST.json, política §2.2):
estado **NOT_OBSERVED**. Alcance revisado: descarga/descifrado del
catálogo + descifradores de fichero únicamente. La extracción de un
catálogo no certifica la autenticación de una conexión VPN; la
auditoría HMAC es una comprobación documental separada, no una
prueba ni un adaptador nuevos. Algoritmo, verificador y procedencia:
desconocidos / no observados — no se afirma CONFIRMED ni se inventa
ningún algoritmo. La pregunta de autenticación de conexión queda
**UNCONFIRMED** más allá del alcance revisado; NOT_OBSERVED solo
describe la cobertura revisada, no prueba ausencia universal. Sin
secretos, claves, tokens ni salidas de hooks en este expediente
(política §2.2 + §3).
