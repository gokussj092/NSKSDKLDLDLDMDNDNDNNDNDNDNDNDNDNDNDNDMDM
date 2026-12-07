# ANALYSIS — FNF VPN Pro v2.0 (`noob.fnfvpn.pro`, code 2)

- **App:** FNF PRO VPN, package `noob.fnfvpn.pro`, versionName 2.0,
  versionCode 2 (APK manifest; the "Build version 1" shown in the
  app is an internal counter, not the versionCode). minSdk 24,
  targetSdk 36. Play last update 2026-12-05.
- **APK analizado:** `FNF_PRO_VPN_2.0.apks` (49,309,858 B), aportado
  por Pedro (Drive AppProjects 2026-12-07 ~00:53) tras un primer
  intento bloqueado (todos los espejos devolvían 403/404). 4 splits:
  base.apk (23,351,446 B) + split_config.arm64_v8a.apk
  (32,912,903 B, las 16 .so) + config.es + config.xhdpi.
- **Fecha:** 2026-12-07
- **Alcance:** catálogo en vivo + archivos `.fnf` + enlaces de texto
  (vmess/vless/trojan/ss). Sin push, sin despliegue desde este
  trabajo.
- **Veredicto: VERIFIED_LIVE — el catálogo en vivo abre completo
  (Version 1.1.57, 23 servidores, 118 tweaks, 0 valores sellados).
  El descifrador de archivos `.fnf` está construido y verificado
  por round-trip sintético (2/2), pero es UNVERIFIED contra un
  archivo `.fnf` real exportado por la app (no existe ninguna
  muestra). Estado del expediente: PARTIAL por esa razón.**

> Esta es una app NUEVA en el repo. No existe ningún dossier previo
> de `fnfvpn` ni de `noob.fnfvpn.pro`.

## 1. Catálogo en vivo — VERIFIED_REAL

- **Observación:** `GET
  https://juanscript.codes/api/json/iAna6qqv8bJaoeyZHSGPu5DzX1oaWhvFHSMzujkhUsFxaKebnGYzEf0uCcxpAP4T`
  (RunnableC3064n1 case 16 → C4087uy.a), plano, sin headers
  personalizados ni User-Agent propio, timeouts 8 s. Respuesta 200,
  161,188 B, `application/json`, un solo string base64 (el catálogo
  cifrado). Descargado 3 veces el 2026-12-07: las 3 copias
  **idénticas** byte a byte.
- **OJO:** el servidor devuelve **403 al User-Agent
  `Python-urllib`**; con el UA por defecto de HttpURLConnection
  (Dalvik/...) responde 200. El cliente `tools/FNFVPNPro.py` envía
  el UA Dalvik y reintenta 3 veces; si el proxy trunca la respuesta
  chunked (visto en esta VM), usa curl como fallback.
- **Verificación en vivo 2026-12-07:** Version **1.1.57**,
  **23 servidores** (13 libres + 10 con "VIP" en el nombre,
  NoobLevel 0 en todos), **118 tweaks**, **0 sellados**.
- **Cripto — NoobCrypt** (`com.noobdev.vpn.utils.preference.NoobCrypt`,
  todo nativo en `libovpn3.so`, 8.5 MB; JNI_OnLoad registra 10
  métodos; `b(String, int, boolean)` (0x47b0a4) = descifrar,
  `a(byte[], int, boolean)` (0x47aeb8) = cifrar; núcleo 0x47a4b8
  usa OpenSSL):

  | Modo | Cifra | Envoltorio base64 |
  |---|---|---|
  | 0 | AES-256-GCM | IV data[0:12], ct data[12:-16], tag data[-16:] |
  | 1 | AES-256-CBC/PKCS7 | IV data[0:16], ct data[16:] |
  | 3 | ChaCha20-Poly1305 | igual que modo 0 |
  | 4 | ChaCha20 (raw) | IV data[0:16] (contador LE + nonce 12 B) |
  | 5 | AES-256-XTS (+CTS) | IV data[0:16] (tweak), ct data[16:] |

  Claves fijas plegadas de .rodata (base 0x21d460/0x21d690 XOR
  máscaras 0x1c2xxx; la de modo 5 además rotada 6 bits por byte).
  **Verificadas byte a byte contra el oráculo nativo** (emulador
  Unicorn de libovpn3.so, `dexwork/emu_noob.py` en el trabajo del
  lote 33): descifrado modo 5 del blob en vivo idéntico
  (120,874 B), descifrado modo 0/1 idéntico, y cifrado/descifrado
  modo 0/1 round-trip en ambos sentidos. La reimplementación pura
  en Python (`tools/FNFVPNPro.py`, `noob_decrypt`) reproduce al
  emulador byte a byte (`--parse`).
- **Uso en la app:** blob completo en **modo 5**; campos de
  servidor y Version/URLs/ad IDs en **modo 0**; campos de tweak
  (Name/Info/Sni/Payload/…) en **modo 1**. Modos 3 y 4 existen en
  el nativo pero ningún campo del catálogo los usa.
- **Contenido:** 23 servidores (GLOBAL SERVER IP-01..03, DNSTT
  SERVER ip-01/02, GLOBAL SSH SERVER 01/02, GLOBAL UDP MODE 01/02,
  Dynamic Server V1–V3, CLOUDFRONT SERVER, VIP CLOUD GCP/GVP
  01–10). Protocolos (campo Protocol): 4 → 13, 0 → 4, 2 → 2,
  1 → 2, 3 → 2. AutoLogin true en 10; isKeyAuth false en 23;
  useCustomOvpnCert true en 4 (con certificado OpenVPN embebido,
  CA "JuanScript"). 118 tweaks (modos: 3 → 59, 8 → 35, 2 → 16,
  7 → 3, 6 → 3, 5 → 2; UseSSHServer true 47, UseOVPNServer true
  77, useV2rayConfig false en 118, CustomProxy false en 118; con
  Payload 18, con Sni 62, con v2Sni 35, con ProxyHost 18, con
  v2rayjson 0). Top-level: `Version "1.1.57"`, `unlimited true`,
  `showAds true`, `show_release false`, `isforce false`,
  `testMode false`, `useunity false`, `defTime 30`, `addTime 120`,
  `bonus 120`, `versioncode 0`, `DefUpdateURL "mamk"`,
  `updater "https://pastebin.com/raw/XrVPE3mj"`, ad IDs AdMob.
- **Límite conocido:** el catálogo vive en `juanscript.codes`; el
  autor puede rotar la clave o la URL — el script entonces falla
  con error claro (blob vacío / no-JSON) en vez de inventar datos.
- **Update-check (NO es el catálogo):**
  `https://jezvpn.xyz/api/app?json=d154dff4627f2474cf87` devuelve
  `update_version: 1.31` con entradas solo para `com.jpro.vpn`
  (code 16) y `noob.segou.vpn` (code 15) — **sin entrada para
  `noob.fnfvpn.pro`**, así que no aporta servidores. Telemetría:
  `https://noobdevapi.xtodev.xyz/api/connections`. Firebase:
  proyecto `fnf-pro-vpn`. **No se reproduce aquí** la
  google_api_key de Firebase ni el token del bot de Telegram
  encontrados en el decompilado.

## 2. Revisión de valores sin cifrar (método BeeVPN, lote 28)

Sobre una copia fresca del endpoint (descargada de nuevo
2026-12-07, idéntica a la primera), descifrado completo y revisión
de cada valor largo o con pinta de codificado:

- Total de strings no vacíos: **905**.
- Descifradas: **669** (modo 0: 270, modo 1: 399, modo 3: 0).
- Quedan como están: **236**, TODAS plaintext-por-diseño:
  - **118 × `TweakId`**: hex de 32 (IDs opacos estilo MD5).
  - **118 × `Flag`**: literal `NOOB_DEV`.
  - Otras: **0**.
- **Sellados: 0.** No hay ningún valor cifrado sin abrir.

## 3. Archivos `.fnf` — VERIFIED_SYNTHETIC (round-trip 2/2), UNVERIFIED vs real

- **Formato:** `<base64 de texto cifrado en modo 1>`. Al descifrar
  en modo 1 el texto es `FNF PRO VPN` + un objeto JSON (L() exige
  el prefijo con el nombre de la app, lo quita y parsea el JSON;
  K(JSONObject) lo aplica como perfil: chequeos de
  expiración/root/instalador y luego guarda los ajustes; un string
  JSON anidado se parsea con AbstractC0555Kn.k). Import:
  ACTION_VIEW, schemes content/file, `.*\.fnf`; export escribe
  `j().getBytes()`.
- Algunos valores string del JSON van además cifrados en modo 0,
  así que el decodificador prueba modo 0 y luego modo 1 en cada
  valor y deja el original si no abre.
- **Decodificador:** `tools/FNFVPNPro_archivos.py` (decode/encode +
  selftest). **UNVERIFIED contra un .fnf real**: no existe muestra
  exportada. Confirmación necesaria: cualquier .fnf real exportado
  por la app; debe descifrar a `FNF PRO VPN` + JSON. El par
  cifrar/descifrar está verificado por round-trip 2/2 con perfiles
  sintéticos del catálogo en vivo y contra el oráculo nativo.
- **Sanitización en este expediente:** el `_selftest` del script
  del lote 33 construía su perfil sintético con valores reales del
  catálogo en vivo (host/usuario/contraseña de un servidor). Esos
  valores se sustituyeron aquí por valores ficticios
  (`test.invalid`, usuario/contraseña sintéticos) según la política
  §3 — ninguna credencial real en Git. La lógica de round-trip no
  cambia. El decodificador integrado
  (`decoders/Python/apps/FNF_VPN_Pro/FNFVPNPro_archivos.py`) debe
  llevar la misma sanitización para que ambas copias sigan siendo
  byte-idénticas (ver nota al coordinador en RESULTS.md).

## 4. Enlaces de texto — VERIFIED_SYNTHETIC

- **Esquemas:** **vmess://, vless://, trojan://, ss://** — el fork
  v2rayNG los parsea al importar (pegar o QR; clases
  V2rayNShareItem/VmessQRCode, EnumC3433pt, AbstractC2523iv0,
  L6/L7). **Sin intent-filter en el manifiesto**: el SO no enruta
  esos links a la app. Decodificador: `tools/FNFVPNPro_texto.py`
  (formatos estándar, sin cripto). Probado con links de ejemplo
  vless/ss en el lote 33.
- La app también genera links vless (`...#Noob_XHTTP`,
  `...#Noob_V2ray`) al construir perfiles v2ray.

## 5. Splits y librerías nativas

- `base.apk`: SIN librerías nativas. `split_config.arm64_v8a.apk`:
  TODAS las librerías nativas (16): libconscrypt_jni,
  libdatastore_shared_counter, libdns, libgojni (35.7 MB, núcleo
  v2ray), libhev-socks5-tunnel, libmmkv, libnoobudp (24.7 MB),
  libnoobzicore (13.3 MB), **libovpn3.so (8.5 MB — lleva NoobCrypt
  JNI)**, libpdnsd, libtoolChecker, libtun2socks, libtun2socksv,
  libwg-go, libwg-quick, libwg.
- Solo libovpn3.so interviene en el descifrado (NoobCrypt); el
  resto es transporte v2ray/OpenVPN/WireGuard.
- Icono: `mipmap-xxxhdpi/ic_launcher.png` extraído del APK,
  **192×192 RGBA, 39,939 B**, SHA-256
  `a0274ae3a8cb59ea5dce0abb1846355b30f1de2c4289725b5efa308278ce31b2`.
  Sustituye al placeholder de APKPure (512×512).

## 6. Auditoría HMAC (sección 2.2 de la política)

| Ámbito | Estado | Evidencia |
|---|---|---|
| Archivo/catálogo | NOT_OBSERVED | Integridad por tags AES-256-GCM (AEAD, modo 0) y padding PKCS#7 (modo 1); el sobre XTS (modo 5) no lleva tag. No hay HMAC |
| Transporte VPN | No observado | Los protocolos se describen en el catálogo; no se trazó ningún handshake |
| Autenticación de conexión | NOT_OBSERVED | Ningún HMAC autoriza el establecimiento de la conexión; las credenciales son usuario/contraseña del catálogo. No se intentó ningún login en vivo |

La presencia de AES-256-GCM/XTS prueba confidencialidad del sobre
e integridad de los campos modo 0, no autenticación de conexión.
No se guardan claves de sesión, tokens ni credenciales reales en
este expediente.

Registro `connection_authentication` (MANIFEST.json, política §2.2):
estado **NOT_OBSERVED**. Alcance revisado: descarga/descifrado del
catálogo + descifradores de fichero y texto únicamente. La
extracción de un catálogo no certifica la autenticación de una
conexión VPN; la auditoría HMAC es una comprobación documental
separada, no una prueba ni un adaptador nuevos. Algoritmo,
verificador y procedencia: desconocidos / no observados — no se
afirma CONFIRMED ni se inventa ningún algoritmo. La pregunta de
autenticación de conexión queda **UNCONFIRMED** más allá del
alcance revisado; NOT_OBSERVED solo describe la cobertura
revisada, no prueba ausencia universal. Sin secretos, claves,
tokens ni salidas de hooks en este expediente (política §2.2 + §3).
