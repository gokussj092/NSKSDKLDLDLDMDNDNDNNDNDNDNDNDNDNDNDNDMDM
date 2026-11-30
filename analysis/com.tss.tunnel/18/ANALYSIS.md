# ANALYSIS — TSS TUNNEL TS 1.2090 (`com.tss.tunnel`, code 18)

- **App:** TSS TUNNEL TS 1.2090 (versionCode 18), an ics-openvpn
  fork (`prince.open.vpn.*`) with an HTTP-injector payload layer
  (`prince.open.vpn.service.InjectorService`).
- **APK analizado:** `base.apk` (11,690,512 bytes; SHA-256
  `8acc0d3535a73f98da885fe06ece730ed91011e2b70c05da974ac20a92fea261`)
  + `split_config.arm64_v8a.apk` (774,643 bytes; SHA-256
  `44b096f7ca9cc53ab78bc20fbe6307257f38c2f732efeb747bdcdeaf3380dc81`),
  splits of `TSS_TUNNEL_TS_1_2090.apks` (7.9 MB bundle).
  `base.apk` holds no native libraries; the arm64 split holds
  `lib/arm64-v8a/libovpncli.so` (OpenVPN core) and
  `lib/arm64-v8a/libtoolChecker.so`.
- **Fecha:** 2026-11-30
- **Alcance:** catálogo en vivo + archivo `v2.json` + `.ovpn` +
  esquemas de texto. Sin push, sin despliegue desde este trabajo.
- **Veredicto: COMPLETO. Catálogo en vivo descifrado y verificado
  dos veces, archivo `v2.json` descifrado, `.ovpn` parseado y
  reconstruido, esquemas de texto confirmados inexistentes. Todo
  con campos en claro, nada inventado.**

> El catálogo es un blob Base64 XXTEA (clave `"Princie!"`) servido
> por un endpoint detrás de Cloudflare que exige el User-Agent
> Dalvik de la propia app. Las credenciales compartidas viven solo
> en el `Username`/`Password` de nivel superior; los servidores
> traen esos campos vacíos y el decoder los rellena (auto-fill,
> decisión de Pedro 2026-11-29) sin tocar credenciales ya puestas.

## 1. Catálogo en vivo — VERIFIED_REAL

- **Fuente:** `GET https://habibipro.xyz/api/app?json=3ec1d9e370d9e45a9748`
  (OpenVPNClient.W() → Volley StringRequest, plain GET, sin
  headers, sin cuerpo, sin auth). Volley/HurlStack lo envía por
  `HttpURLConnection`, cuyo User-Agent por defecto es el Dalvik;
  el servidor (Cloudflare) responde 403 a un UA Python desnudo,
  así que el script envía
  `User-Agent: Dalvik/2.1.0 (Linux; U; Android 14)`.
- **Respuesta:** HTTP 200, `application/json`, ~968 KB — un blob
  Base64 de una sola línea. La app quita espacios y saltos de
  línea y descifra (`Z7` case 2 → `AbstractC0127Rb.c`).
- **Capa externa:** XXTEA (delta 2656512433, literal Java
  `-1638454863`), clave `"Princie!"` rellenada con ceros a 16
  bytes. La cadena de la clave está oculta tras el ofuscador de
  strings de la app (`AbstractC0321d5.p(-120484201459765L)`),
  reimplementado en Python y validado contra constantes conocidas
  (`v2.json`, `Free_servers`, `Version`, …).
- **Capa interna:** el `Username` / `Password` de nivel superior
  son `Base64(XXTEA(...))` con la misma clave y descifran a las
  credenciales VPN compartidas (13 caracteres cada una). Todos los
  demás campos son texto plano.
- **Instantánea en vivo 2026-11-30 (verificada dos veces por el
  lote 22): Version 11.138** (`Changelogs: "Welcome!"`),
  **32 servidores free** (princecf 11, princews 10, princehttp 10,
  princeudp 1), Premium/Vip/Private 0, **1712 payloads**
  (princews 1084, princehttp 455, princecf 129, princeudp 44;
  métodos http 1093, ssl 615, direct 4). **0 valores cifrados
  restantes** (`--check-catalog`); round-trip
  `encrypt(decrypt(blob))` byte-idéntico.
- **Re-fetch de integración (mismo día): Version 11.141, 1713
  payloads**, 32 servidores free con el mismo reparto por
  categoría. El catálogo cambia: es el comportamiento propio de
  la app, no un error.
- **Campos de servidor** (todo en claro): `server_name`,
  `server_host` (lista separada por `;`), `server_port`,
  `server_udp_port`, `ssl_port`, `category`, `squid_proxy`,
  `squid_port`, `dns_proxy`, `custom_cert`, `username`,
  `password` (por servidor, vacíos en el catálogo en vivo).
- **Campos de payload** (todo en claro): `port`, `host`,
  `friendly_name`, `sausage` (lista de SNI), `payload`, `query`
  (`normal`, 2× `backquery`), `category`, `message`, `method`,
  `sslws`, `dothost` (siempre vacío). El valor literal `"Pulled"`
  en `host`/`port` (912 / 612 entradas) **no es cifrado**: es el
  placeholder propio de la app ("toma host/puerto del servidor
  elegido al conectar", `ViewOnClickListenerC0433fn`).
- **Auto-fill (decisión de Pedro, 2026-11-29):** como los
  `username`/`password` por servidor vienen vacíos y las
  credenciales compartidas viven solo en el nivel superior,
  `server_catalog_decoder.run()` rellena los vacíos desde
  `Username`/`Password` tras descifrar. Una credencial por
  servidor ya puesta **nunca se sobrescribe**. El `Username`/
  `Password` de nivel superior quedan en el resultado tal como
  los trae el catálogo. Implementado en
  `server_catalog_decoder.autofill_server_credentials()` y cubierto
  por tests sintéticos (relleno, preservación y claves ausentes).
- **Check de versión:** la app compara el `Version` del catálogo
  con el guardado (defecto `"1.0"`) y, si es más nuevo, guarda el
  blob todavía cifrado en su archivo privado `v2.json`.

## 2. Archivo `v2.json` — VERIFIED_REAL (asset incluido)

- El mismo blob cifrado que el catálogo en vivo, guardado por la
  app en su archivo privado `v2.json` (`a.I()` lo lee, o usa el
  asset `v2.json` si no existe). El asset incluido descifra a
  **Version 9.150, 28 servidores, 1361 payloads** (credenciales
  más antiguas que las del catálogo en vivo). `--encrypt` hace
  round-trip byte-idéntico.
- `v2.json` es almacenamiento interno de la app, no un formato
  exportado por el usuario: **no se registra** en
  `file-formats.json` ni en `_C8_FILE_ENGINES`.

## 3. `.ovpn` — VERIFIED_REAL (genérico, no registrado)

- La app importa perfiles OpenVPN estándar (`.ovpn`) y escribe
  uno por servidor de catálogo desde su plantilla asset
  `prince.ovpn`. El script parsea un `.ovpn` estándar
  (directivas + bloques inline `<ca>`) y reconstruye uno desde un
  servidor de catálogo + payload, con sustitución de placeholders
  (`[host]`, `[port]`, `[host_port]`, `[protocol]`, `[method]`,
  `[raw]`, `[real_raw]`, `[cf]`, `[cr]`/`[lf]`/`[crlf]`/`[lfcr]`,
  `[split]`, `[instant_split]` / `[split_instant]`) como hace el
  injector (`InjectorService`, línea 203).
- Verificado con la plantilla `prince.ovpn` incluida y con un
  perfil construido (servidor #0 + payload #0 → 6 líneas `remote`
  + comentario de payload sustituido; parsea de vuelta bien).
- `.ovpn` es un formato genérico y **deliberadamente NO se
  registra** (igual que la nota del manifiesto de Custom).

## 4. Esquemas de texto — VERIFIED_ABSENT

- La app **no define ningún esquema URI propio**: no hay deep
  link en `AndroidManifest.xml` ni manejo de vmess/vless/trojan/ss
  en el código. Su único enlace externo es el canal de Telegram
  `https://t.me/tsstunnel`. Hallazgo verificado, no un hueco:
  nada que registrar.

## 5. Auditoría HMAC (sección 2.2 de la política)

| Ámbito | Estado | Evidencia |
|---|---|---|
| Archivo/catálogo | NOT_OBSERVED | El blob XXTEA no lleva MAC ni firma; la integridad es solo la palabra de longitud de XXTEA. El catálogo en vivo no está firmado |
| Transporte VPN | No observado | Los protocolos se describen en los perfiles; no se trazó ningún handshake |
| Autenticación de conexión | NOT_OBSERVED | Ningún HMAC autoriza el establecimiento de la conexión; las credenciales son usuario/contraseña del catálogo. No se intentó ningún login en vivo |

El catálogo en vivo no está firmado: cualquiera puede servir un
blob distinto con la misma URL. Eso es una propiedad del formato
(la app confía en el endpoint), no un fallo de este expediente.
No se guardan claves de sesión, tokens ni credenciales reales en
este expediente.

## 6. Otros hallazgos

- `link_update` (en recursos): `https://pastebin.com/raw/QWtWa5BM`
  devuelve 404 de Pastebin ("deemed potentially harmful",
  eliminado 2023-01-31). No se usa para el catálogo.
- `libovpncli.so` / `libtoolChecker.so` (split arm64) no se
  desensamblaron: los decoders cubren la capa de catálogo /
  archivo / `.ovpn`, que es 100 % lógica Java, así que no afecta.
