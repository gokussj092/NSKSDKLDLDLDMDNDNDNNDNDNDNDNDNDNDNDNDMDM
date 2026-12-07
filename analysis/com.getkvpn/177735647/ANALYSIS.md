# ANALYSIS — GTK VPN 1.0.1708 (`com.getkvpn`, code 177735647)

- **App:** GTK VPN 1.0.1708 (versionCode 177735647), suggested by
  Chinito Sipak. XAPK `GTK_VPN_1.0.1708_APKPure.xapk` (47,086,346
  bytes; SHA-256
  `110ec15a623e2bc7f3cbd3d76f77cec20ceebeb5cd9a8d95b327c4822d69691d`).
  Multi-protocol VPN for Latin America on Go cores (sing-box, Xray,
  Hysteria, SlowDNS, UDP, tun2socks).
- **Fecha:** 2026-12-03 (dossier), 2026-12-06 (integración, CAT 107).
- **Alcance:** catálogo en vivo + esquemas de texto + archivos.
  Sin push, sin despliegue desde este trabajo.
- **Veredicto: COMPLETO. Catálogo en vivo verificado dos veces
  (80 servidores, 50 free + 30 premium), todos los campos en
  claro, nada inventado.**

> El feed es JSON plano: `GET https://gtkpro.xyz/api/servers` con
> header `X-App-Version: 1.0.1708`, sin cuenta, sin registro, sin
> token. La URL base (`https://gtkpro.xyz`) viene de un Gist cuyo
> `apiUrl` está ofuscado con XOR y la clave literal `GTKPRO2026`;
> el broker usa la URL fija resuelta, nunca el Gist.

## 1. Catálogo en vivo — VERIFIED_REAL

- **Fuente:** `GET https://gtkpro.xyz/api/servers` (header
  `X-App-Version: 1.0.1708`) → `{"ok": true, "count": 80,
  "servers": [...]}`. **80 servidores: 50 free, 30 premium.**
  Dos fetches separados byte-idénticos (2026-12-03).
- **Protocolos:** V2Ray 18, SSL/TLS 17, BHTTP 16, TCP 12, SlowDNS 8,
  HTTP 7, UDP 1, VayDNS 1.
- **Campos:** todos en claro. Los payloads son plantillas HTTP
  legibles (`[crlf]`, `[rotate=...]`, `[host]`, `[random=...]`); los
  18 `v2rayUuid` parsean como JSON de Xray; user/pass son
  credenciales compartidas en claro; `slowdnsKey` es una sola clave
  64-hex compartida.
- **Sin campo de versión** en la API; la fecha del fetch
  (2026-12-03) es el marcador de versión.
- **`/api/servers/{id}/connect` NO se usa:** está protegido por
  Play Integrity (403 `integrity_required` en vivo) y NO hace
  falta: la lista plana ya trae todos los campos.

## 2. Ruta GTKX (verificada, NO usada por el broker)

Con `X-Kx-Pub` / `X-Kx-Nonce` (EC P-256 efímero) + `X-Lazy-Creds:
1`, el servidor responde un sobre `GTKX` (ECDH + HKDF-SHA256
`GTK/servers/v2` + AES-256-GCM). Verificado en vivo: devuelve solo
la lista lazy (id, name, description, category, proto, host, port,
minPlan, sponsor, order) — sin credenciales ni payloads.
`GTK_VPN.py --kx` lo reproduce. El broker usa la lista plana, que
es completa.

## 3. Archivos — VERIFIED_ABSENT (sin formato propietario)

La app importa `.ovpn` planos estándar (pegar un `.ovpn` de un
proveedor; validación: línea `remote` + certificado CA requerido,
`auth-user-pass` detectado) y no exporta nada. Sin entrada en
`_C8_FILE_ENGINES` ni en `file-formats.json`. Sin `.sks`.

## 4. Texto — VERIFIED_ABSENT

Sin esquemas URI de texto (hallazgo verificado, no hueco): sin deep
link propio en AndroidManifest.xml, sin manejo de
vmess/vless/trojan/ss en el código. Nada que registrar.

## 5. HMAC / autenticación de conexión

- **Transporte:** el feed es JSON plano por HTTPS, sin MAC ni
  firma observada en la respuesta. No se observó HMAC que
  autentique una conexión VPN.
- **Conexión:** no se intentó ningún login ni conexión VPN en
  vivo; el alcance cubre solo el catálogo. El endpoint
  `/connect` está protegido por Play Integrity (403 en vivo) y no
  se intentó eludirlo.
- **Integridad del material:** el catálogo en vivo se reprodujo
  byte-idéntico en dos fetches (2026-12-03).
- **Nota:** la mera presencia de HTTPS no demuestra autenticación
  de conexión. Estado cubre solo el material revisado.
