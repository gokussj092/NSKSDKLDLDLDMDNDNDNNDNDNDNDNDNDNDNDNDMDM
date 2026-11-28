# ANALYSIS — Custom 1.4 (`xyz.arjienx.custom`, code 455)

- **App:** Custom 1.4 (versionCode 455), by Arjienx
- **APK analizado:** `Custom-v1.4_455__6_ybds.apk` (52,469,815 bytes;
  SHA-256 `97775e2963306a6fae382a2913408e384e1b96fa710bf5da43b169d32e668105`)
- **Muestra real:** `__OVPN_STS_NoLoad_0_q450.cst` (1,473 bytes;
  SHA-256 `eea88e26246b9c8349387b66b6238af617c7469de847a2b345765c7ed0011e32`)
- **Fecha:** 2026-11-28
- **Alcance:** catálogo en vivo + archivos `.cst` + enlaces propios.
  Sin push, sin despliegue desde este trabajo.
- **Veredicto: COMPLETO. Catálogo en vivo descifrado, formato
  `.cst` descifrado y verificado con la muestra real, esquemas de
  texto documentados. Todo con campos en claro, nada inventado.**

> El catálogo es un archivo de texto plano en jsDelivr (no una API
> JSON) y el `.cst` usa una clave maestra **estática y embebida**:
> cualquier `.cst` se descifra sin la app y sin contraseña. Los
> enlaces propios son JSON ofuscado (Base64url + XOR con el dígito
> de nivel + DEFLATE crudo).

## 1. Catálogo en vivo — VERIFIED_REAL

- **Fuente:** `GET https://cdn.jsdelivr.net/gh/arjienx/imports@main/custom`
  con `User-Agent: Mozilla/5.0` (encontrado en el APK; es el repo
  GitHub `arjienx/imports`, rama main, carpeta `custom`, servido
  por jsDelivr — la opción "Arjienx Imports" del diálogo de
  importación online). Sin auth, sin cuerpo, timeouts 10 s,
  redirects manuales (máx. 6), solo HTTPS, cuerpo truncado a 1 MiB.
  La app también acepta cualquier URL que escriba el usuario
  (Pastebin → `pastebin.com/raw/…`).
- **Instantánea en vivo 2026-11-28 (HTTP 200, 1,639 B): 7 enlaces
  `arjienx://z<nivel>…`, los 7 descifrados.** No hay marcador de
  versión ni lista de servidores: el archivo es texto plano con
  plantillas de backend + perfiles reales, y cambia cuando cambia
  el repo.
- **Conteos:** 7 perfiles — **1 perfil real** ([JP] TNT No Load,
  host `api.mypocketdoctor.com`, `DIRECT_PAYLOAD`) + **6 plantillas
  de backend** (custom/dnstt/slipstream × gtm/pisowifi). **2
  "redes"/resolvers:** `gtm` (= DNS Google IPv6
  `2001:4860:4860::8888`, única correspondencia embebida) y
  `pisowifi` (lo resuelve el backend, sin correspondencia embebida).
  **0 servidores con usuario/clave en el catálogo** — por eso el
  JSON del resultado es a la vez la copia completa y la redactada:
  el catálogo no contiene credenciales.
- **Sin cifrado de transporte:** Base64url + XOR con el dígito de
  nivel + DEFLATE crudo (o/wb0.java `s()`).
- Otros endpoints (no son catálogo): anuncios SSE
  `GET https://x.kyunrious.net:88/events?d=<uuid>` (o/f50.java) y
  Firebase Cloud Messaging (PushService.java).

## 2. Formato `.cst` — VERIFIED_REAL (muestra real)

- **Estructura** (`o/wb.java`): magic `CC 5A E1 07` + versión `01`
  + salt 32 B + nonce 12 B + **AES-256-GCM** (tag 16 B),
  AAD = los 49 bytes de cabecera. Plaintext: uint32 BE longitud +
  DEFLATE crudo del texto, rellenado con bytes aleatorios a
  múltiplo de 64. El texto plano es el texto a importar
  (típicamente un enlace `arjienx://`); un archivo de texto plano
  también se acepta al importar. Exportación: un archivo por config
  o uno solo para varias ("ONE .CST FILE"), nombre `<remarks>.cst`;
  las configs bloqueadas (`"l":true`) no se pueden exportar.
- **Clave maestra estática y embebida** (sin salt de dispositivo,
  sin contraseña de usuario): 3 flujos ChaCha-like con semillas
  fijas → SHA-256 ×2048 → HKDF manual con HmacSHA256. **Cualquier
  .cst se descifra sin la app y sin contraseña** — por eso el
  `file_decoder.py` NO lleva flujo de contraseña.
- **Muestra real descifrada a la primera:** perfil
  `🇮🇩OVPN×STS×NoLoad` (Indonesia, bloqueado), servidor
  `smtn.surf2sawa.org`, modo `DIRECT_PAYLOAD`, config OpenVPN
  embebida con CA `FBC-2.0` (CN `FBC-2.0`, vigencia 2026-11-19 →
  2036-11-16). El JSON descifrado completo (con credenciales
  reales) NO se copia a este expediente.

## 3. Esquemas de texto — VERIFIED_REAL

- **Propios** (JSON ofuscado, mismo esquema `z<1-6>`):
  `arjienx://`, `custom://`, `dnstt://`, `slipstream://`.
  Variantes: `z<1-6>` (Base64url + XOR nivel + inflate), `<1-6>`
  (Base64url + XOR, sin inflate), sin prefijo (Base64 directo).
  JSON v4 con túnel de claves cortas (`h` host, `u` user, `pw`
  pass, `pl` payload, `pm` proxyMode, `o` ovpnConfig, `x`
  xrayConfig…); también existen la forma legacy (`{"r","b","a"}`,
  sin `"v"`) y una forma genérica (`t`/`n`/`p`/`r`/`d`/`m`/`c`/
  `k`/`u`).
- **Xray** (estándar, los parsea `o/y51.java` a JSON de Xray; los
  genéricos de SP-DECODE ya los cubren): `vless://`, `vmess://`,
  `trojan://`, `ss://`, `shadowsocks://`, `socks://`,
  `hysteria2://`, `hy2://`. Además: bloques WireGuard
  (`[Interface]`), JSON de Xray como texto, `.ovpn` plano y
  `.json`. No hay enlaces `http(s)://` de config ni `ssh://`.

## 4. Otros formatos — VERIFIED_ABSENT / no recuperable

- **`.ovpn`:** texto OpenVPN plano (campo `o` del JSON).
  Plantilla embebida "Arjienx OVPN Config v0.3.1x"
  (`remote 127.0.0.1 8880`, AES-128-GCM).
- **`.json`:** config Xray o el propio JSON `arjienx://`.
- **`.txt`:** texto con enlaces (SEND/VIEW).
- **`entries.json`** (almacenamiento interno, NO exportable):
  `"AX1:" + Base64(IV || AES-256-GCM)` con clave **AndroidKeyStore**
  (`arjienx_entries_v1`, por dispositivo) — **no recuperable desde
  el APK**. El decoder no lo toca.
- **Sin formato `.sks`.** No hay `.sks` ni ningún otro formato de
  archivo de Custom.

## 5. Auditoría HMAC (sección 2.2 de la política)

| Ámbito | Estado | Evidencia |
|---|---|---|
| Archivo/catálogo | NOT_OBSERVED | Integridad por tags AES-256-GCM (AEAD) en `.cst`; el catálogo en vivo no tiene ninguna protección de integridad (texto plano sin firma) |
| Transporte VPN | No observado | Los protocolos se describen en los perfiles; no se trazó ningún handshake |
| Autenticación de conexión | NOT_OBSERVED | Ningún HMAC autoriza el establecimiento de la conexión; las credenciales son usuario/contraseña del perfil. No se intentó ningún login en vivo |

El catálogo en vivo no está firmado: cualquiera puede servir un
archivo distinto con la misma URL. Eso es una propiedad del formato
(la app confía en el repo de GitHub), no un fallo de este
expediente. No se guardan claves de sesión, tokens ni credenciales
reales en este expediente.

## 6. Nota de seguridad (hallazgo, no parte del decoder)

Ante un `SSLException`, el importador **reintenta desactivando la
verificación TLS** (TrustManager que confía en todo +
HostnameVerifier permisivo). El decoder entregado NO hace eso:
falla cerrado ante errores TLS.
