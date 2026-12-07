# ANALYSIS — Amber V2Ray 1.8.0-autoupdate (`v2ray.noel120.dpdns.org`, code 28)

- **App:** Amber V2Ray 1.8.0-autoupdate (versionCode 28, minSdk 21,
  targetSdk 35, compileSdk 35). APK analysed:
  `AMBERV2RAY_18_7xeg.apk` (79 MB, 811 entries, 1 dex;
  SHA-256 `ce42155ae021c4c85c68ed568316b3cc7c93a2a1a045914be72d6a4ebdeda646`).
- **Fecha:** 2026-12-06 (descifrado, lote 31) / 2026-12-07
  (dossier e integración, CAT 108).
- **Alcance:** archivos `.amberv2ray` SOLO. Sin catálogo en vivo
  (no verificado). Sin esquema de texto propio. Sin push, sin
  despliegue desde este trabajo.
- **Veredicto: VERIFIED para el alcance. Archivos `.amberv2ray`
  VERIFIED_REAL (2/2 archivos reales descifran, tags GCM
  correctos). Catálogo en vivo NO VERIFICADO (repo 404/403) y por
  tanto NO registrado. Esquema `amberv2ray://` NO EXISTE.**

## 1. Archivos `.amberv2ray` — VERIFIED_REAL

- **Formato (archivo bloqueado, JSON):**
  `{"amberv2ray_locked": 1, "iv": "<base64, 12 bytes>", "data": "<base64>"}`.
- **Cripto (recuperada de la app, clase `NI` método `b()` =
  descifrado, `a()` = cifrado de exportación; clave en
  `C0994mG.java`, caso 3):** AES-256-GCM, NoPadding. IV de 12
  bytes (campo `iv`, Base64). `data` = ciphertext || tag GCM de
  16 bytes. La clave es SHA-256 de una cadena material fija
  (secreto estático compilado en la app — referencia interna:
  `file_decoder.py` `KEY_MATERIAL`; huella SHA-256 del material
  derivado `43b62d6b341d39619944ad69c418cc767a3a1c57d153795baa74e5429a0d2a74`).
  El texto plano descifrado es JSON:
  `{"amberv2ray":1,"type":"xray","profile":{...,"locked":true}}`.
  El exportador (`NI.a`) pone `locked:true` en el perfil y quita
  el `id`. Un export ya desbloqueado (JSON plano con `amberv2ray`)
  se acepta tal cual.
- **2/2 archivos reales descifrados con tag GCM correcto:**
  `stsnoloadl_amber3days_0_dc84.amberv2ray` (1075 B) y
  `trial_amber3days_5_r55p.amberv2ray` (1129 B). Ambos VLESS
  `sts.amberss.site:443`, `security=tls`, `network=ws`,
  `path=/vless`, `encryption=none`, `fingerprint=chrome`,
  `alpn=h2,http/1.1`, `allowInsecure=false`, `mux=false`,
  `active=true`; trial de 3 días. Todos los campos quedaron en
  claro. Las credenciales reales (UUID) NO se reproducen en este
  dossier; están solo en la verificación local fuera del repo.
- **Decisión sobre la clave (registrada):** el material de la clave
  vive en el módulo decoder del servidor
  (`decoders/Python/apps/Amber_V2Ray/file_decoder.py`,
  `KEY_MATERIAL`), como todos los secretos estáticos compilados
  de otros decoders del repo (p. ej. LONGX2 `fuji_envelope.py`,
  Sentinel `ST_KEY`, Hex `INNER_KEY`): sin él el decoder no puede
  descifrar, y el contrato E2E exige `decode_file("amberv2ray")`
  real. Este dossier registra solo la referencia interna
  (derivación + huella SHA-256), NO reimprime el literal. El
  literal NO aparece en README, manifest, RESULTS ni en ningún
  JSON de resultado. Si Pedro decide otro alojamiento de la clave,
  es una decisión pendiente explícita (ver §6).

## 2. Catálogo en vivo — NO VERIFICADO, NO REGISTRADO

- La app descarga una configuración remota `config.json` desde el
  repo GitHub `noelrubio143/ambernew` (`TJ.java`:
  `raw.githubusercontent.com/.../HEAD/config.json` y API
  `api.github.com/repos/.../contents/config.json`, más
  `update.json` para auto-update). Verificado en vivo 2026-12-06:
  `raw.githubusercontent.com` devolvió 404 y la API de GitHub
  403 — el repo parece privado o el archivo no existe en esa
  ruta. NO se reintentó (instrucción del encargo). No se pudo
  comprobar si ese `config.json` trae servidores ni su contenido.
- La app usa además el panel web `ambersshvpn.vercel.app`
  (user-status, panel-token, payment-status, submit-payment,
  restore-purchase, transactions) para cuentas/pagos, NO como
  catálogo de servidores.
- La app embebe además un token de lectura de GitHub en `TJ.java`
  (credencial de un tercero). NO se reproduce aquí, NO se usó, NO
  está en el repo.
- Sin entrada de broker, sin entrada de bridge, sin tarjeta de
  catálogo. Si Pedro obtiene acceso o una muestra del `config.json`,
  se podrá confirmar si la app tiene catálogo en vivo y su formato.

## 3. Texto — SIN ESQUEMA PROPIO

- **Esquema `amberv2ray://`: NO existe.** La app importa texto
  solo como enlaces `vless://`, `vmess://` o `trojan://`
  (`AbstractC1319sm.java:159`; mensaje en `FD.java:1409`) y
  archivos `.amberv2ray` (import/export, `C0321Xa.java`, `C2.java`).
  Los enlaces genéricos ya los descifran los decoders genéricos.
  Ningún handler de texto registrado.

## 4. Icono — PRESENTE (extraído del APK)

- `cloud/web/public/server-vpn-icons/amber-v2ray.png`, 192x192
  RGBA PNG, SHA-256
  `6f4c35b50a36f5b3fad507d8f50adf08654546a290a711eb0cc605009eef2391`.
  Fuente: `mipmap/ic_launcher` xxxhdpi del APK (`res/o-.png`,
  recurso `0x7f0c0000`, vía `aapt2 dump resources`). Es el icono
  original de la app ("A / V2RAY" sobre fondo ámbar). La app no
  tiene tarjeta de catálogo (file-only), pero el icono se entrega
  con la ruta de archivo como en otras integraciones file-only.

## 5. Auditoría HMAC (obligatoria)

- **Integridad de archivos:** NO se observó HMAC. La integridad
  del archivo bloqueado la da el tag GCM de 16 bytes (AES-256-GCM,
  verificado antes de aceptar el perfil; un archivo manipulado
  da `AUTH_FAILED`). No es HMAC y no se presenta como tal.
- **Integridad de catálogos:** sin evidencia — no hay catálogo
  en vivo verificado; nada que auditar.
- **Integridad del transporte:** no auditada — no se hizo
  conexión a ningún servicio de la app. El perfil usa TLS
  (`security=tls`, `fingerprint=chrome`), pero eso describe el
  túnel del perfil, no un transporte auditado aquí.
- **Autenticación de conexión VPN:** NO OBSERVADA. La clave
  estática compilada es un secreto de formato de archivo, NO
  autenticación de conexión: cualquiera con la app puede producir
  un archivo bloqueado válido. No se intentó ningún login en vivo.

## 6. Limitaciones y preguntas abiertas

- Catálogo en vivo sin verificar (repo 404/403); si Pedro obtiene
  acceso o una muestra del `config.json`, se podrá confirmar.
- Decisión pendiente de Pedro: alojamiento de la clave estática
  (hoy en `file_decoder.py`, patrón del repo; ver §1).
- Los archivos reales contienen credenciales reales (UUID) y NO se
  incluyen en este dossier ni en el repo; solo sus hashes SHA-256
  (§ RESULTS / MANIFEST).
- `.sks`: no hay formato `.sks` en Amber V2Ray.
