# ANALYSIS — 1FTunnel 0.7.18 (`com.oneftunnel.app`, code 144)

- **App:** 1FTunnel 0.7.18 (versionCode 144)
- **APK analizado:** `1FTunnel-v0.7.18-build144_2_sd4b.apk` (37,153,063 bytes;
  SHA-256 `64af69e573940e1919b95db3d854b5793e56d4eea54f1e48a7240046980453e7`)
- **Muestra real:** `id17-slowdns_0_4qjq.1ftnl` (1,874 bytes;
  SHA-256 `86d5e6f0d6bb97a97efcf33ca1cd5b6d6f6aa2e5cd185a07a54c03fdf6972b00`)
- **Fecha:** 2026-11-30
- **Alcance:** UPDATE only — añadir soporte CFG1 v7/v8. No se elimina
  nada; las versiones 1–6 quedan exactamente como estaban.
  Sin push, sin despliegue desde este trabajo.
- **Veredicto: VERIFIED para v7 (muestra real), PARTIAL/synthetic para
  v8 (no existe muestra real v8). El cambio es mínimo y la ruta
  v1–v6 es byte-idéntica al head remoto.**

## 1. CFG1 v7 — SlowDNS con tipo distinto de SSH — VERIFIED_REAL

- La muestra real es `CFG1` versión **7**. Envelope 1FT1 v3,
  `minimumAppBuild: 144`, `configType: VMESS`, `lockMode: 1`,
  `blockRoot: true`, `keySlot: 1`. Decodifica completa y autenticada
  (GCM `authenticated: true`).
- El decoder viejo (`range(1, 7)`) la rechazaba con
  `UNSUPPORTED_PAYLOAD_VERSION` — confirmado por el lote 22.
- El escritor (`x3.g.b`, bytecode): si `slowDns != null` y
  `type != SSH` → versión **7**; si `slowDns != null` y
  `type == SSH` → versión **6**. Por eso la muestra (VMESS +
  SlowDNS) es v7.
- El layout es el mismo que v6: el parseo del plaintext de la
  muestra con el layout v6 consume exactamente 1,223 bytes,
  0 restantes, y la sección SlowDNS se escribe solo si
  `version >= 6`, igual que en v6.

## 2. CFG1 v8 — nuevo modo de inyección XRAY_HEADERS — VERIFIED_SYNTHETIC

- `InjectMode` ganó `XRAY_HEADERS = 6` al final del enum
  (`DIRECT=0, SSH_PAYLOAD=1, PROXY=2, PROXY_SNI=3, WILDCARD=4,
  SLOWDNS=5, XRAY_HEADERS=6`). Los ordinales 0–5 no cambiaron.
  El string `XRAY_HEADERS` también está en
  `liboneftunnel-security.so` (offset `0x3ec5b`).
- El escritor: si `inject.mode == XRAY_HEADERS` → versión **8**.
- Semántica (strings del DEX): *"Use User-Agent, Accept-Language,
  or X-1FTunnel-\* for custom headers."* Las cabeceras viajan en el
  campo `payload` existente de la sección inject; **no hay campos
  nuevos** en el binario.
- Sin muestra real v8: verificado con vectores sintéticos
  autosellados (`_V8_1FTNL` en el self-test) + bytecode del
  escritor.

## 3. Sin cambios — VERIFIED

- Envelope 1FT1 v1–v3, `ROOT_KEY`, etiquetas HKDF v1/v2, ambas
  firmas, slots 0 y 1, todos los demás enums: idénticos a
  0.7.1/0.7.3. `classes2.dex` byte-idéntico a 0.7.3.
- Sin catálogo: la app no tiene endpoint de descarga de
  servidores (solo api.ipify.org, t.me/OneFTunnel,
  www.1forcrkuota.com). `catalogState` sigue
  `USER_PROFILES_ONLY`.
- Icono: el del repo se reutiliza; es pixel-idéntico al del APK.

## 4. Qué cambia el parche (y qué no)

- `1FTunnel.py` y `codec.py`: puerta `range(1, 7)` → `range(1, 9)`;
  `INJECT_MODES`/`choice` añade `XRAY_HEADERS` al final;
  docstrings y strings de versión 0.7.1/0.7.3 → 0.7.18;
  vectores sintéticos `_V7_1FTNL` / `_V8_1FTNL` + checks de
  self-test. **Nada más.** La condición `if version >= 6:`
  (sección SlowDNS) es idéntica en ambos archivos (solo su
  comentario cambia `v6` → `v6+` en `codec.py`); todas las demás
  puertas (`version >= 2/3/4/5`, envelope `version == 1/2/3`)
  no cambian.
- `manifest.json`: `payloadVersions` 1–6 → 1–8, `versionCode`
  127 → 144, `versionName` "0.7.1" → "0.7.18". Nada más.
- `cloud/workers/python/engine.py`: solo el nombre C8 `"1ftnl"`
  `"1FTunnel 0.6.99"` → `"1FTunnel 0.7.18"`.
- `cloud/web/content/supplied-integrations.json`: solo la entrada
  `oneftunnel`, `versionCode` 127 → 144, `versionName`
  "0.7.1" → "0.7.18".
- NO se tocan: `file-formats.json` (se regenera en el merge
  desde `engine.py`; el regen debe cambiar solo el nombre
  1ftnl 0.7.1 → 0.7.18), `decoders.json`, `switches.json`,
  `C0_FORMAT_MATRIX.csv`, `android/`, `spdecode/registry.py`,
  `text_bridge.py`, `CATALOG_VERSION` (sigue 104).

## 5. Auditoría HMAC (sección 2.2 de la política)

| Ámbito | Estado | Evidencia |
|---|---|---|
| Archivo/texto | NOT_OBSERVED | Integridad por tags AES-256-GCM (AEAD) en los envelopes 1FT1; sin catálogo que firmar |
| Transporte VPN | No observado | Los protocolos se describen en los perfiles; no se trazó ningún handshake |
| Autenticación de conexión | NOT_OBSERVED | Ningún HMAC autoriza el establecimiento de la conexión; las credenciales son usuario/contraseña del perfil. No se intentó ningún login en vivo |

No se guardan claves de sesión, tokens ni credenciales reales
en este expediente. El perfil descifrado de la muestra real
(contiene credenciales reales) NO se copia aquí.
