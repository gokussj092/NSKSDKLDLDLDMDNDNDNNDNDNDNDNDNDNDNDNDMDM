# Fat Tunnel Lite (vpn.jx.strongudp, Fat V1.12) — revalidación 2026-12-18

Staging preparado a pedido, **sin push ni integración al repo**.
No se guardan valores descifrados en este documento: solo recuentos,
hashes y estructura.

## Identidad y existencia previa

- Muestra: `Fat_Tunnel_Lite_Fat_V1.12_13_aoze.apks` (41,737,998 B,
  SHA-256 `f661acbaf7aef126bbe93d7528f6fb022bb9dd16310f99602325c5ef32976752`),
  splits `base.apk` + `split_config.arm64_v8a/es/xhdpi.apk`.
- Manifiesto binario parseado: paquete `vpn.jx.strongudp`,
  versionCode **12**, versionName `Fat V1.12`, minSdk 23, targetSdk 36.
  El `_13_` del nombre de archivo **no** es el versionCode.
- `base.apk` SHA-256
  `f7ee5c42dc005d228b22a49a1c0527ccf9713f0aa51cdf3381452973228a7764`:
  **byte-idéntico** al build ya analizado el 2026-11-13 e integrado en
  SP-DECODE como `fat-tunnel-lite` (`supplied-integrations.json`:
  CONNECTED, catálogo `Fat_Tunnel_Lite.py`, archivo `.fat`,
  `textPrefixes: []`; `file-formats.json`: sufijo `fat`;
  `engine.py`: ruta `.fat`). Es una **repetición**: no hay build nuevo,
  ni claves rotadas, ni endpoint nuevo que integrar.

## Método

### Catálogo vivo

- `GET https://strongteam.co/api/fattunnel/` con exactamente
  `User-Agent: Fat Tunnel Lite` (sin él, 404). Sin auth, token, firma
  ni parámetros. Respuesta chunked: el decoder usa `http.client` con
  `Connection: keep-alive` (nunca el `Connection: close` de urllib, que
  truncaba el cuerpo) y respeta el CONNECT de `https_proxy` si el
  entorno lo trae.
- Sobre externo: Base64 → `salt[16] || nonce[12] || ciphertext || tag[16]`
  → Argon2id (t=3, m=8192 KiB, p=1, 32 B, v0x13) → AES-256-GCM,
  AAD = salt, con la contraseña de formato actual (constante en
  `.rodata` de `libgojni.so`).
- **Sobres de campo internos:** 702 campos string de Servers/Networks
  son sobres del mismo formato bajo la contraseña legacy (la del asset
  incrustado). El decoder los abre todos con escaneo recursivo genérico
  (sin whitelist, claves desconocidas preservadas) y devuelve el JSON
  completo en claro. Sin vía rápida Argon2 se reportan como sellados en
  las stats, nunca se descartan.

### Archivos `.fat`

- Manifiesto: `ConfigFileParser`, mime `application/x-fat` /
  `application/octet-stream`, esquema `content`, `pathPattern .*\.fat`.
- Una línea Base64, mismo sobre Argon2id m=8192 + AES-256-GCM; exporta
  con la contraseña actual, importa con fallback a la legacy; sobres de
  campo internos abiertos; JSON plano aceptado. Sin contraseña de
  exportador, HWID ni bloqueo de operador.
- **Sin muestra `.fat` real exportada** (sigue pendiente, igual que en
  la integración previa): round-trip sintético sellado con el método
  real + ambas contraseñas verificadas contra payloads reales de la app.

### Texto

- Sin esquema propio (no existe `fat://`). El manifiesto solo declara
  los genéricos `v2rayng://install-config` e `install-sub`, que
  SP-DECODE ya decodifica. `textPrefixes: []`.

## Verificación real 2026-12-18 (decoder de este staging)

| Fuente | Versión | Servidores | Networks | Campos (ocurrencias) | Sobres de campo |
|---|---|---|---|---|---|
| GET vivo `--url --summary` | 2.881 | 16 | 217 | 4,798 | **702/702 abiertos, 0 sellados** |
| Asset `--apks --summary` | 1.01 | 1 | 156 | 3,161 | **28/28 abiertos, 0 sellados** |

- Cuerpo vivo: 233,964 B, SHA-256
  `74cd79d44d8d86110276a1cc062516fb0df26543cece4469e635b2a71320f426`,
  byte-idéntico al raw de `catalog-audit-172`: el catálogo no cambió.
- Estructura: 14 claves top (`Version`, `ReleaseNotes`, `Telegram`,
  `WhatsApp`, `Facebook`, `DefOVPNUser`, `DefOVPNPass`, `HysteriaUser`,
  `HysteriaOBFS`, `DefaultOVPNCert`, `isTimerOn`, `timetoadd`,
  `Servers`, `Networks`); cada servidor 24 campos; cada network 20
  campos (157) o 21 con `Icon` (60). Hojas en claro: 4,796
  (724 strings vacíos tras abrir los sobres).
- Tests: `test_fat_tunnel_lite.py` 9/9 con vía rápida (vectores
  FIPS-197/NIST, Argon2id puro contra argon2-cffi, round-trips de
  catálogo/archivo actual+legacy+plano, sobres de campo, contrato
  `run()`), `--self-test` 4/4, CLI `.fat` sintético OK.

## Archivos de este staging

- `decoders/Python/apps/Fat_Tunnel_Lite/Fat_Tunnel_Lite.py` — catálogo
  (`decode()`/`decode_with_stats()`/`run()`/CLI `--url`/`--apks`/
  `--stdin`/`--summary`/`--no-fields`/`--self-test`). Stdlib pura
  (Argon2id + AES-256-GCM propios; firma `_argon2id` compatible con el
  parche argon2-cffi de `supplied_bridge`) + vía rápida opcional
  argon2-cffi/PyCryptodome, necesaria en la práctica para los 702 sobres.
- `decoders/Python/apps/Fat_Tunnel_Lite/Fat_Tunnel_Lite_archivos.py` —
  archivos `.fat` (importa el núcleo hermano, patrón `worker_bridge`).
- `decoders/Python/apps/Fat_Tunnel_Lite/manifest.json`
- `decoders/Python/apps/Fat_Tunnel_Lite/test_fat_tunnel_lite.py`
- `decoders/Python/apps/Fat_Tunnel_Lite/Fat_Tunnel_Lite.png` y
  `cloud/web/public/server-vpn-icons/fat-tunnel-lite.png` — icono
  original xxxhdpi compuesto sobre blanco, 512×512, SHA-256
  `935b733f1821a0b22d84a04e0a72ccb6a9e0d5621c32a92ad0bf887f50023da6`
  (idéntico al ya presente en el repo).

## Pendientes / decisión

1. Nada que integrar: build repetido y catálogo sin cambios. Si Pedro
   quiere, este staging sirve como decoder de refresco (escaneo de
   campos genérico + stats), pero tocaría su autorización y un CAT
   nuevo; no se hizo.
2. Muestra `.fat` real exportada por la app, solo para cerrar el
   extremo a extremo del formato de archivo.
