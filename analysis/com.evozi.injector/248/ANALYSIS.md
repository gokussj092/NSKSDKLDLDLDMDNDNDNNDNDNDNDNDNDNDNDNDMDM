# ANALYSIS — HTTP Injector 7.0.0 beta (`com.evozi.injector`, code 248)

- **App:** HTTP Injector 7.0.0 beta (versionCode 248,
  configVersionCode 248). Formato `.ehi` v2 (cabecera `00 03
  'ehi'`, versión interna `7.0.0`).
- **Fecha:** 2026-12-06 (descifrado verificado, lote 31) /
  2026-12-07 (análisis de reimplementación e integración, CAT 108).
- **Alcance:** soporte de `.ehi` v2 (7.0.0) SIN romper las
  versiones viejas. El decoder actual del repo
  (`decoders/Python/HTTPINJECTOR.py`, 421 líneas) sigue siendo el
  camino para v1–v6 y NO se modifica en esta entrega.
- **Veredicto: PENDING — la ruta v2 NO es integrable en Python
  puro con la evidencia actual (ver §4). El decoder viejo queda
  intacto y verificado por regresión. La capa de campos v2 SÍ es
  Python puro y está probada (ver §3), pero es inútil sin el sobre
  exterior y el shell, que son cripto nativa sin reimplementar.**

## 1. Estado actual del repo (verificado)

- `decoders/Python/HTTPINJECTOR.py` (ChaCha20-Poly1305 / XXTEA /
  XOR / salt, b64 propio) devuelve `None` con los 3 `.ehi` nuevos
  (verificado por Yamada, lote 31; re-verificado en esta entrega
  vía `engine.decode_file("ehi", …)` → `DECODE_FAILED` en los 3).
- Regresión de versiones viejas: `engine.decode_file("ehi",
  EFvcmv34.ehi)` → `success` antes y después de esta entrega
  (muestra del lote anterior, mismo patrón de claves fusionadas).
- `file-formats.json` ya registra `ehi` (C0, `HTTP Injector`,
  cloud + offline) y no cambia: el sufijo no es nuevo, el método
  v2 es el que falta.

## 2. Método v2 verificado (traza Unicorn + desensamblado)

Script de referencia (Pedro, verbatim, sin modificar):
`~/workspace/batch31-ehi-amber-custom/ehi/ehi7_4_ifr1.py`
(Unicorn 2.1.4 + `libevozi.so` embebida, 327.088 bytes;
entorno `~/workspace/http-custom-update/venv/bin/python`).
Pipeline nativo, ~0,30–0,37 s por archivo:

1. **Parseo** (`parse_ehi_v2`): magic len-prefixed `"ehi"`,
   version u32 (=2), app_ver_code u32 (=248), ver_str (`"7.0.0"`),
   timestamp u64, payload_len u32, adler32 u64, payload.
   `key_id` = u16 BE en payload+4 (=0 en los 3 archivos).
2. **Sobre exterior** (`0x3DB30`, payload + clave = certificado
   del publicador en Base64): → JSON exterior (18/18/20 claves:
   `configAesKey`, `configIdentifier`, `configSalt`,
   `configTimestamp`, `configExpiryTimestamp`, `lockModes`,
   `lockModesHash`, `configHwid`,
   `configLockMobileOperatorId`, `configData`, más campos de
   perfil en claro).
3. **Shell** (`0x378B8` = `I1i1iI`, config shell con
   configAesKey/configIdentifier/configSalt): `configData` →
   JSON interior del perfil (65/56/50 claves crudas).
4. **Campos** (`0x32A08`): cada campo string del perfil →
   (1) invierte la cadena; (2) `0x38f08` base64 con alfabeto
   propio, relleno `=` movido al frente como `?` (nº de `?` =
   nº de `=`); resultado = cadena hexadecimal; (3) `0x1afc0`
   hex-decode (tabla `0123456789ABCDEF`); (4) `0x322e8` XOR con
   `configSalt` cíclica. Resultado final: 52 + 41 + 39 = **132
   campos** (3 archivos, sin repeticiones).
- Robustez conocida: `5_3_a734.ehi` aborta el emulador nativo
  (`UC_ERR_READ_UNMAPPED`) porque el script pasa TODOS los
  campos por el descifrador, incluidos 2 valores en claro de 1
  carácter (`htrQuicRecvWindowSize='8'`, `htrTc='1'`); con
  `try/except` por campo esos 2 quedan tal cual y el resto
  descifra. La versión del repo (si se integra) debe llevar ese
  `try/except` por campo.
- Claves fusionadas en el JSON interior
  (`shadowsocksPasswordsniHostname`, `htrAuthv2rPort`, etc.) NO
  son corrupción: el lote anterior (EFvcmv34) tiene el mismo
  patrón. El script las filtra con `PROFILE_FIELDS`.

## 3. Capa de campos — PYTHON PURO PROBADO (12/12, 0 errores)

Experimento (esta entrega, venv Python 3.12.3): el
`_decrypt_xor_layer` YA EXISTENTE en `HTTPINJECTOR.py` (reverse +
b64 propio + hex + XOR con salt) reproduce EXACTAMENTE el
descifrador nativo de campos:

- `bilola_7_o14v.ehi` (salt `RMxqOe`): 5/5 campos cifrados
  coinciden (`host`/`user`/`password`/`payload`/`sniHostname`),
  0 discrepancias. El alfabeto propio v2 ES el
  `CUSTOM_ALPHABET` del decoder actual (verificado reconstruyendo
  el b64 a partir de pares CT→PT conocidos).
- `BILOLA_injector_1_fipb.ehi` (salt `BEkFbY`): 7/7 campos
  cifrados coinciden, 0 discrepancias.
- Los campos en claro (hashes, `dns_udp`, rutas, claves
  fusionadas sin cifrar) devuelven `None` en el decoder viejo y
  el nativo los devuelve tal cual: el comportamiento del repo
  (`_decode_inner_fields`: conservar el valor si el decode da
  `None`) ya es el correcto.
- `5_3_a734.ehi`: el bucle nativo revienta en los 2 valores de 1
  carácter (mismo fallo documentado en el REPORTE del lote 31);
  la comparación campo a campo con `try/except` es el camino.

## 4. Sobre exterior + shell — NO REIMPLEMENTABLES EN PYTHON PURO (bloqueo)

Experimentos negativos (esta entrega, todos reproducibles, ver
REPRODUCE.md):

- **Sobre exterior ≠ cadena L1/L2/XXTEA del decoder viejo:**
  el payload v2 mide 1628 B (no múltiplo de 16, imposible
  AES-CBC directo) y el bucle L1 con los 6 IVs conocidos falla
  en los 6. Desensamblado (Capstone, `0x3DB30`, 212
  instrucciones): `key_id` BE u16 en payload+4 debe ser ≤15;
  KDF `0x3d7c8` (certificado + cabecera); verificación de tag de
  32 bytes `0x3cff8` (comparación por OR-fold); descifrado en dos
  etapas `0x3c4b0` / `0x3c5e4` / `0x3be6c` / `0x3c07c`;
  `0x39974`; descompresión `0x3e1d4` (tope 2 MB); el bit 0 de
  payload[7] elige rama. Son ~10 funciones nativas sin identificar
  (KDF, tag, 2 etapas de descifrado, descompresión).
- **Shell ≠ camino `configData` del decoder viejo:** el shell
  (`0x378B8`) NUNCA llama a las primitivas de campo (`0x38f08` /
  `0x1afc0` / `0x322e8`) — traza de llamadas BL dentro del shell:
  solo `0x376fc` (x2), `0x1b5a0`, `0x1ec7c`, `0x38928`,
  `0x1b1ec`, `0x1b790` y `0x457c0` (vtable C++, no una función
  cripto directa). Y `configData` NO es el sobre Argon2/ChaCha
  viejo: `_decrypt_xor_layer(configData, salt|configAesKey|
  configIdentifier|EVZJNI)` → `None` en los 4; base64 estándar /
  URL-safe de `configData` da parámetros Argon2 imposibles
  (`time_cost=571552026`, `mem=1335535273`, `par=207`) o errores
  de padding; `configData` contiene `_` además de `+/` (65
  caracteres distintos) y NO pasa el b64 propio del decoder viejo
  ni con ni sin invertir.
- **Conclusión:** reimplementar v2 en puro Python exige
  ingeniería inversa completa de ~10 funciones nativas
  (0x3d7c8, 0x3cff8, 0x3c4b0, 0x3c5e4, 0x3be6c, 0x3c07c, 0x39974,
  0x3e1d4 + helpers del shell 0x376fc/0x38928/0x1b1ec/0x1b790/
  0x457c0), con esfuerzo grande y resultado incierto. NO se hizo
  en esta entrega; NO se forzó ninguna aproximación.

## 5. Decisión registrada (para Pedro)

Opciones para la ruta v2 (ninguna ejecutada sin su sí):

1. **Dejar v2 en PENDING** (estado actual de esta entrega):
   `.ehi` 7.0.0 sigue sin abrir en el servidor; v1–v6 intactas.
2. **Embeber Unicorn + `libevozi.so`** (el script de Pedro tal
   cual): funciona (~0,3 s/archivo, dentro del cap de 20 s del
   worker) pero exige (a) redistribuir la `libevozi.so`
   propietaria de Evozi (327 KB) en el repo, (b) Unicorn 2.1.4
   como dependencia del servidor (NO está en
   `requirements.txt`), (c) adaptar el modelo de ejecución del
   worker (subproceso Python con Unicorn). Decisión de Pedro
   (legal + dependencias) antes de intentarlo.
3. **RE nativa completa** hasta reimplementación pura (opción de
   esfuerzo grande, sin garantía de éxito).

El worker cap (`TIMEOUT_SECONDS = 20`) NO se tocó ni se propone
tocar: la ruta nativa tarda ~0,3 s y la ruta pura (campos) es
instantánea; el cap no es el bloqueo.

## 6. Auditoría HMAC (obligatoria)

- **Integridad de archivos:** el `.ehi` v2 trae adler32 del
  payload en cabecera (verificado en `parse_ehi_v2`) y el sobre
  exterior verifica un tag de 32 bytes (`0x3cff8`) antes de
  descifrar. NO se observó HMAC en el formato; adler32/tag no se
  presentan como HMAC.
- **Integridad de catálogos:** sin evidencia — HTTP Injector no
  tiene catálogo en vivo registrado en esta entrega; nada que
  auditar.
- **Integridad del transporte:** no auditada — no se hizo
  conexión a ningún servicio de Evozi.
- **Autenticación de conexión VPN:** NO OBSERVADA. El
  certificado del publicador usado como clave del sobre exterior
  es material del formato de archivo, NO autenticación de
  conexión. No se intentó ningún login en vivo.

## 7. Limitaciones

- `.ehi` 7.0.0 (v2) PENDING en el servidor; el usuario que suba
  uno hoy recibe `DECODE_FAILED` (mismo comportamiento que antes
  de CAT 108: no hay regresión, pero tampoco mejora).
- `.ehil` (HTTP Injector Lite) es una app DISTINTA y NO entra
  aquí (bloqueo duro vigente: prohibido correr decoders sobre la
  muestra real `.ehil`).
- Los 3 `.ehi` reales contienen credenciales de prueba y NO se
  incluyen en este dossier ni en el repo; solo sus hashes
  SHA-256 (§ RESULTS / MANIFEST).
