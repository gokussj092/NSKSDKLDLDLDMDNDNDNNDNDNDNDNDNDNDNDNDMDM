# RESULTS — 1FTunnel 0.7.25 (`com.oneftunnel.app`, code 151)

## Matriz de estado

| Objetivo | Estado | Evidencia |
|---|---|---|
| Archivo `.1ftnl` CFG1 v1-v8 | **VERIFIED_SYNTHETIC** para 151 | Escritor máximo v8, mismo método; falta muestra real 151 |
| Texto previo `1FTnl.`/`1FT1.`/locked/LB/backup/JSON | **VERIFIED_REAL** previo + regresión | Sin cambio de método; self-test |
| Enlace corto `1ftunnel://c/` | **VERIFIED_SYNTHETIC** | Bytecode `Lx3/o;`/`Lx3/f;`, round-trip y fixtures; falta enlace real |
| QR `1FTC:` / `1FTNL:` | **VERIFIED_SYNTHETIC** | Bytecode de importación/generación QR, base45 round-trip; falta QR real |
| Server security `1FTSEAL1:` | **PARTIAL_SEALED** | Detección y parcial honesto sintéticos; desbloqueo servidor+dispositivo, sin bypass; falta muestra sellada real |
| Nube de cuentas/configs | **VERIFIED_ABSENT** | Sin ruta de cuenta/catálogo; solo API de sellado del servidor del perfil |
| Catálogo vivo | **VERIFIED_ABSENT** | `USER_PROFILES_ONLY`, `requests: []`; no enviar catálogo por canal |
| Compacto/QR alterado | **REJECTED (fail-closed)** | AES-GCM/base62/base45 validan y rechazan |
| lockMode 2 sin contraseña | **PASSWORD_REQUIRED** | Compacto y QR sintéticos |
| Envelope compacto 4-5 | **REJECTED (fail-closed)** | Estructural en app, no autenticable por nativo/decoder actual |

## Verificación ejecutada en staging

- `1FTunnel.py --self-test`: **17/17 OK**.
- Test del expediente `test_method_151.py`: **5/5 OK** (decoder stdlib, codec worker, contraseña, alterados fail-closed y fullwidth).
- Test repo `tests/test_oneftunnel151.py`: **5/5 OK** (compacto/QR, sellado parcial, contraseña, codec y registros/conteos).
- Fixtures sintéticos: **16/16** formas plain/locked/sealed/v6 × file/compact/qr_compact/qr_full.
- Golden vectors previos por codec parcheado: **15/15 exactos**.
- `py_compile` de decoder, codec, engine, text_bridge, tests y tools: **OK**.
- JSON validados y conteos leídos del overlay: supplied **124**, file formats **342**, text formats **147**, prefijos únicos.
- Node `publicTextFormats()`/`validatePublicTextFormats()`: **147** y los tres prefijos nuevos presentes; `node --check` de catálogo y test Node: **OK**. El test Node completo no se ejecutó en el testtree parcial porque faltan módulos del repo no descargados (`whats-new.mjs` y dependencias del catálogo).
- Overlay vs remote: **38 archivos** (11 modificados, 27 nuevos); sin `switches.json`, `C0_FORMAT_MATRIX.csv`, `decoders.json` ni `android/`.

## Conteos

- Antes: 200 apps / 342 formatos / 124 supplied / 144 texto.
- Propuesto CAT 157: **200 / 342 / 124 / 147**.
- Delta: solo +3 prefijos de texto; sin app, sufijo ni supplied nuevo.

## Límites conocidos

- Sin muestra real 151, las novedades no se declaran VERIFIED_REAL.
- Server security seguirá parcial aunque llegue muestra real, salvo
  desbloqueo autorizado con servidor y dispositivo del perfil.
- No se probó importación en teléfono, conexión VPN ni login en vivo.
- Sin push ni despliegue desde este staging.
