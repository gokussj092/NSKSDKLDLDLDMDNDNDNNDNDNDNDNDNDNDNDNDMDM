# JetRoi — revisión de conexión

Estado: PARTIAL. Se conecta código aportado sin modificar su algoritmo ni atribuir una descarga remota nueva.

Registro detallado: [RESULTS.md](../../platform/supplied-integrations/2026-11-14/RESULTS.md).

Fuente y límites originales: [JetRoi](../../../decoders/Python/apps/JetRoi/README.md).

Reproducir la comprobación de importación y binding, sin red:

```bash
python analysis/platform/supplied-integrations/2026-11-14/tools/verify_provider.py jetroi
```

Las pruebas de broker, worker aislado y regresión se ejecutan desde el expediente compartido. Las muestras faltantes y bloqueos se mantienen explícitos; esta comprobación no certifica al proveedor.

## Control administrativo del catálogo — 2026-11-14

El propietario confirma el catálogo incluido en APK; la muestra remota cambió de clave después de 1.9.28.1. No se repitió investigación criptográfica ni validación remota en esta revisión.

Catálogo desactivado por defecto, activable y desactivable desde el panel. La elección se persiste de forma independiente; cuando faltan broker/configuración, el estado técnico permanece no disponible. Las rutas de archivo y texto no se modifican.

Prueba reproducible: `node analysis/platform/supplied-integrations/2026-11-14/tools/check_catalog_controls.mjs`. Evidencia compartida: `analysis/platform/supplied-integrations/2026-11-14/generated/catalog-controls-proof.json`.

## Corrección 2026-12-17 — letra marcador + clave nueva

Estado: catálogo nuevo verificado completo (sobre exterior +
campos), pendiente de despliegue; no se afirma nada en producción.

- Causa raíz doble: (1) `Encrypt()` inserta una letra ASCII aleatoria
  en el índice 3 del Base64 (longitud 1 mod 4) y el análisis original
  no la retiró, así que el cuerpo guardado `catalog_sample.b64`
  (822,913 B, SHA-256 `8699dcdc8c3b…`) sí abre con K1
  (Argon2id memory=8192 KiB): Version 1.88, 13 servidores, 493 redes,
  y sus 3,444 sobres de campo EO abren con K2, 0 fallos.
  (2) La app actualizada usa núcleo Go nuevo (verificado en el
  `libgojni.so` arm64 de AT NET VPN v1.11.27.1, misma familia
  StrongTeam): endpoint `/api/bcnetlitenew/`, cuerpo
  `hash=xsandokUpdatex`, claves nuevas de 32 B en `.rodata`
  0x365647 (viva, `decrypt()`/`Encrypt()`) y 0x365667
  (campos/archivos, `DO()`/`EO()`), Argon2id time=3,
  memory=1024 KiB, threads=1. Los valores de las claves viven solo
  en las constantes `KEY_*_NEW` del decodificador.
- Evidencia (sin valores de credenciales): el cuerpo en vivo
  guardado el 2026-12-17 (515,961 B, SHA-256 `7275a0335f88…`) abre
  con la clave viva nueva al retirar el marcador: Version 1.24,
  15 servidores, 500 redes; el JSON plano resultante es
  byte-idéntico al plano previo del lote (SHA-256 `80cecf278fb8…`).
- Campos: sobres EO bajo la clave de campos nueva. `decode_fields()`
  (nuevo, patrón Marvs V2Ray/Bee/MM/Marvs SSH, con exclusiones de
  falsos positivos verificadas: `SlowDNSKey` en claro es hex de 64
  caracteres y el token `V2rayUUID` dinámico/GCP es de 38/76
  caracteres) abrió 130/130 sobres únicos (130 ubicaciones),
  0 fallos.
- Cambios preparados: marcador + claves nuevas en `JetRoi.py` y
  `JetRoi_archivos.py`, `decode_fields()` + CLI
  `--fields/--fields-partial/--no-fields`, endpoint/cuerpo nuevos en
  `supplied-integrations.json`, rama `JetRoi` en
  `supplied_bridge.py` (workers=4, decryptionStatus si hay fallos),
  retirada de `jetroi` de `PENDING_CATALOGS`, manifiesto y README
  actualizados.
- HMAC/autenticación: el sobre es AES-256-GCM con AAD=salt (tag
  verificado en exterior y en cada campo); no hay HMAC separado ni
  autenticación de conexión VPN demostrada por esto. Transporte:
  POST HTTPS sin auth, como la app.
- Pendiente: versión de app actualizada de JetRoi/BC Net Lite sin
  registrar (el endpoint nuevo se infiere del `CU()` del núcleo
  nuevo en AT NET y del cuerpo guardado del lote); muestra `.bccnet`
  real exportada por la app actualizada; despliegue y prueba en
  dispositivo tras el push autorizado.
