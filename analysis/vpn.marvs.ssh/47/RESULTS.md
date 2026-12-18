# Marvs SSH / T20-VPN — revisión de conexión

Estado: PARTIAL. Se conecta código aportado sin modificar su algoritmo ni atribuir una descarga remota nueva.

Registro detallado: [RESULTS.md](../../platform/supplied-integrations/2026-11-14/RESULTS.md).

Fuente y límites originales: [Marvs_SSH](../../../decoders/Python/apps/Marvs_SSH/README.md).

Reproducir la comprobación de importación y binding, sin red:

```bash
python analysis/platform/supplied-integrations/2026-11-14/tools/verify_provider.py marvs-ssh
```

Las pruebas de broker, worker aislado y regresión se ejecutan desde el expediente compartido. Las muestras faltantes y bloqueos se mantienen explícitos; esta comprobación no certifica al proveedor.

## Control administrativo del catálogo — 2026-11-14

El propietario confirma el catálogo incluido en APK; la muestra remota cambió de clave después de 1.9.28.1. No se repitió investigación criptográfica ni validación remota en esta revisión.

Catálogo desactivado por defecto, activable y desactivable desde el panel. La elección se persiste de forma independiente; cuando faltan broker/configuración, el estado técnico permanece no disponible. Las rutas de archivo y texto no se modifican.

Prueba reproducible: `node analysis/platform/supplied-integrations/2026-11-14/tools/check_catalog_controls.mjs`. Evidencia compartida: `analysis/platform/supplied-integrations/2026-11-14/generated/catalog-controls-proof.json`.


## Corrección 2026-12-17 — no hubo clave rotada (letra marcador)

Estado: catálogo en vivo verificado completo (sobre exterior + campos),
pendiente de despliegue; no se afirma nada en producción.

- Causa raíz: `Encrypt()` inserta una letra ASCII aleatoria en el
  índice 3 del Base64 tras codificar (longitud 1 mod 4), como ya
  trataban MM Tunnel y Marvs V2Ray. El análisis original no la retiró
  y concluyó rotación de clave.
- Evidencia (sin valores de credenciales): el cuerpo guardado
  `catalog_sample.b64` (416,145 B) abre con K1 al retirar el marcador
  (Version 4.87, 25 servidores, 248 redes, 1,764 sobres de campo); el
  cuerpo en vivo 2026-12-17 (480,949 B, SHA-256
  `39b04d60367f310630ff5e2ee2548b108253175dc1c668c051450cd936507841`)
  abre con K1 (Version 5.96, 31 servidores, 279 redes) y su JSON es
  byte-idéntico al plano previo del lote.
- Campos: sobres EO bajo K2. `decode_fields()` (nuevo, patrón
  Marvs V2Ray/Bee/MM) abrió 2,003/2,003 sobres únicos (2,009
  ubicaciones), 0 fallos, 46.7 s con workers=4 en sandbox 1.5 CPU.
  La red 276 ya viene en claro y se preserva. `SlowDNSKey` en claro es
  hex de 64 caracteres (parece sobre; no se re-descifra).
- Cambios preparados: marcador en `Marvs_SSH.py` y
  `Marvs_SSH_archivos.py`, `decode_fields()` + CLI `--fields`, rama
  `Marvs_SSH` en `supplied_bridge.py` (workers=4, decryptionStatus si
  hay fallos), retirada de `marvs-ssh` de `PENDING_CATALOGS`.
- HMAC/autenticación: el sobre es AES-256-GCM con AAD=salt (tag
  verificado en exterior y en cada campo); no hay HMAC separado ni
  autenticación de conexión VPN demostrada por esto. Transporte:
  POST HTTPS sin auth, como la app.
- Pendiente: muestra `.t20` real exportada (el marcador en archivos
  se infiere de `Encrypt()` y de las hermanas, sin muestra real);
  despliegue y prueba en dispositivo tras el push autorizado.
