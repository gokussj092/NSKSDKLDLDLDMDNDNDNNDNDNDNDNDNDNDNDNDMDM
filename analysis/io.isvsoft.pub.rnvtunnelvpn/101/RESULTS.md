# RNV Tunnel VPN — revisión de conexión

Estado: PARTIAL. Se conecta código aportado sin modificar su algoritmo ni atribuir una descarga remota nueva.

Registro detallado: [RESULTS.md](../../platform/supplied-integrations/2026-11-14/RESULTS.md).

Fuente y límites originales: [RNV_Tunnel_VPN](../../../decoders/Python/apps/RNV_Tunnel_VPN/README.md).

Reproducir la comprobación de importación y binding, sin red:

```bash
python analysis/platform/supplied-integrations/2026-11-14/tools/verify_provider.py rnv-tunnel-vpn
```

Las pruebas de broker, worker aislado y regresión se ejecutan desde el expediente compartido. Las muestras faltantes y bloqueos se mantienen explícitos; esta comprobación no certifica al proveedor.

## Control administrativo del catálogo — 2026-11-14

Clave remota pendiente de analizar en una app actualizada, según confirmación del propietario. No se repitió investigación criptográfica ni validación remota en esta revisión.

Catálogo desactivado por defecto, activable y desactivable desde el panel. La elección se persiste de forma independiente; cuando faltan broker/configuración, el estado técnico permanece no disponible. Las rutas de archivo y texto no se modifican.

Prueba reproducible: `node analysis/platform/supplied-integrations/2026-11-14/tools/check_catalog_controls.mjs`. Evidencia compartida: `analysis/platform/supplied-integrations/2026-11-14/generated/catalog-controls-proof.json`.


## Addendum 2026-12-17 — clave rotada

Catálogo en vivo verificado en `api/rnvtunnelnew/` (POST, mismo método familia AT NET v1.11.27.1): Version 4.32, 27 Servers, 503 Networks, todos los campos internos abiertos. El APK nuevo de RNV no estaba en el lote; este expediente sigue en build 101 hasta comprobarlo. Detalle en `analysis/com.technore.atnetvpn/106/`.
