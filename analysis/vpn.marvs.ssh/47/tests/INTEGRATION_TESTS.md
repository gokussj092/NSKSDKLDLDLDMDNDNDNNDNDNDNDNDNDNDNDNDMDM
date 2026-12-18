# Pruebas reutilizadas

`tests/test_supplied_integrations.py` comprueba `marvs-ssh` dentro de los 57 métodos. `cloud/web/tests/supplied-integrations.test.mjs` comprueba transporte y contratos. Comandos y límites: analysis/platform/supplied-integrations/2026-11-14/REPRODUCE.md y RESULTS.md. No se inventa un fixture del proveedor.


## 2026-12-17 — marcador + campos

`tests/test_marvs_ssh_t20.py` (sintético + muestra guardada, sin red ni
valores de credenciales): orden de candidatos con marcador en índice 3,
apertura de `catalog_sample.b64` con K1 (Version 4.87, 25/248),
round-trip sintético con marcador, `decode_fields()` sintético
(estricto/leniente, red en claro preservada, sin valores en errores),
ruta completa `supplied_bridge.catalog("marvs-ssh", ...)` sintética y
ausencia de `marvs-ssh` en `PENDING_CATALOGS`.
