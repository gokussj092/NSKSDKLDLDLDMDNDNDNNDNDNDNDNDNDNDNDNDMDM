# Pruebas reutilizadas

`tests/test_supplied_integrations.py` comprueba `jetroi` dentro de los 57 métodos. `cloud/web/tests/supplied-integrations.test.mjs` comprueba transporte y contratos. Comandos y límites: analysis/platform/supplied-integrations/2026-11-14/REPRODUCE.md y RESULTS.md. No se inventa un fixture del proveedor.

Corrección 2026-12-17: `tests/test_reg_jetroi.py` cubre el marcador
del índice 3, las claves nuevas (memory=1024 KiB), `decode_fields()`
con falsos positivos en claro preservados y la muestra guardada
`catalog_sample.b64` (K1, Version 1.88, 13/493). Sin red y sin
valores de credenciales.
