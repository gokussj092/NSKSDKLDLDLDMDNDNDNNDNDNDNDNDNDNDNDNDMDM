# RESULTS — revalidación 2026-12-18

| Vía | Estado | Evidencia |
|---|---|---|
| Catálogo vivo | CONNECTED, completo | GET plano 200 dos veces, 911.896 B, SHA-256 `17975a39…`, blob byte-idéntico al de 2026-11-24; Version 7.34, 90 servidores / 792 redes, 4.891/4.891 campos (modo0 3.717, modo1 1.069, modo2 105; 2.037 únicos), 0 sellados |
| Archivo `.bshield` | VERIFIED_SYNTHETIC | Intent-filter `file`/`content`; round-trip sintético + campos internos genéricos; falta muestra real exportada |
| Texto `bshieldnet://` / `bshield://` | VERIFIED_SYNTHETIC | Sin intent-filter (pegado en app); round-trip sintético; falta enlace real |
| Nube / share | NOT_APPLICABLE | Sin ruta cloud que conectar en el APK |
| Icono | VERIFIED | `res/o/co.png` 240×240, mismo arte que el integrado 192×192 (44.744 B) |

Tests: `tests/test_bshieldnet.py` 9/9 (genérico
futuro/sellado/parecidos, regresión modo 1 con cifrado terminado
en `0x00`, round-trip archivo/texto, worker aislado, vector
dorado, manifest/registros 329/108) y `--self-test` de
`bshieldnet.py`. Conteos sin cambio: 184 apps / 329 formatos /
108 supplied. Parcial honesto solo por muestra real pendiente;
no repetir hasta build realmente más nueva o muestra real.
