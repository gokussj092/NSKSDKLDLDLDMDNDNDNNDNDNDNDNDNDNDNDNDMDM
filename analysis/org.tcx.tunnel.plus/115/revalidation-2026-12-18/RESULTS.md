# RESULTS — revalidación 2026-12-18

| Vía | Estado | Evidencia |
|---|---|---|
| Catálogo vivo | FAILED (muerto) | GET plano a la URL histórica: HTTP 404, 14 B, dos veces + CLI decoder exit 2. Sin Version/servidores/redes vivos |
| Archivo `.tcx` | VERIFIED_SYNTHETIC | Round-trip sintético exacto + campos internos; falta muestra real exportada |
| Texto `tcxtunnelplus://` | VERIFIED_SYNTHETIC | Pegado en app, sin intent-filter; falta enlace real |
| Nube | NOT_APPLICABLE | Sin share por código/cuenta en el APK |
| Icono | VERIFIED | `res/i/c8.png` 240×240, mismo arte que el icono integrado 512×512 |

Tests: `tests/test_tcx_tunnel_plus.py` (genérico/sellado/parecidos,
catálogo sintético, round-trip `.tcx`/texto/`custom_payload.json`,
manifest/registros) y `--self-test` de ambos decoders. Conteos sin
cambio: 184 apps / 329 formatos / 108 supplied (FILE_ONLY, sin
tarjeta). Parcial honesto, no repetir hasta build realmente más nueva,
muestra real o catálogo revivido.
