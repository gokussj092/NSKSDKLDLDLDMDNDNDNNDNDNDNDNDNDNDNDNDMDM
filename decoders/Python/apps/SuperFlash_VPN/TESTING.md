# Comprobacion puntual - SuperFlash VPN 187.0.1

Fecha: 2026-12-20. Descarga real como la app (GET, Accept octet-stream,
UA Dalvik; con UA Python el host nuevo responde 403).

| Fuente | Bytes | Version | Registros | Hojas / no vacias | Sellados |
| --- | ---: | --- | ---: | ---: | ---: |
| gen.spei.click servidores | 411783 | 3 | 267 | 3750 / 3040 | 0 |
| GitHub usuarios (anterior) | 1233 | 5 | 1 | 8 / 8 | 0 |
| asset servers.sv5c 187 | 410383 | 1 | 267 | 3750 / 3040 | 0 |
| asset users.sv5c 187 | 1233 | 1 | 1 | 8 / 8 | 0 |
| gen.spei.click usuarios | - | - | HTTP 404, sin catalogo publicado | - | - |
| GitHub servidores (anterior, control) | 411813 | 32 | 267 | 3750 / 3040 | 0 |

Firma Ed25519 y tags de todos los registros verificados por el decoder
existente sin cambios de cripto; JSON solo datos descifrados, sin APIs de
descarga ni IDs de anuncios. SHA-256 servidores nuevo
99ba5ae80721ed2c6180e25af88d1d7fa10907fc17d446904aca057835c39b60.

Tests locales: `python -m unittest tests.test_superflash_vpn -v` y
`node --test cloud/web/tests/server-vpn-catalog.test.mjs` en overlay
sobre la base remota. Sin push ni despliegue en esta staging.
