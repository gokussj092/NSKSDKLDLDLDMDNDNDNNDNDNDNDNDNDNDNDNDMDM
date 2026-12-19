# RESULTS — PPH GOOD VPN 1.7.4 (versionCode 77)

Fecha: 2026-12-18. Python 3.12 stdlib, sin red en tests.

| Vía | Estado | Evidencia |
|---|---|---|
| catalog | VERIFIED | Vivo Version 7.6: 39 servidores / 18 redes, 262/262 campos cifrados no vacíos, 0 sellados, dos descargas idénticas (67.532 B, `596cf3d0…`). Incluido Version 1.0: 3/3, 29/29, 0 sellados. URL/claves 1.7.2 muertas/rotadas (404 ×2; asset no abre con clave vieja), respaldo viejo verificado sintético. |
| files | VERIFIED_SYNTHETIC | Catálogo crudo, JSON descifrado, campo suelto, Parser -18 y Parser AES (vector cruzado con PyCryptodome y FIPS-197). Sin sufijo registrable; falta muestra real (no hay exportación propia). |
| text | NOT_APPLICABLE | Sin esquema propio; genéricos v2ray ya cubiertos. |
| cloud | NOT_PRESENT | Sin referencia cloud que conectar. |

Tests: `tests/test_pph_good_vpn.py` 6/6 OK; self-test catálogo
14/14; self-test archivos 10/10; CLI `--url` en vivo 7.6 39/18 sin
`decryptionStatus` y sin APIs/anuncios en la salida. Negativos:
clave incorrecta no abre, Base64 inválido rechazado, sellado
reportado y conservado, padding AES inválido rechazado.

Pendiente: nada de operador (sin env/token). Muestra real de archivo
solo si Pedro exporta algo de la app; no hay formato propio que pedir.
