# Pruebas Halcon1442

- `python -m unittest discover -s tests -p test_halcon_r_net.py -v`: sintéticas
  con secreto de 64 y base de contraseña de 128 caracteres, bundle con
  timestamp, sobre guardado con `SPDECODE_HALCON_TIMESTAMP` y vector
  legado 1391 (129 caracteres) conservado.
- `node --test cloud/web/tests/halcon-r-net.test.mjs`: firma v2, cuerpo y
  cabeceras de integridad, bundle `{kind,timestamp,body}`, DNS privado,
  redirección, HTML, sin reintento del POST firmado y contrato worker.

Prueba real separada (2026-12-19): dos POST v2 firmados en vivo,
HTTP200/2.316.792 bytes cada uno, sobres distintos por timestamp y mismo
documento descifrado completo **928/324 servidores, 4.870 campos hoja,
0 sellados**; un tercer POST reusando timestamp devolvió
`Request Expired or Replayed`. Backup GitHub HTTP404. No se guardan
datos reales en fixtures ni Git. Node directo/VPS y Android pendientes
de la prueba tras desplegar; sin desplegar en CAT 159.
