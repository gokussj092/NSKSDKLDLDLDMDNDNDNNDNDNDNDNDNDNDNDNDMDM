# Halcon R Net / HALCON RAMOS Conectividad

Paquete `com.halcon.connect`, versión 5.0.6/build1442. ID estable `halcon-r-net`.
Catálogo remoto real **928 / 324 servidores**, HTTP200/2.316.792 bytes cifrados,
completo y autenticado con AES256-GCM (4.870 campos hoja, 0 sellados).
Las propiedades de cada registro y los campos desconocidos se conservan;
no se hacen peticiones a los servidores VPN individuales ni a APIs de
VIP, pagos o recompensas.

Build1442 rotó el actualizador a la ruta v2 del mismo panel: POST firmado
por timestamp (SHA256(timestamp+secreto), secreto rotado de 64 caracteres)
con campos/cabeceras de integridad que la app rellena con su token Play
Integrity; el servidor responde completo también con el estado de error
que la propia app envía cuando no obtiene token (verificado en vivo dos
veces, mismo documento). Reusar un timestamp firmado devuelve
`Request Expired or Replayed`: nunca reintentar el POST firmado.
El fallback de GitHub sigue devolviendo 404 y no se usa para simular
éxito. No hay formatos de archivo/texto de configuración ni nube de
configs en 5.0.6: el único esquema propio (`halconconnect://mercadopago`)
es retorno de pago, y compartir/exportar es solo de registros (logs).

La primitiva sigue siendo símbolos de bloque→bytes Base64→
nonce12/ciphertext/tag16; SHA256(password UTF8)→AES256-GCM sin AAD.
La contraseña rotó a fragmento(64)+huella-certificado-mayúscula(64)+
timestamp decimal de la petición firmada, así que el broker empaqueta
`{kind, timestamp, body}` para el worker offline. Ningún valor secreto
se incrusta en Git ni Android.

## Uso

Proveer en el entorno privado las dos variables del despliegue (valores
nuevos de build1442, distintos de los de 1391):

| Variable | Consumidor | Uso |
| --- | --- | --- |
| SPDECODE_HALCON_REQUEST_SECRET | Web/Python CLI | Firma del POST v2 (64 caracteres) |
| SPDECODE_HALCON_CATALOG_PASSWORD | Worker Halcon; Web comprueba configuración | Base fragmento+huella (128 caracteres); el timestamp se añade por petición |

Compose pasa ambas a web y solo la contraseña de contenido al worker; engine.py
la reenvía únicamente al subproceso allowlisted Halcon. No viajan a otros
decodificadores, sesiones de usuario, resultados ni catálogo público.

```bash
python decoders/Python/apps/Halcon_R_Net/server_catalog_decoder.py
SPDECODE_HALCON_TIMESTAMP=<ts> python decoders/Python/apps/Halcon_R_Net/server_catalog_decoder.py /ruta/privada/catalog.enc
python decoders/Python/apps/Halcon_R_Net/server_catalog_decoder.py --stdin < /ruta/privada/bundle.json
```

La salida contiene perfiles privados: redirigirla a un archivo0600 fuera de Git.
Las credenciales faltantes fallan antes de red. No se siguen redirecciones ni se
aceptan URLs del cliente. El broker Node mantiene validación DNS pública y TLS.

## Validación y despliegue

[Expediente obligatorio](../../../../analysis/com.halcon.connect/1442/ANALYSIS.md)
con scripts reales, dependencias y evidencia sanitizada.
[Pruebas](TESTING.md). El icono 192x192 es byte-idéntico al de 1391
(SHA256 859825df…), sin cambio. CAT 159, sin desplegar: al desplegar hay
que sustituir los dos valores env por los de build1442 (ZIP privado del
operador); con los valores viejos el POST v2 y el sobre fallan.
