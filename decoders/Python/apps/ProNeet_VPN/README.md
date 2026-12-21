# ProNeet VPN 27.11

Paquete `com.proneet.vpn`, build 96 (actualización CAT 164, misma tanda sin
desplegar; antes build 88). Lector de los catálogos de modo usuario y modo
token, registrado en el worker `proneet-vpn`.

**Estado remoto del 2026-12-20 (build 96):** la URL de usuario ya publica el
catálogo vivo completo **Version 1.0.1, 26 servidores, 1.172 campos hoja,
598 campos procesados, 0 sellados**; la URL de token sigue devolviendo un
único byte `0A`. La ficha se habilita como **parcial honesto** («(Parcial)»):
el broker descarga ambas fuentes como la app (`ConfigUpdate` siempre pide
las dos) y el sobre marca `complete:false` +
`decryptionStatus.missingSources:["token"]`. Si token publica, el mismo
sobre pasa a completo sin cambio de código. Sin Play Integrity.

Requisitos: Python 3.10+ y PyCryptodome 3.23.0. Conservar `codec.py`,
`../HTTP_FenixVPN/codec.py` y `../HTTP_FenixVPN/field_names.json` al copiar fuera
del repositorio. No requiere APK, Android o bibliotecas nativas para ejecutarse.

```bash
python server_catalog_decoder.py copia-cifrada > catalogo.json
python server_catalog_decoder.py --stdin < copia-cifrada > catalogo.json
python server_catalog_decoder.py --usuario > usuario.json
python server_catalog_decoder.py --token > token.json
python server_catalog_decoder.py --all > catalogos.json
```

`--usuario` descarga y abre el catálogo vivo; `--token` termina con código 1
mientras esa fuente siga en blanco; `--all` (y sin argumentos) empaqueta
ambas y devuelve el resultado parcial honesto. Los errores van a stderr.
`run(data: bytes) -> str` es offline; acepta una copia cifrada individual o
el sobre dual de `pack_catalogs(usuario,token)`. La salida dual conserva cada
versión bajo `catalogs.usuario` / `catalogs.token`, con `provider` y
`complete:true` únicamente si ambos documentos se abren; una fuente en
blanco se reporta en `decryptionStatus.missingSources` con
`complete:false`, y una fuente no blanca inválida sigue fallando cerrada.
Entrada/salida/sobre limitados a 8 MiB, sin límite por número de servidores.

Fuentes recuperadas de `ConfigUpdate`, seleccionadas por `Settings.isUserMode`:

- Usuario: `https://raw.githubusercontent.com/ProNeet-27/ProNet/refs/heads/main/MODO%20USUARIO`
- Token: `https://raw.githubusercontent.com/ProNeet-27/ProNet/refs/heads/main/MODO%20TOKEN`

El CLI valida TLS, usa timeout y rechaza redirecciones, HTML y respuestas
vacías/excesivas. No admite una URL arbitraria por argumentos.

`AESCrypt.convertCustomToBase64` transforma los índices 0–64 de
`!?-=∆×÷ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/` a
Base64 estándar, incluido el padding personalizado en el índice 64. Los símbolos
restantes de la constante Java no son válidos. Después aplica AES-256-CBC,
IV cero, PKCS5/PKCS7 y clave SHA-256 de `Proneet` en UTF-8. Los campos de
`LoadConfig` usan la misma receta con SHA-256 de `Key: =Kenova_code`.

Los 23 campos confirmados son `ServerUser`, `ServerPass`, `ServerIP`,
`ServerPort`, `ProxyIP`, `ProxyPort`, `SSLPort`, `Payload`, `SNI`, `Slowchave`,
`Nameserver`, `Slowdns`, `udpserver`, `udpauth`, `udpobfs`, `udpbuffer`,
`udpdown`, `udpup`, `v2rayJson`, `serverktun`, `portktun`, `userktun`, `passktun`.
Se conservan nombres, banderas, tipos, vacíos, duplicados y campos desconocidos.
Los campos internos con JSON mantienen su tipo string. No se aplican filtros
de selección de la app ni se omiten registros de otros protocolos.

El modo token sustituye credenciales por valores de dispositivo al conectarse
en Android. Este lector devuelve los valores almacenados en el catálogo; no
genera una identidad de dispositivo ni realiza una conexión VPN.

Catálogos reales incluidos en build 96: **25 servidores usuario / 23 token**,
ambos versión **1.0.0** (assets refrescados frente a build 88, mismos
conteos de campos: 575/266 y 529/306 procesados/no vacíos, 0 sellados).
Son recuentos por modo, no una afirmación de 48 servidores distintos.
Ver [TESTING.md](TESTING.md). No hay ruta de archivo exportado, esquema de
texto ni nube de configuraciones: sin sufijo ni prefijo registrable, falta
muestra real si algún día exporta perfiles.
