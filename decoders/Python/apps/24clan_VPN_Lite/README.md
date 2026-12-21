# 24clan VPN Lite — catálogo y archivos .green

App: 24clan VPN Lite, paquete `net.tcodes.vpn`, versionCode 71, versionName 7.5.

## Método

- Descarga: `GET https://24clanvpn.com/updater/bf6d1060f2f2480eba5845c748c5b6`, sin cabeceras propias, sin parámetros, sin token ni autenticación.
- Descifrado: Base64 estándar → contenedor OpenSSL `Salted__` + salt de 8 bytes → EVP_BytesToKey/MD5 (1 iteración) con contraseña `mtscrypt` → AES-256-CBC-PKCS#7 → JSON UTF-8. Mismo cifrado que 24clan VPN Green 3.3; solo cambia el path del endpoint.

## Uso

```sh
pip install pycryptodome
python 24clan_VPN_Lite.py --url --summary
python 24clan_VPN_Lite.py --url -o catalogo.json
python 24clan_VPN_Lite.py respuesta_guardada.txt -o catalogo.json
```

Python 3.10+. `--output` guarda con modo 0600.

## Probado en vivo (2026-11-13)

El endpoint remoto responde HTTP 200 pero con solo 2 bytes (`AA`): el archivo está vaciado en el servidor desde marzo de 2026. No es un bloqueo de autenticación. El decodificador abre el catálogo integrado del APK (`assets/defconf`): v1.2, 14 servidores, 1505 tweaks. El endpoint del Green sigue activo (v1.5), así que el servidor está vivo.

## Pendiente

El catálogo remoto Lite no es recuperable hoy; el script funcionará sin cambios cuando el vendor republique el archivo en el mismo path.

## Archivos .green (revalidado 2026-12-20, misma build 7.5/71)

El manifest declara intents VIEW `file`/`content` `*/*` con
`pathPattern` `.*.green` y la importación usa la misma constante de
formato que 24clan VPN Green (Base64 + XXTEA modificado, delta
-1704280): `decode_profile()` en este script abre el perfil completo.
El sufijo `green` ya estaba registrado (nombre Green); no se duplica
formato ni conteo. Falta muestra `.green` real exportada por Lite;
verificación sintética de ida y vuelta 2026-12-20.

Sin esquema de texto propio (solo `file`/`content`, https de Play y
schemes de Firebase) y sin ruta cloud por código: nada que registrar.

## Revalidación CAT 164 (2026-12-20, sin desplegar)

Repetición exacta de la build ya integrada (7.5/código 71,
`net.tcodes.vpn`): icono byte-idéntico al registrado. Vivo exacto
(GET sin cabeceras propias, UA Apache-HttpClient): HTTP 200, 2 bytes
`AA`, sigue vacío; no es Play Integrity/AppCheck (solo PairIP de
licencia en el APK) ni autenticación. Incluido `assets/defconf`
v1.2: 14 servidores, 1505 tweaks, 19298 campos hoja, 0 sellados
(los certificados Base64 son configs OpenVPN en claro). Tarjeta
marcada parcial honesto mientras el vivo siga vacío; Pedro no envía
catálogo por canal. No repetir hasta build >71.
