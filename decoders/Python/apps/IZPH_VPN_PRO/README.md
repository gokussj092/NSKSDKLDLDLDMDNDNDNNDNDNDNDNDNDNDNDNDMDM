# IZPH VPN PRO 6.2 (62)

Paquete `com.izphprov2.net`. Actualización de la tarjeta existente
`izph-vpn-pro` (antes 6.0/código 60), sin cambio de conteos ni de rutas:
archivo `.izph`, texto `izph://` e `izphvpnpro://`, nube/catálogo vivo ya
conectados. Icono byte-idéntico al de 6.0 (`res/h/cc.png`, 512x512,
156041 bytes). No modifica Android ni crea extensiones (`.js`/`.rj` no se
registran globalmente).

## Fuente y descarga real

`https://raw.githubusercontent.com/kiranoble/config/refs/heads/main/izph49`

Es la URL literal del actualizador activo de 6.2 (`IZPHPROMain.M()`,
Volley `StringRequest` GET sin cabeceras personalizadas ni Authorization,
resuelta del literal LSParanoid `q01.D`). Sin Play Integrity, sesión ni
Keystore: Pedro no tiene que enviar el catálogo por el canal.
`IZPH VPN PRO/6.2` identifica a la herramienta (agente del broker y de la
CLI), no es un agente personalizado del APK.

GET real 2026-12-20, dos veces byte-idéntico: **HTTP 200**, **521260
bytes**, SHA256
`12dc6f82932408a27835d6253075136dc6f0617061b4fdfee07744760fe118b1`.
Catálogo vivo **Version 3410 / 108 servidores / 339 redes**, descifrado
completo con el lector existente: 4348 campos de esquema procesados,
2988 no vacíos (modo0=2248, modo1=582, modo2=158), 8262 campos hoja,
**0 sellados** (el único resto tipo Base64 son las PubKey SlowDNS en
claro, hex de 64). JSON renderizado 353443 bytes, solo datos descifrados.
`ServerHTTP` y `DNSServerHost` siguen vacíos en todas las entradas;
`CustomV2RAYPayload`/`CustomV2RAYProxy` (35 redes) también vacíos.

Asset incluido nuevo `R.raw.servers` (`res/ae/e.js`, 507352 bytes):
Version 3390, 89 servidores, 339 redes, 4078 procesados, 2816 no vacíos,
7843 campos hoja, 0 sellados. `servers_old` (`res/ae/f.rj`) es
byte-idéntico al incluido de 6.0 (Version 1000.0.1208, 60/110).

## Archivo y texto

La exportación 6.2 escribe `izphvpnpro://<JSON de servidor cifrado modo0>`
y la importación (archivo o texto) exige ese prefijo; el contenido del
archivo `.izph` es el mismo texto. Perfil sintético completo verificado
(Name modo0, ServerIPHost modo1, Username/Password modo2) por ambas
rutas. **Falta muestra real exportada 6.2** (también faltaba de 6.0).

## Método

Sin cambios frente a 6.0: primitivas históricas de `../../izph.py`
(modo0 AES128-CBC+XXTEA, modo1 Threefish256+AES128-CBC, modo2
XXTEA+AES256-CBC/PBKDF2) y mapas explícitos de campos del lector de
catálogo. Ver la descripción completa en el historial de esta carpeta y
en `manifest.json`/`TESTING.md`. No hay secreto de descarga que
provisionar ni env nuevas.

## Uso

```sh
python -m pip install -r requirements.txt
python server_catalog_decoder.py --download
python server_catalog_decoder.py copia-catalogo.enc
python server_catalog_decoder.py --stdin < copia-catalogo.enc
```

`run(data: bytes) -> str` no usa red. Python>=3.10 y PyCryptodome.
Para usar la carpeta fuera del checkout conservar `../../izph.py`,
`../HTTP_FenixVPN/codec.py` y `field_names.json`.
