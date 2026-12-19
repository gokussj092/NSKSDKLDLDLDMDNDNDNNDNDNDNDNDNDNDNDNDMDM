# FlexNet — compatibilidad B42 y B46

**Reinvestigación 2026-11-01: 0/3 muestras v6 nuevas descifradas.**
FREE NET.flex, Free Internet³.flex y Uyu.flex comparten época offline;
ambos CLI requieren su clave autorizada y no producen JSON.
La ruta de apertura ya está en el DEX; no se recuperó un setup legítimo ni
una captura real. [Evidencia y requisito de cierre](../../../../docs/FLEXNET_V2_4_REINVESTIGACION_2026_11_01.md).

Actualización para FlexNet **V 2.4 / build 46**, conservando V 2.3 / B42 y los
formatos históricos. El nombre de carpeta/módulo B42 se mantiene para no romper
imports. El punto de entrada `decoders/Python/flex.py` admite `.flex`/`.flexnet`
v1–v7; los dos lanzadores `flexnet_b42.py` atienden v5/v6/v7 y los catálogos anteriores.
No se añade un proveedor remoto ni se modifica el catálogo Server VPN.

- v1–v4: se conservan los 30 materiales y el algoritmo existente.
- v5 offline de generación 1: conserva HKDF-SHA256 y las dos capas AES-GCM.
  En B46 ese contenedor interno se exporta dentro de v6.
- v5 online: admite mínimo build 46 y una clave de contenido autorizada.
- v6: abre AES-GCM con la clave autorizada del setup offline y después el v5
  offline interior. Esta clave de Android Keystore no está en el APK ni archivo.
- Campos protegidos `customSni`/`proxyPayload`: autentica FLXFLD, binding y GCM.
  `rawProperties` conserva todos los valores originales, incluidos los aliases.
  `protectedFields` contiene los campos reales y `decodedProperties` la vista
  completa con esos valores abiertos. La vista normalizada de `flex.py` usa
  los valores reales. Un binding/tag inválido produce error, sin usar el alias.

## Uso

Python >=3.10 y `pip install -r requirements.txt`. Desde la raíz del repositorio:

```bash
python decoders/Python/flex.py perfil_antiguo.flex
python decoders/Python/flexnet_b42.py perfil.flex --inspect
python decoders/Python/flex.py online.flex --file-key-file clave_contenido.bin
python decoders/Python/flexnet_b42.py online.flex --file-key-file clave_contenido.bin -o resultado.json
python decoders/Python/flexnet_b42.py online.flex --grant-capture captura_local.json -o resultado.json
python decoders/Python/flex.py offline_v6.flex --offline-key-file clave_setup.bin
```

Las claves son 32 bytes binarios o 64 caracteres hexadecimales. Son claves
legítimas de esa exportación/setup, no contraseñas adivinadas ni el `wrappedGrant`.
`run(data, file_key=...)` y `run(data, offline_key=...)` aceptan los mismos datos.
El script es offline y no fabrica identidades, retos o concesiones del servidor.
Los imports, rutas Cloud existentes, catálogos FBS1/RSA y extensiones se mantienen.

`--grant-capture` y `run(data, grant_capture=capture_bytes)` admiten una concesión
de 117 bytes ya desenvuelta durante una importación autorizada. Comprueban el
archivo exacto, reto, build y operación antes de GCM; no aceptan `wrappedGrant`.
El observador y los pasos están en
[recuperación B46](../../../../docs/FLEXNET_V2_4_AUTHORIZED_IMPORT.md).
La captura necesita un Android instrumentable; aún no se ha probado en un
dispositivo ni se han descifrado las dos muestras reales. Las pruebas locales
usan JDK, el bloque nativo aislado y mocks del observador.

Para v6, el observador también puede copiar el v5 interior que la llamada
original de la app abre con Keystore. `flexnet_collect_grant.py --offline-inner`
lo autentica por completo y guarda un `.flex` local que este lector ya admite.
El host no verifica por separado el tag exterior v6 sin su clave. La nueva
[muestra v6 real](../../../../docs/FLEXNET_V2_4_V6_SAMPLE.md) sigue pendiente de
esa captura; devuelve `OFFLINE_KEY_REQUIRED`.

**Muestra recibida `free (1).flex`:** FLXCFG v5 online, mínimo B46, 1388 bytes.
Ahora se reconoce correctamente, pero **su contenido sigue sin recuperarse**:
falta su clave de contenido del flujo oficial de autorización. Devuelve
`ONLINE_AUTH_REQUIRED`, sin JSON parcial. La compatibilidad criptográfica nueva
se comprueba con vectores JDK sintéticos y una ejecución del campo nativo ARM64;
no se presenta esta muestra real como descifrada. Ver `TESTING.md` y
[el análisis B46](../../../../docs/FLEXNET_V2_4_B46.md).

## V 2.5 / build 55 (2026-12-18)

Paquete nuevo `com.flexnetmrx.tunnel` (antes `com.flexnet.tunnel`),
`libvpnbridge.so` arm64 byte-idéntico al de B46, así que raíz de wrapping,
materiales legacy y contraseña de catálogo no rotaron. `CLIENT_BUILD` sube a
55 para aceptar exportaciones con mínimo build 55; v1-v6 y campos protegidos
sin cambios de formato.

Catálogo incluido `assets/builtin_servers.dat` (FBS1) verificado completo:
`serversVersion builtin-tls-20261008-1`, 7 servidores, 184 campos hoja,
0 sellados, todos los campos expuestos sin whitelist.

Catálogo vivo protegido: **solo local / atestación de dispositivo** (sin Play
Integrity en el APK; enrollment + hardware attestation + clave RSA creada
para esa petición autorizada, sobre TLS fijado). No se crea tarjeta supplied
de servidor: según la regla del operador, ese catálogo se envía por el canal.
Archivo `.flex`/`.flexnet` y texto `flex://`/`flexnet://` ya estaban
registrados; la nube de importación/exportación existe en la app y sigue sin
conectarse (falta enlace/ID real). Falta muestra `.flex` real exportada por
V 2.5.

## FLXCFG v7 (2026-12-19)

v7 es el mismo sobre exterior de 45 bytes que v6 (magic, modo 1, suite 1,
build mínimo, id de época de 16 bytes, nonce GCM de 12 bytes, longitud,
AES-256-GCM con AAD = cabecera) y envuelve el mismo contenedor v5 offline.
Lo que cambia es la época: v6 usa la clave de setup
`flexnet.offline.epoch.<id>` y v7 la clave **ordinary**
`flexnet.ordinary.epoch.<id>`, aprovisionada por el servidor tras el registro
firmado del dispositivo y guardada no exportable en Android Keystore. Sin esa
clave autorizada el lector reconoce el archivo y devuelve
`OFFLINE_KEY_REQUIRED` (antes: `UNSUPPORTED_VERSION`); con `--offline-key-file`
de 32 bytes abre v7 y el v5 interior completo. La muestra real v7 recibida
(1361 bytes, build mínimo 53) queda sellada sin la clave de su dispositivo:
cabecera y longitudes verificadas, contenido no recuperado.
