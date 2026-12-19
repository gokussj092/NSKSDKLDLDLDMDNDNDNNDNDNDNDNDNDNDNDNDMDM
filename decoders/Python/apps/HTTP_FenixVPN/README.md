# HTTP FenixVPN 21.7

![HTTP FenixVPN](HTTP_FenixVPN.png)

Lectores Python independientes para `com.fenix.vpn`, versión **21.7**, código
**203** (minSdk 32, targetSdk 36). Actualización de la tarjeta existente
`http-fenixvpn` (19.4/código 181), no una app nueva.

| Entrada | Script | Resultado |
| --- | --- | --- |
| Catálogo de servidores descargado por la app | `server_catalog_decoder.py` | JSON completo; **303 servidores** observados (Version 1596) |
| Catálogo separado de perfiles de usuario | El mismo script con `--users` | JSON completo; **1 perfil** observado (Version 38) |
| Archivo importado `.sks` actual | `file_decoder.py` | Todas las entradas XML y XML original |
| Archivo `.sks` antiguo compatible con el importador | El mismo lector de archivos | DES binario → Java Properties XML |

## Qué cambió en 21.7

- **La fuente del catálogo de servidores rotó.** La fuente de 19.4 ahora
  sirve un aviso de actualización: Version 1598, un solo registro con los
  campos en texto plano («ACTUALIZA NUESTRA APP»). El lector apunta a la
  fuente rotada, verificada en vivo dos veces con cuerpo idéntico:
  Version **1596**, **303 servidores**, **2.150/2.150 campos abiertos,
  0 sellados**.
- El método no rotó: el asset incluido en 21.7
  (`assets/flags/config.png`, Version 1, 1 servidor, 10/10 campos) y el
  catálogo vivo abren con las recetas de 19.4 sin cambios de claves.
- El catálogo de usuarios no rotó: la fuente anterior sigue viva
  (Version 38, 1 perfil); el asset `assets/flags/usr.png` es idéntico al
  de 19.4.
- El icono es byte-idéntico al de 19.4 (431×426, SHA-256
  `bff1df78…`); no se sustituye.
- El código de 21.7 va protegido (KovSec: dex stub +
  `assets/protection/kov-sec.dat`), así que la rotación de fuente se
  identificó por el patrón público de repos del proveedor y se verificó
  descargando y descifrando el catálogo completo, no extrayendo la URL
  del binario protegido.

## Ejecución

Python 3.10 o posterior y PyCryptodome:

```bash
python -m pip install -r requirements.txt
python server_catalog_decoder.py > servidores.json
python server_catalog_decoder.py --users > usuarios.json
python server_catalog_decoder.py copia_cifrada.txt > catalogo.json
python server_catalog_decoder.py --stdin < copia_cifrada.txt > catalogo.json
python file_decoder.py configuracion.sks > configuracion.json
python file_decoder.py < configuracion.sks > configuracion.json
```

Sin archivo ni `--stdin`, el lector de catálogo consulta exclusivamente la
URL fija correspondiente. No admite una URL arbitraria ni sigue
redirecciones. Las copias locales y `run(data: bytes)` son siempre
operaciones sin red. La salida JSON va a stdout; los errores breves van a
stderr con un código de salida distinto de cero. El resultado es solo
datos: ninguna API de descarga viaja en el JSON.

## Métodos confirmados

### Catálogos

1. Base64 estándar → `WakkoDev` de 8 bytes, sal de 8 bytes y bloques
   cifrados.
2. Derivación MD5 encadenada: `D[i] = MD5(D[i-1] + passwordUTF8 + salt)`;
   los primeros 32 bytes forman la clave y los siguientes 16 el IV.
3. AES-256-CBC con PKCS#7 → JSON UTF-8 completo.
4. Los campos de cada servidor/usuario se descifran con Base64 URL-safe,
   IV prefijado de 16 bytes, clave UTF-8 truncada/rellenada a 32 bytes,
   AES-CBC y rotación inversa de cinco posiciones sobre caracteres UTF-16
   de Java.

La apertura de campos es un **escaneo genérico recursivo**, no una lista
blanca: todo valor con forma de sobre en cualquier parte del documento se
intenta; las claves planas conocidas (`Version`, `ReleaseNotes`, `Name`,
`serverType`, `tunnelType`, opciones BHTTP, `SshAuthMode`) se excluyen de
entrada. Un campo conocido de perfil que no abre (o que viene en texto
plano, como el aviso de actualización de la fuente anterior) se conserva
tal cual y se reporta en `decryptionStatus` (parcial honesto); ya no
tumba el catálogo completo. Se conservan las claves opacas originales,
los campos desconocidos, los valores vacíos y los tipos. No se combinan
servidores y usuarios ni se asignan credenciales por deducción.

### Archivos

21.7 conserva `ConfigImportFileActivity` (exportada, VIEW/BROWSABLE, sin
esquema ni mimeType en el manifiesto) y `ConfigExportFileActivity`. Las
recetas `.sks` de 19.4 se mantienen:

- **Actual:** tres segmentos
  `Base64(salt32).Base64(nonce12).Base64(cipher+tag16)`.
  PBKDF2-HMAC-SHA256, 1000 iteraciones, clave AES de 128 bits y AES-GCM
  sin AAD.
- **Antiguo:** DES-ECB/PKCS#5 sobre bytes binarios, con los primeros ocho
  bytes de la contraseña literal del importador.

El contenido descifrado es Java Properties XML; la salida incluye
`entries` ordenadas y `raw_xml` íntegro. La etiqueta GCM se verifica
antes de devolver contenido; un fallo GCM no intenta DES. **Sigue
faltando una muestra `.sks` real exportada** para certificar la ruta de
archivo de extremo a extremo; las pruebas usan vectores sintéticos de
las recetas recuperadas en 19.4.

### Texto y nube

Sin esquema de texto propio en el manifiesto de 21.7 (solo `https`/`sms`
de componentes genéricos) y sin ruta cloud de configuraciones que
conectar: nada que registrar. Firebase es mensajería/analítica.

## Integración y compatibilidad

El worker C8 selecciona este lector para `.sks` GCM/binario y conserva el
motor histórico de SocksIP para el sobre JSON con `d/v`; la elección
ocurre antes del descifrado y no hay reintento tras un fallo GCM. El
proveedor fijo `http-fenixvpn` actualiza su URL y agente a 21.7 en el
broker; `engine.py` marca el proveedor como parcial honesto cuando el
resultado trae `decryptionStatus.complete == false`. Sin cambio de
conteos: ni tarjeta, ni formato, ni supplied, ni texto nuevos. No se
tocaron `CATALOG_VERSION` (lo sube el coordinador una vez por entrega),
`switches.json`, `C0_FORMAT_MATRIX.csv`, `decoders.json` ni `android/`.

## Límites y evidencia

Entradas: 5 MiB para archivos y 8 MiB para catálogos. Salida: 8 MiB.
Profundidad máxima: 64. Se rechazan JSON duplicado/no finito, HTML
remoto, sobres incompatibles y declaraciones de entidades XML. CBC/DES
no aportan autenticidad: padding y estructura válidos no sustituyen un
MAC. Consulte [TESTING.md](TESTING.md) y [manifest.json](manifest.json).
No se incluyen el APK, las descargas reales ni credenciales del
proveedor en Git.
