# Validación — HTTP FenixVPN 21.7

## Fuente analizada

- Paquete: `com.fenix.vpn`; versionName `21.7`; versionCode `203`;
  minSdk 32, targetSdk 36 (aapt2 dump badging/xmltree).
- APKS de Play: `HTTP_FenixVPN_21.7_0_bv9j.apks`, 70.844.606 bytes;
  SHA-256 `8972f18be425b186948fcf2dc4491d67b530b9e7a0d416baec08af73ec4ec8c1`
  (base + splits arm64/es/xhdpi).
- `base.apk`: 47.178.843 bytes; SHA-256
  `7a96a048d676be93377cc8bbf30a0f1fcb1361b4e7d317b10806a487b1abdf13`.
- Icono `split_config.xhdpi.apk:res/drawable-xhdpi-v4/ic_launcher.png`:
  **431 × 426**, **89.926 bytes**, SHA-256
  `bff1df78ea9249243edb055e86f75d23b31412045c7fdd809a4bfbd2d615ddd1`,
  byte-idéntico al publicado desde 19.4; no se sustituye.
- Código protegido con KovSec (dex stub de ~55 KB en total +
  `assets/protection/kov-sec.dat` de 14.325.640 bytes): no se extrajo
  ninguna URL ni clave del binario protegido. La rotación de fuente se
  identificó por el patrón público de repos del proveedor (el repo más
  reciente, creado 2026-12-13, con push el día de la comprobación) y se
  verificó por descarga y descifrado completos.

## Catálogos reales (2026-12-18)

Solo GET públicos fijos, sin cabeceras de integridad/firma/auth, sin
sesiones ni conexiones VPN. Las respuestas y resultados completos se
mantienen fuera del repositorio.

| Fuente | Bytes cifrados | Perfiles | Campos abiertos | Sellados |
| --- | ---: | ---: | ---: | ---: |
| Servidores vivos (fuente rotada), 200 ×2 idéntico | 394.176 | 303 (Version 1596) | 2.150/2.150 | 0 |
| Servidores fuente anterior 19.4, 200 | 408 | 1 aviso (Version 1598) | 0/3 | 3 reportados |
| `assets/flags/config.png` (21.7) | 1.216 | 1 (Version 1) | 10/10 | 0 |
| Usuarios vivos (fuente sin rotar), 200 | 576 | 1 (Version 38) | 6/6 | 0 |
| `assets/flags/usr.png` (idéntico a 19.4) | 556 | 1 (Version 1) | 6/6 | 0 |

Hashes SHA-256 de las respuestas cifradas:

- Servidores vivos: `f6c034ea6e48cf17ab4e217bde7046ffdc325a6c7bb87d652012f15ad4c11b94`.
- Aviso fuente anterior: `bc27654dde11a54df7bdec13600406cc40720cae3f96a793907dac610ab39581`.
- Asset servidores: `e4ebfbc09375435db31b641a41a26187a2d80605742b3f077bf639bc29fc74bd`.
- Usuarios vivos: `87cda3dc57d0ca08f84caeec7b461d712656c6a8c35897cb7da37861293296b1`.
- Asset usuarios: `7decd9b374d8b1e4b341bec3dfc72aa0fac1780192c79d0f8afd25ea2ce76840`.

El aviso de la fuente anterior («ACTUALIZA NUESTRA APP») ya no tumba el
lector: sus 3 campos en texto plano quedan reportados en
`decryptionStatus` (`complete: false`, `unresolvedFields: 3`) y el
worker lo marca parcial honesto. Los repos intermedios del proveedor
también sirven el mismo aviso de 408 bytes; el único catálogo completo
vigente es el de la fuente rotada.

Sin Play Integrity en el manifiesto y con GET público 200 completo dos
veces: el catálogo no está gateado ni es solo-local; no hace falta que
nadie descargue ni envíe el catálogo por el canal.

## Archivos, texto y nube

- `.sks`: 21.7 conserva `ConfigImportFileActivity` (exportada,
  VIEW/BROWSABLE, sin esquema/mimeType) y `ConfigExportFileActivity`.
  Recetas GCM/DES de 19.4 sin cambio; vectores sintéticos verdes.
  **Falta muestra `.sks` real exportada** de 21.7 (y de 19.4).
- Texto: sin esquema propio en el manifiesto; nada que registrar.
- Nube: sin ruta cloud de configuraciones que conectar.

## Pruebas

```bash
python -m unittest tests.test_http_fenixvpn -v
```

Vectores dorados sintéticos de 19.4 (`tests/golden/fenix_vectors.json`)
siguen pasando byte a byte con el escaneo genérico, incluidos los
literales desconocidos con forma de Base64, que se preservan. Casos
nuevos: campo conocido sellado reportado sin tumbar el catálogo, sobre
desconocido anidado que abre, y aviso de actualización parcial honesto.
Las pruebas automatizadas no consultan los servicios reales; las
cantidades vivas son evidencia fechada, no expectativa fija de CI.
