# Pruebas de IZPH VPN PRO 6.2

Fecha: **2026-12-20**. CAT 161, actualización de tarjeta existente
(6.0/código 60 -> 6.2/código 62), sin push ni despliegue desde este
staging; el coordinador junta con Kays y mantiene CATALOG_VERSION 161.

## Original

- `.apks` suministrado: `base.apk` 26601883 bytes, SHA256
  `ecd48aa6531618b09001de31be170f442defee9d00958aef99f42e36ff38563a`,
  más splits arm64/es/xhdpi. Paquete `com.izphprov2.net`, nombre
  IZPH VPN PRO, 6.2/código 62, minSdk 24, targetSdk 36.
- Firma idéntica a 6.0: SHA1 `b54eb2646f84cafdab35d6c55bd7e01608cdd43d`.
- Icono `res/h/cc.png` byte-idéntico al publicado (156041 bytes,
  SHA256 `66ba9cb37ebf9c2ec8ea71bff78be16b886c794b2c13c9f6d40d9c36bb1442cb`):
  no se repone en el overlay.
- `libovpn3.so` arm64 9120072 bytes, SHA256
  `55ec50e56132d0d3d89b2fb7aadff97b319d4874fb2998db6d5dedca5975a599`.
- Strings LSParanoid (`q01.D`) resueltas por aritmética: la URL del
  actualizador sigue siendo `.../kiranoble/config/.../izph49` y la
  exportación/importación sigue exigiendo `izphvpnpro://`.

## Catálogos reales

| Muestra | Version | Servidores | Redes | Procesados / no vacíos | Hojas | Sellados |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Incluido `res/ae/e.js` | 3390 | 89 | 339 | 4078 / 2816 | 7843 | 0 |
| GET vivo `izph49` (x2 idéntico) | 3410 | 108 | 339 | 4348 / 2988 | 8262 | 0 |

Vivo: HTTP 200, 521260 bytes, SHA256
`12dc6f82932408a27835d6253075136dc6f0617061b4fdfee07744760fe118b1`,
JSON descifrado 353443 bytes. Modos no vacíos: 0=2248, 1=582, 2=158.
Sin Play Integrity/sesión/Keystore; no hace falta ZIP de teléfono.

## Archivo y texto

Sintético completo (oráculo Java independiente, modos 10/11/12):
perfil de servidor sellado como en la exportación 6.2, abierto por
`izphvpnpro://` y como bytes de archivo `.izph`, todos los campos en
claro. Falta muestra real exportada 6.2.

## Tests

- Python focalizados IZPH (catálogo, kind2, perfil sintético 62) y
  sintaxis Node del provider: ver expediente
  `analysis/com.izphprov2.net/62/RESULTS.md`.
- Fixtures solo sintéticas; ningún catálogo real ni credencial en Git.
