# B SHIELD NET — 2.9 (29)

Paquete `xyz.bshieldnet.org`, base v2rayNG (`renz.javacodez.v2ray`) +
RENZ (`renz.javacodez.vpn`); proveedor fijo `bshield-net`.
Python >=3.10, `pycryptodome>=3.18.0`. No necesita APK, SO, Android
ni cuenta en runtime.

**Revalidado 2026-12-18: repetición.** El APKS de Play recibido
(`B_SHIELD_NET_2.9_20_cdhz.apks`; el `_20` no es el versionCode) es
el mismo build 2.9 / código 29 ya integrado desde CAT 99: seed/IV/salt
en `libovpn3.so` arm64 (0x27f4a8 / 0x27f4c8 / 0x27f488) sin rotación,
intent-filter `file` `.*\.bshield` + `content` en `BSHIELDNETMain`,
sin intent-filter de esquema, sin asset de catálogo, icono mismo arte
que el integrado. No repetir hasta build realmente más nueva.
Base de esta revalidación: CAT 144 `cdc34918` (184 apps / 329
formatos / 108 supplied), sin cambio de conteos, sin bump aquí.

## Rutas

| Entrada | Descifrado | Estado |
|---|---|---|
| Catálogo vivo (GET plano a GitHub raw) | Sobre modo 0 + escaneo genérico recursivo modos 0/1/2 | **Completo**: Version 7.34, 90 servidores, 792 redes, 4.891/4.891 campos, 0 sellados |
| Archivo `.bshield` | Modo 0 + escaneo genérico (`codec.decode_profile`) | Sintético verificado; **falta muestra real exportada** |
| Texto `bshieldnet://` / `bshield://` | Idem | Sintético verificado; **falta enlace real** (sin intent-filter; pegado en la app) |
| Nube / share por código | — | No existe que conectar; solo el catálogo público (Firebase/ads no son ruta de configs) |

El perfil `bshield` ya estaba en `decoders/Python/renz.py`
(semilla, IV, sal, URL, sufijo, esquemas); esta revalidación no
registra nada de nuevo. Solo refresca el decoder propio a escaneo
genérico estricto y cablea `.bshield` como override C8 y ambos
esquemas como dispatch explícito de texto (copias en
`overlay/shared/`), con la ruta C0 congelada como fallback de archivo.

## Método

Sobre exterior (modo 0): Base64 → AES-128-CBC (clave =
SHA-256(KEY_SEED)[:16], IV fijo, PKCS7) → XXTEA custom (delta
0x7A56D3E1, 6 + 52/n rondas) → restar 2 por byte → JSON.

Campos internos, escaneo genérico recursivo sin whitelist de nombres
(un campo futuro también abre), modo elegido por la forma del sobre:

- Modo 0 (3.717 ubicaciones vivas): mismo sobre que el exterior.
- Modo 1 (1.069): Threefish-256 bloques 32 B (tweak `(i, i*64)`,
  clave HKDF-SHA256) → AES-128-CBC (HKDF 16 B, IV fijo). El relleno
  de ceros se recorta solo hasta el siguiente límite AES y el
  padding PKCS7 valida; el pase laxo compartido se comía ceros
  legítimos del cifrado y dejaba sellado `Networks[601].Payload`.
- Modo 2 (105): XXTEA (PBKDF2-HMAC-SHA256, 100k) → AES-256-CBC
  (IV = primeros 16 B).

Un claro solo se acepta con padding, longitud XXTEA y UTF-8
imprimible estrictos. Parecidos planos (hex-64, UUID, puertos,
palabras, URLs, vacíos) quedan intactos y nunca se reportan
sellados. Un campo sellado queda codificado y se reporta en
`decryptionStatus` (parcial honesto); nada se quita ni se inventa.
El JSON de resultado es solo datos, sin APIs de descarga ni IDs.

## Fuentes comprobadas

Única URL del catálogo de este build:

`https://raw.githubusercontent.com/snapb/B-SHIELD-NET-2026/refs/heads/main/b_shield_net_2026`

Lectura pública 2026-12-18: **HTTP 200 dos veces, 911.896 bytes**
(sin salto final), SHA-256 `17975a39…`, blob byte-idéntico al del
2026-11-24, Version 7.34, 90/792, 4.891/4.891 campos (2.037 únicos),
0 sellados. El catálogo completo lleva credenciales de servidor:
no va a Git ni a fixtures; el vector dorado es sintético.

## Uso

```bash
python server_catalog_decoder.py --download
python server_catalog_decoder.py copia-catalogo.b64
python bshieldnet.py --fetch [--redacted]
python bshieldnet.py perfil.bshield
python bshieldnet.py --text 'bshieldnet://...'
python bshieldnet.py --self-test
```

`codec.py` expone `decode_catalog` / `decode_profile` /
`decode_fields` (documento + stats sin valores); `bshieldnet.py`
expone `run` / `run_text` / `fetch_catalog` / `redact_catalog`.
Sin créditos dentro del script ni del resultado.

## Cloud

- Tarjeta `bshield-net`, broker HTTPS fijo, bridge y control
  administrativo ya existían; sin cambios en esta revalidación.
- Icono launcher 192×192 ya integrado (44.744 bytes, SHA-256
  `d5c58895…`); mismo arte que `res/o/co.png` 240×240 de este APKS.
- Expediente: `analysis/xyz.bshieldnet.org/29/` y
  [pruebas](TESTING.md).
