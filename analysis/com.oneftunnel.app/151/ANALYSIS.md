# ANALYSIS — 1FTunnel 0.7.25 (`com.oneftunnel.app`, code 151)

- **APK:** `1FTunnel-v0.7.25-build151_4_4ivy.apk` (37,264,900 bytes; SHA-256 `1d7aafb22b43143fbbd15578dca8014d46fdba37d117c305bed1e846dec64882`)
- **Fecha:** 2026-12-19
- **Base remota verificada:** `ci/unity-ads-online-qa` @ `88a60fecf7ed44e81c5db702b2b4d976477463c4`
- **Corrección de base:** lo integrado no era 0.7.1/CFG1 antiguo; el head
  ya tenía **0.7.18/144 con CFG1 v1-v8**. Esta actualización parte de ahí.
- **Estado:** **PARTIAL**. Método nuevo verificado por bytecode y
  fixtures sintéticos; falta muestra real 151. Sin push, sin despliegue.

## Archivo

- Sí: **`.1ftnl` ya registrado**. No hay sufijo nuevo y los formatos de
  archivo quedan en **342**.
- El escritor CFG1 (`Lx3/i;->b(...)`) sigue asignando máximo **v8**:
  `XRAY_HEADERS` → v8; SlowDNS con tipo distinto de SSH → v7; SlowDNS
  con SSH o inject `SLOWDNS` → v6; puertas v5/v4/v3 como antes.
  **No hay CFG1 v9.**
- `minimumAppBuild` de la nueva exportación es **151**. Layout de campos,
  `TunnelConfig` de 15 campos, enums relevantes, `ROOT_KEY`, etiquetas
  KDF v1/v2 y ambas firmas se mantienen. La firma del APK es una de las
  dos ya aceptadas.
- Conclusión: un `.1ftnl` normal de 151 debería abrir con el decoder
  integrado v1-v8, salvo credencial sellada por Server security.
- **Muestra:** falta `.1ftnl` real 151 normal, idealmente también con
  contraseña lockMode 2 y otro con Server security.

## Texto

Formatos previos se mantienen: `1FTnl.`, `1FT1.`, enlaces
`1ftunnel://1FTnl/`, `1ftunnel://1FT1/`, `locked-v2`, `locked`,
`1FTlb.`, backup JSON y enlace JSON en claro.

Novedades 151:

1. **Enlace corto `1ftunnel://c/<base62>`**
   - Sobre 1FT1 compacto sin magic, package ni firma.
   - Base62 por bloques de 32 bytes, ancho fijo mínimo con
     `62^k >= 256^n`; 32 bytes → 43 caracteres.
   - Cabecera: versión envelope, varint LEB128 canónico de longitud,
     flags `configType<<4 | lockMode | blockRoot?4:0 |
     expiredAt!=-1?8:0`, varints de configVersion/keySlot/
     minimumAppBuild/createdAt/expiredAt opcional, salt 16, nonce 12 y
     ciphertext+tag.
   - Al reconstruir se reinsertan magic `1FT1`, bytes `01 01 00`,
     package, firma y AAD completo. Como el compacto no dice cuál de
     las dos firmas conocidas se usó, se prueban ambas y decide AES-GCM.
   - La app normaliza fullwidth U+FF01-U+FF5E y busca el prefijo dentro
     del texto. Límites observados: compacto 51..294913 bytes.
   - Versión estructural 3..5; el nativo/decoder actual autentica
     1..3, así que 4..5 debe fallar cerrado como no soportado.
   - lockMode 2 sin contraseña → `PASSWORD_REQUIRED`.

2. **QR `1FTC:<base45>`**
   - Base45 del mismo compacto del enlace corto.

3. **QR `1FTNL:<base45>`**
   - Base45 del cuerpo completo del envelope sin magic `1FT1`; al
     decodificar se antepone el magic.
   - Alfabeto base45 QR incluye espacio; solo se recortan extremos.

Registro propuesto: texto **144 → 147** por estos tres prefijos.

**Muestra:** falta enlace corto real o QR real exportado/escaneado de 151.

## Nube

- No hay nube de cuentas/configuraciones ni código para importar
  perfiles desde una cuenta.
- Sí existe **Server security**, API del propio servidor del perfil:
  - `https://<host-del-perfil>/vps/seal/register`
  - `https://<host-del-perfil>/vps/seal/unlock`
- La credencial se sustituye por `1FTSEAL1:<base64url(JSON)>` con
  `{v,id,api,iv,ct}`. Plaintext sellado JSON `{"u":...,"p":...}`,
  AES-256-GCM, AAD `1FTSEAL1|<id>`, clave AES aleatoria de 32 bytes por
  sellado.
- En SSH, username pasa a `"sealed"` y password contiene el sello. En
  Xray el secreto va en `uuid` o `password` según protocolo.
- El desbloqueo exige servidor del perfil y clave RSA privada
  AndroidKeyStore del dispositivo autorizado (`1ft_seal_device_v1`,
  RSA 2048 OAEP). **No se puede abrir offline** y no se intenta bypass.
- Tratamiento en SP-DECODE: decodificar el resto, marcar
  `isPartial: true`, `serverSecurity.sealed/field/unlock`, aviso
  `SERVER_SECURITY_SEALED_CREDENTIALS` y
  `decryptionStatus.complete: false`. No duplicar `iv`/`ct` en
  metadatos. Engine marca parcial por `decryptionStatus`.
- URLs literales revisadas: `https://api.ipify.org`,
  `https://t.me/OneFTunnel`, `https://www.1forcrkuota.com`, además de
  rutas relativas de sellado. Sin Firebase/AppCheck/Play Integrity
  sellando catálogo en las rutas revisadas.

**Muestra:** falta perfil real sellado 151 para certificar detección
extremo a extremo; seguirá siendo parcial honesto.

## Catálogo

- **Sin catálogo vivo.** La app no descarga lista de servidores.
- Se mantiene `catalogState: "USER_PROFILES_ONLY"` y `requests: []`.
- No crear tarjeta nueva: es actualización de app existente. Icono
  existente se reutiliza; no se incluye binario en el overlay.
- **No hace falta enviar catálogo del teléfono por el canal.**

## Conteos propuestos

Si el coordinador lo integra como siguiente CAT:

- Apps: **200** sin cambio.
- Formatos de archivo: **342** sin cambio.
- Supplied: **124** sin cambio.
- Texto: **144 → 147**.
- `CATALOG_VERSION`: **156 → 157**, una sola vez, con nota y
  “Not deployed”.
- No tocar `switches.json`, `C0_FORMAT_MATRIX.csv`, `decoders.json` ni
  `android/`.

## Auditoría HMAC / autenticación

| Ámbito | Estado | Evidencia |
|---|---|---|
| Archivo/texto | NOT_OBSERVED (HMAC) | Integridad por AES-256-GCM AEAD en envelope 1FT1; compacto/QR reconstruyen el mismo AAD |
| Server security | Sellado parcial | AES-256-GCM con AAD `1FTSEAL1|<id>`; clave liberada envuelta a RSA-OAEP AndroidKeyStore por el servidor del perfil |
| Transporte VPN | No observado | No se trazó handshake ni conexión en vivo |
| Autenticación de conexión | NOT_OBSERVED | Sin HMAC de conexión observado; credenciales del perfil, selladas si Server security está activo |

No se guardan APK, credenciales reales, claves de sesión ni perfiles
reales en este expediente.
