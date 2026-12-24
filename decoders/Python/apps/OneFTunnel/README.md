# 1FTunnel 0.7.26 (build 152)

Lector offline de perfiles y enlaces de `com.oneftunnel.app`, actualizado desde la
cobertura del repo (0.6.99, build 125). Sin catálogo: la app no descarga ninguna
lista de servidores.

```bash
python 1FTunnel.py --file perfil.1ftnl
python 1FTunnel.py --file perfil.1ftnl --password Ghost
cat perfil.1ftnl | python 1FTunnel.py --stdin
python 1FTunnel.py --url "1ftunnel://locked-v2/...." --password Ghost
python 1FTunnel.py --url https://ejemplo.test/perfil.txt
python 1FTunnel.py --self-test
python 1FTunnel_archivos.py perfil.1ftnl
```

Solo stdlib de Python 3.10+. Sin red salvo `--url` explícito.

## Estado actual 0.7.26/152 (CAT169)

- keySlot 2 (nueva raíz), envelope 4-5, backup `.1ftnb`, sello v2 con campos ocultos (visible falso, parcial honesto). Compacto/QR de 151 reverificados con slot 2. Muestra real slot2 lockMode 2 pendiente de contraseña de exportación. Expediente: `analysis/com.oneftunnel.app/152/`.

- CFG1 sigue en **v1-v8**: el escritor de 151 asigna como máximo v8
  (`XRAY_HEADERS`), v7 para SlowDNS con tipo distinto de SSH y v6 para
  SlowDNS con SSH. No hay CFG1 v9. `minimumAppBuild` de las nuevas
  exportaciones es 151; mismo `ROOT_KEY`, etiquetas HKDF y firmas.
- Nuevo enlace corto **`1ftunnel://c/<base62>`**: sobre 1FT1 compacto
  sin package/firma; el lector reconstruye el AAD con ambas firmas
  conocidas y deja que AES-GCM decida.
- Nuevos textos QR **`1FTC:<base45>`** (compacto) y
  **`1FTNL:<base45>`** (sobre completo sin magic `1FT1`). El espacio
  forma parte del alfabeto base45 y no se elimina del interior.
- Nuevo **Server security**: la credencial puede venir sellada como
  `1FTSEAL1:<base64url JSON>` dentro del perfil. La clave AES aleatoria
  solo la libera el servidor del perfil envuelta a la clave RSA
  AndroidKeyStore del dispositivo autorizado, así que no se abre
  offline. El lector decodifica el resto y marca `isPartial: true`,
  `serverSecurity` y `decryptionStatus.complete: false`.
- Sin nube de cuentas/configuraciones y sin catálogo vivo:
  `USER_PROFILES_ONLY`, `requests: []`. La API `/vps/seal/register` y
  `/vps/seal/unlock` pertenece al servidor del propio perfil y no se
  contacta desde SP-DECODE.
- Falta muestra real exportada desde 151 (`.1ftnl` normal, enlace
  corto/QR y perfil con Server security) para certificación extremo a
  extremo; la cobertura nueva está verificada con bytecode y fixtures
  sintéticos. Expediente: `analysis/com.oneftunnel.app/151/`.

## Qué cambió en 0.7.1 respecto al repo (0.6.99)

- La KDF nativa **no cambió**: verificada por emulación Unicorn de
  `liboneftunnel-security.so` — es byte a byte la misma que la del repo (mismo
  `ROOT_KEY`, mismas etiquetas v1/v2, slots 0 y 1).
- Novedad: documento `CFG1` **v6**, que añade la sección SlowDns (`hasSlowDns` +
  resolver/nameserver/publicKey + recordType). Los enums no cambiaron de orden
  (InjectMode añade `SLOWDNS=5` al final; los demás idénticos a 0.6.99,
  confirmados por el `<clinit>` de cada enum).
- El resto de formatos es el mismo que en 0.6.99.

## Formatos

- Contenedor binario `1FT1` v1-v3 + textos `1FTnl.` / `1FT1.` /
  `1ftunnel://1FTnl/` / `1ftunnel://1FT1/`: AES-256-GCM + HKDF-SHA256.
  Archivos `.1ftnl` (MIME `application/x-1ftunnel-config`).
- Documento `CFG1` v1-v8: ID, nombre, fechas, mensaje, máscara de campos, SSH,
  inyección, DNS, Xray y (v6+) SlowDns. En 151 el máximo sigue v8.
- Enlace corto `1ftunnel://c/<base62>` y QR `1FTC:<base45>` /
  `1FTNL:<base45>` (nuevos en 151).
- Credencial sellada `1FTSEAL1:` de Server security (nueva en 151):
  parcial honesto, desbloqueo servidor+dispositivo, sin bypass offline.
- `1ftunnel://locked-v2/`: PBKDF2-HmacSHA1 (150.000 iters, 256 bits) +
  AES-256-GCM; el plaintext es el JSON de un TunnelConfig.
- `1ftunnel://locked/` (v1): AES-256-GCM con clave en Android Keystore del
  dispositivo que lo generó (no exportable). **No se puede abrir offline**: el
  script lo reporta como `DEVICE_KEY_REQUIRED`.
- `1FTlb.` / `1ftunnel://1FTlb/`: grupo de balanceo de carga, JSON
  `{"format": "1ftunnel-load-balance", "version": 1, "name": ...,
  "strategy": ..., "primary": "<texto 1FT1>", "secondary": "<texto 1FT1>"}`.
- Backup `1FTunnel-backup-*.json` (MIME `application/x-1ftunnel-backup`):
  `{"format": "1ftunnel-config-backup", "version": 1, "createdAt": ms,
  "entries": ["1FTnl....", ...]}` (máx. 2000).
- `1ftunnel://<base64url(JSON de TunnelConfig)>`: enlace JSON en claro.

## Sin catálogo (verificado)

Las únicas URLs en el APK son `https://api.ipify.org` (comprobador de IP
pública — verificado en vivo: devuelve solo la IP), `https://t.me/OneFTunnel`,
`https://t.me/Oneftnl` y `https://www.1forcrkuota.com` (tienda del autor).
No hay endpoint de catálogo que replicar; `--url` sirve para descargar un
enlace/texto 1FT1 publicado por el usuario, o acepta un enlace `1ftunnel://`
directo. Nunca se inventan servidores.

## Verificación

- `1FTunnel.py --self-test`: **17/17 OK** en 151 (v6/v7/v8, v3,
  locked-v2, LB, backup, enlace corto `1ftunnel://c/`, QR `1FTC:`,
  sellado `1FTSEAL1:` parcial, enlace JSON y casos negativos).
  Los vectores son sintéticos de sal/nonce fijos; ver expediente 151.
- `--file` (texto `.1ftnl` y binario `1FT1`), `--stdin`, `--url` http local y
  `--url 1ftunnel://locked-v2/` probados y funcionando.
- `1FTunnel_archivos.py --self-test`: 12/12 OK; `--file` y stdin probados con
  `.1ftnl` y backup JSON.

## Pendiente

Falta una exportación real de 0.7.25/151: `.1ftnl` normal, enlace corto
o QR, y un perfil con Server security. Hasta entonces el estado es
PARTIAL/sintético para las novedades de 151, aunque CFG1 v7 ya tuvo
muestra real en 0.7.18/144 y el formato no subió de versión.
