# HERODNSTT — archivos .hdt

App: HERODNSTT (HeroDNSTT), paquete `com.mahboub.herodnsttt`,
versionCode 362, versionName `7.95.5-design-rc` (verificado en el
AndroidManifest descompilado). APK `HERODNSTT-7.95-PRO.apk`, SHA-256
`c7bb86873070ef8ddf75ead5b53707d81d0cff27eaabd1939d9ced831707c08e`.

No existe ningún decoder previo de herodnstt/.hdt en el repo.

## Formatos

Extraídos del APK (`classes5.dex`:
`com.mahboub.herodnsttt.utils.ConfigEnvelope` y `ConfigText`):

- **herodnstt-secure:// (sobre .hdt, v2):** `herodnstt-secure://` +
  base64 de un JSON `{"v": 2, "salt", "iv", "data"}`. Clave:
  PBKDF2-HmacSHA1(contraseña, salt 16 B, 150000 iteraciones, 256 bits).
  Cifrado: AES-256-GCM, tag 128 bits, AAD = bytes ASCII de
  `"herodnstt-secure://"`. La contraseña (8–128 caracteres) la elige
  el usuario al exportar; la app la pide con un diálogo ("Protect
  backup" / "Unlock backup"). **No hay clave fija ni valor por
  defecto.** El worker la recibe por stdin (`--password-stdin`); sin
  ella el archivo no se abre y el worker responde `PASSWORD_REQUIRED`
  (salida 3); con contraseña incorrecta el tag GCM falla y responde
  `AUTH_FAILED` (salida 3).
- **HERO1: (legado):** `HERO1:` + base64(AES-128-ECB/PKCS5Padding del
  JSON UTF-8), clave fija de la app = primeros 16 bytes de
  `"HeroDNSTT-config-key"`. Se descifra sin contraseña.
- **JSON plano:** tras `ConfigText.normalize` (trim, quita BOM y los
  prefijos `herodnstt://` y `herodnstt-profile://`).

El JSON descifrado es la configuración del perfil: `title, server,
username, password, nameserver, publickey, sshHostFingerprint, udpgw,
segments, xrayAddr, xrayPort, xrayUuid, xrayProto, flag, isCustom,
protocol, magicdns, magicws, payload, sni, dns, port, heroBundle,
heroPanel, settingsOnly, privatePolicy`.

## Archivo real — SELLADO (parcial)

`voxi-uk.hdt` (5,871 B, SHA-256
`ec65c8e08075d696671176ab696886c3f9d68aaab3f094c79353bf8374c15cfd`)
es un sobre v2 válido (salt 16 B, iv 12 B, data 3,190 B) cifrado con
la contraseña que eligió quien lo exportó, que no tenemos. 0 campos
en claro. **Qué lo desbloquearía:** esa contraseña; con ella:
`python3 herodnstt.py voxi-uk.hdt -p <contraseña>`.

Verificación sintética: 15/15 tests (`test_herodnstt.py`) — round-trip
v2 con contraseña, contraseña incorrecta rechazada por GCM, HERO1:,
JSON plano y prefijos, y estructura del sobre real verificada.

## Catálogo en vivo — NO integrado (no reproducido desde esta VM)

La app descarga catálogo remoto (`EncryptedServerRepo`): `POST
https://herodnstt.echotunnelscript.xyz/register` (devuelve
`shared_secret`) y `POST .../items` con firma HMAC-SHA256
(`X-Install-Id`, `X-Timestamp`, `X-Signature`). La reproducción desde
esta VM falló (respuesta vacía / conexión cerrada en los 3 intentos;
el host resuelve a un rango CGNAT del proxy de salida). El cliente
completo y fiel al original quedó en `herodnstt_catalog.py` en el
workspace del lote (NO en el repo) para ejecutarlo con red normal.
**0 servidores obtenidos.** Sin catálogo en vivo no hay tarjeta de
catálogo ni broker: integración solo de archivo (.hdt).

## Archivos

- `herodnstt.py` — decoder principal (.hdt / herodnstt-secure:// con
  `-p`, HERO1:, JSON plano).
- `herodnstt_archivos.py` — wrapper del worker (ruta del archivo +
  `--password-stdin`, salidas 0/3/1 del contrato del engine).
- `worker_bridge.py` — punto de entrada del worker: añade
  `--password-stdin` y llama al wrapper.
- `test_herodnstt.py` — 15 pruebas (round-trip sintético + estructura
  del archivo real).
- `herodnstt.png` — icono original 200x200.
