# ANALYSIS — TeamHz Plus 16.1 (`rx.teamhz.plus`, code 161)

- **App:** TeamHz Plus 16.1 (versionCode 161), suggested by Walter
  Sanson. XAPK `TeamHz_Plus_16.1_APKPure.xapk` (73,949,463 bytes;
  SHA1 `58fc8f7ced793717d794a37572126cbfa504cfeb`, matches APKPure).
- **Fecha:** 2026-12-03 (dossier), 2026-12-06 (integración, CAT 107).
- **Alcance:** catálogo en vivo (paired) + `hexsecure://` + archivos
  bundled. Sin push, sin despliegue desde este trabajo.
- **Veredicto: PARCIAL. Catálogo en vivo descifrado y verificado
  dos veces (v393, 42 servidores + users v406, 1 usuario),
  `hexsecure://` resuelto 6/6, PERO la capa de campos por servidor
  NO está resuelta (98 valores AEAD sellados en el catálogo en
  vivo). El resultado es PARTIAL con `ENCRYPTED_FIELDS_PENDING`.**

> El contenedor del catálogo es custom-hex (alfabeto de 16 chars)
> → Base64 → AES-256-CBC (clave SHA-256 del hex en MAYÚSCULAS de
> `"#HzPRO@WWMTP+apps!!"`, IV 16 bytes cero). Las URLs en vivo se
> resuelven por Firebase Remote Config (proyecto `teamhzpro`).
> Dentro del catálogo descifrado, los campos de conexión son a su
> vez blobs AEAD (libsodium ChaCha20-Poly1305) cuya clave es un
> `substr` de un string que el código nativo nunca identifica.

## 1. Catálogo en vivo — VERIFIED_REAL (contenedor), PARTIAL (campos)

- **Fuentes (Firebase Remote Config, proyecto `teamhzpro`):**
  `Servers30Oct` →
  `https://raw.githubusercontent.com/alisa-gits/All-in-One/refs/heads/main/alisaww.json`
  (**Version 393, 42 servidores**) y `teamusers30Oct` →
  `.../archivo.json` (**Version 406, 1 usuario "miami"**).
  Plain GET, sin headers, sin auth. Re-fetch 2026-12-03
  byte-idéntico.
- **Bundled (misma cadena):** `assets/flags/lulu.png` (Version 300,
  5 servidores) y `assets/flags/r4c8.dat` (Version 282, 1 usuario
  "sourceus"), decodificados por `TeamHz_Plus_archivos.py --apk`.
- **Fuentes alternas NO usadas:** `teamservers` / `teamuser` /
  `serversjanuarys` / `usersjanuarys` / `keyhz` / `sep19` (alexa53)
  usan el mismo contenedor con una clave DIFERENTE no recuperada.

## 2. Capa de campos — NOT SOLVED (honest remainder)

Los campos de conexión dentro de los catálogos descifrados son
blobs Base64url (libsodium ChaCha20-Poly1305 AEAD,
`nonce||ct||tag`; la clave de 32 bytes es un `substr` de un string
que el código nativo nunca identifica). **98 valores sellados en
el catálogo en vivo** (ServerIP/SNI/Payload/ServerUser/ServerPass/
ProxyIP/Nameserver/Slowchave/Slowdns/udpserver/udpbuffer/v2rayJson
+ campos de usuario Username/Password/Obfs/Auth/ID/Path). Forma de
los blobs: Base64 (estándar o URL-safe), mínimo 32 chars, máximo
1680 en el vivo.

`server_catalog_decoder.run()` los conserva tal cual y los reporta
en `decryptionStatus` (complete False, unresolvedFields, locations
con tope 100); el worker marca el resultado partial con
`ENCRYPTED_FIELDS_PENDING` (mismo patrón que MM Tunnel / Katiba
VPN). Los conteos, nombres, flags, puertos y tipos están en claro;
solo los valores de conexión quedan sellados.

## 3. `hexsecure://` — VERIFIED (codec, 6/6 muestras embebidas)

- **Codec:** ChaCha20-Poly1305 (IETF, nonce 12 + tag 16, cuerpo
  Base64url), clave = blob de 32 bytes en `libhexsecure.so`
  offset 0x17e5e (`1a3f6c8e…`), sin AAD.
- **Verificado** contra las 6 muestras embebidas en
  `libhexsecure.so` (plaintexts `HexTunnelDevz`,
  `JotchuaDevz19AZ`, `9fa7da745d3cec207c43eea95fbc5a3ec82d43b7f0baa4c59edc6730cd19a957`
  ×2, `a73f92a1` ×2).
- **PENDING end-to-end:** no hay muestra real de link de la app; el
  manifest no tiene intent filter para `hexsecure://`, así que el
  flujo de import es pegar dentro de la app (sin confirmar).

## 4. Archivos — VERIFIED_ABSENT (no hay import/export)

La app no tiene import/export de archivos. `TeamHz_Plus_archivos.py`
cubre los assets bundled (r4c8.dat, lulu.png) + hexsecure. Sin
`.sks`.

## 5. HMAC / autenticación de conexión

- **Transporte:** el contenedor del catálogo es AES-CBC sin MAC;
  la capa de campos es AEAD (ChaCha20-Poly1305 con tag) pero su
  clave no se recuperó, así que ningún MAC fue verificado por este
  trabajo. No se observó HMAC que autentique una conexión VPN.
- **Conexión:** no se intentó ningún login ni conexión VPN en
  vivo; el alcance cubre solo catálogo y texto.
- **Integridad del material:** el catálogo en vivo se reprodujo
  byte-idéntico en dos fetches (2026-12-03); los assets bundled se
  reprodujeron desde el XAPK. Los blobs AEAD de la capa de campos
  no se abrieron: su integridad (tag) no pudo verificarse.
- **Nota:** la mera presencia de AEAD no demuestra autenticación
  de conexión. Estado cubre solo el material revisado.
