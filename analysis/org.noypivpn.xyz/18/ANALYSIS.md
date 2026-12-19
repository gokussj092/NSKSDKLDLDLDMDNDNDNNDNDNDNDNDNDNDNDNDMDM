# NOYPI VPN 1.8 — análisis

- Paquete `org.noypivpn.xyz`, versionName 1.8, versionCode 18
  (el `_0_` del nombre del .apks no es el versionCode), minSdk 23,
  target/compileSdk 35, aplicación PairIP (`CHECK_LICENSE`).
- APKS SHA-256 `394c7aada14b8025fde056927c97b96681b008693d188263544bc5bd29ab526b`
  (45.775.451 B); base.apk SHA-256
  `c7b4dd5805a650d10c9684a0a77388332fbb6475026597adacf4a6492cb64264`.
- Familia RENZ (`renz.javacodez.vpn.activities.NOYPIVPNMain`),
  núcleo V2RayNG/OpenVPN/SSH/Hysteria2/UDP, MMKV, Firebase Messaging,
  ads. Cadenas ofuscadas vía `xl.a(long)`/`sq0.n(long)` (1.915
  llamadas, 1.844 resueltas en la pasada); material cripto contiguo
  en `libovpn3.so` arm64 (salt 0x203c10, seed 0x203c30, IV
  0x203c50), el mismo del perfil `vipsnipherpro` ya registrado en
  `decoders/Python/renz.py`.
- Existencia previa (CAT 146, head `889a4f93`, árbol scratch-cat146
  8.679 entradas + overlay CAT 146): sin tarjeta, supplied, icono,
  sufijo, texto ni carpeta propia; tampoco perfil `noypivpn` en
  `renz.py`. App nueva, no repetición.
- Catálogo: la app pide por Volley GET
  `https://raw.githubusercontent.com/Civ3snipher/NOYPI-VPN-PRO/refs/heads/main/update.js`
  con cabeceras `Accept: application/vnd.github+json`,
  `X-GitHub-Api-Version: 2022-11-28` y `Authorization: Bearer
  <token embebido en la app>` (`NOYPIVPNMain$r.getHeaders`). Sin
  token: HTTP 404 (repo privado). Con el token de la app: HTTP 200
  dos veces el 2026-12-18, 2.752 B idénticos, SHA-256
  `9a3f62323961ed4a26a828aff74ef45e06e6259e77b5b80e9c1cdc6f5ffc105e`.
  El token no se guarda en el repo: env de operador
  `SPDECODE_NOYPI_GITHUB_TOKEN` (secretHeader del supplied).
- Método: modo 0 Base64 → AES-128-CBC (SHA-256(seed)[:16], IV fijo)
  → XXTEA → desplazamiento −2; modo 1 Threefish-256 tweak `(0,0)` +
  HKDF → AES-128-CBC; modo 2 PBKDF2-HMAC-SHA256 100k + XXTEA +
  AES-256-CBC (credenciales en Base64 plano en el vivo; el escaneo
  también abre portador invisible U+200B/U+200C/U+200D → modo 2).
- Archivo/texto: `noypivpn://` (comparte/importa por pegado, sin
  intent-filter); actualización `.js`/`.rj` = mismo sobre, sin
  registrar sufijo genérico; `.noypivpn` override C8 para enrutar.
  Sin ruta cloud de configs (Firebase solo mensajería/analítica).
  Sin Play Integrity ni solo-local: PairIP es licencia, no puerta
  del catálogo; no hace falta catálogo enviado por Pedro.
