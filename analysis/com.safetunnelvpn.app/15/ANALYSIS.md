# Safe Tunnel Vpn 1.5 — análisis

- Paquete `com.safetunnelvpn.app`, versionName 1.5, versionCode 15
  (el `_2_` del nombre del .apks no es el versionCode), minSdk 24,
  target/compileSdk 36, aplicación PairIP (`CHECK_LICENSE`).
- APKS SHA-256 `97bcbc9357e1408ca37c48a19f4733d261ad6de2da11dc82e4fb559840c84ae6`
  (46.025.555 B); base.apk SHA-256
  `c8026337b27970a30635b441c4eaeebcab91077ccbb408d0d44cbda12299c574`.
- Familia RENZ (`renz.javacodez.vpn.activities.SafeTunnelVpnMain`),
  núcleo V2RayNG/OpenVPN/SSH/Hysteria2, MMKV, Firebase Messaging, ads.
  Cadenas ofuscadas vía `zn.a(long)`/`l1.p(long)`; material cripto
  contiguo en `libovpn3.so` arm64 (salt 0x21b5d8, seed 0x21b5f8,
  IV 0x21b618), el mismo del perfil `safetunnel` ya registrado en
  `decoders/Python/renz.py`.
- Existencia previa (CAT 145, head remoto `f3f869d6`, árbol 8.679
  entradas): sin tarjeta, supplied, icono ni carpeta propia; solo el
  perfil genérico RENZ `.safetunnel` / `safetunnel://`.
- Catálogo: la app pide por Volley GET (sin cabeceras efectivas)
  `https://24tunnel.xyz/api/files/app?json=e89b2dd4b2d9a8a3111a`, pero
  ese token devuelve el cuerpo truncado a 20.000 caracteres exactos
  (200 dos veces, SHA-256 `a977553b…`, prefijo exacto del completo).
  El token histórico del perfil,
  `https://24tunnel.xyz/api/files/app?json=ff50be4e4a84ee43a260`,
  devuelve el mismo catálogo completo (200 dos veces, 431.320 B,
  SHA-256 `fd75edaf…`).
- Método: modo 0 Base64 → AES-128-CBC (SHA-256(seed)[:16], IV fijo) →
  XXTEA, sin desplazamiento −2; modo 1 Threefish-256 tweak
  `(n, n*192)` + HKDF → AES-128-CBC; modo 2 PBKDF2-HMAC-SHA256 100k +
  XXTEA + AES-256-CBC; 56 Username/Password además en portador
  invisible U+200B/U+200C/U+200D → modo 2.
- Archivo/texto: `safetunnelvpn://` (comparte/importa por pegado),
  alias `safetunnel://` y `rlb://`; `.safetunnel`, `.rlb`
  (importación en código), `.mhr` (intent-filter; el código exige
  `.rlb`). Actualización `.js`/`.rj` = mismo sobre, sin registrar
  sufijo genérico. Sin ruta cloud de configs (Firebase solo
  mensajería/analítica). Sin Play Integrity ni solo-local: GET
  público sin token de integridad ni identidad de dispositivo.
