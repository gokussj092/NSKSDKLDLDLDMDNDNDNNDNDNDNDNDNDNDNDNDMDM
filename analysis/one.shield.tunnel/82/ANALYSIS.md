# One Shield Tunnel v1.11.27.1 (code 82) — análisis

Actualización con rotación de la tarjeta existente `shield-tunnel`
(build 79, v1.11.06.1), no app nueva. Método verificado en el APK
aportado (núcleo Go `libgojni.so`, desensamblado de `CU()` /
`decrypt()` / `Encrypt()` / `DO()`):

- Endpoint/cuerpo rotados: `POST /api/oneshieldtunnelnew/` con
  `hash=xsandokUpdatexx` (build 79: `/api/oneshieldtunnel/` +
  `hash=xsandokUpdatex`), `User-Agent: Go-http-client/1.1`, sin auth.
  Respuesta HTTP 200, Base64 con letra marcadora en el índice 3.
- Sobre: `Base64(salt[16] || nonce[12] || AES-256-GCM(key, nonce,
  AAD=salt))`, `key = Argon2id(password, salt, t=3, m=1024 KiB,
  p=1, 32 B)` en los sobres rotados.
- Ambas contraseñas de formato rotaron a 32 B (en vivo/export `.ost`
  y asset/campos); viven solo en las constantes `KEY_*` de los
  decodificadores, nunca en documentación. Respaldo build 79
  (m=16384 KiB) para catálogos/assets/`.ost` viejos.
- `.ost`: export con clave en vivo + marcadora, fallback de campos
  y JSON plano al importar (misma familia Sandok/Ultra).
- Texto: sin esquema propio; solo `v2rayng://` genérico.
- HMAC: no observado (AEAD GCM + Argon2id; transporte no revisado).
