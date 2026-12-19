# HTTP Tweak 1.8.24 — SP-DECODE

App `com.wyrhub.tun` 1.8.24 (build 652, minSdk 32, targetSdk 37),
familia WyrHub. **Actualización de la tarjeta existente
`http-tweak`** (antes 1.8.17/code 632), sin cambio de conteos.

- `HTTP_Tweak.py` — catálogo público en vivo: GET
  `public_servers.json` + `public_tweaks.json` del repo GitHub de la
  app (URLs del `config.ht` descifrado). Reverificado 2026-12-18:
  200 dos veces sin cuenta/HWID/Play Integrity, 5/5 servidores
  online, 37/37 campos hoja, 0 sellados; tweaks `{}`.
  `decode_catalog` preserva todos los campos (sin whitelist),
  escaneo genérico recursivo y sellados en `decryptionStatus`.
  `--self-test` sintético offline; `--live-test` en vivo.
- `HTTP_Tweak_archivos.py` — `.ht`/`.hts`/`.htb` modo 2
  (Base64 → modo+clave16+ct CBC, bloque WyrLib 12 rondas, zlib
  JSON). El asset `config.ht` del build 652 y el vivo descifran y
  re-cifran byte a byte con las tablas de 1.8.17: sin rotación.
  `decode()`/`decode_link()` = resultado solo datos (fuera
  `base`/`api`/`source`/`github`) + escaneo genérico; modo 6 sin
  muestra queda sellado reportado. Falta muestra real exportada
  `.ht` y enlace `httptweak://` real (prefijo confirmado en el
  config, payload sintético).
- Nube share-by-code (`/app/share`, `/v1/config/*`) requiere
  cuenta/dispositivo: no conectada, falta código real.
- Icono 192×192 del APK (`5adf39f36bef…`); `HTTP_Tweak.png` no
  existía en el appDir pese al `sourceIcon` del supplied.
- Solo stdlib.
