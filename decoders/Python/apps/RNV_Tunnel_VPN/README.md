# RNV Tunnel VPN

Package `io.isvsoft.pub.rnvtunnelvpn`. Actualización de clave rotada
verificada en vivo el 2026-12-17. El APK nuevo de RNV no estaba en el
lote de análisis: versionName/versionCode registrados siguen siendo
los del último APK verificado (v1.9.28.1, build 101) hasta comprobar
ese build; el endpoint y el método sí están verificados en vivo.

## Archivos

| Archivo | Descripción |
|---|---|
| `RNV_Tunnel_VPN.py` | Catálogo: POST + descifrado completo (sobre externo y campos internos K2). |
| `RNV_Tunnel_VPN_archivos.py` | Archivos de perfil `.rnv` (mismo sobre K2 + campos internos). |
| `RNV_Tunnel_VPN.png` | Icono. |
| `configfile.json` | Asset incluido para `--self-test`. |

Python 3.10+, solo biblioteca estándar en los scripts; el worker usa
argon2-cffi para la misma primitiva y descifra los campos internos
en paralelo.

## Catálogo (verificado 2026-12-17)

```
POST https://strongteam.co/api/rnvtunnelnew/
Content-Type: application/x-www-form-urlencoded
User-Agent: Go-http-client/1.1
Body: hash=xsandokUpdatex
```

Misma familia que AT NET VPN v1.11.27.1: Base64 con carácter marcador
en el índice 3, sobre Argon2id (time=3, memory=1024 KiB) +
AES-256-GCM (AAD=salt), K1 rotada en vivo y K2 rotada para
asset/archivos/campos internos; pareja pre-rotación (8192 KiB) como
fallback. La respuesta es byte a byte la captura `rnvtunnelnew` del
lote.

Resultado en vivo: **Version 4.32, 27 Servers, 503 Networks**, todos
los campos internos abiertos; valores con forma de sobre que no
autentican se cuentan en `decryptionStatus`, nunca se quitan.

Pendiente: APK nuevo de RNV (versión/build) y archivo `.rnv` real
exportado.
