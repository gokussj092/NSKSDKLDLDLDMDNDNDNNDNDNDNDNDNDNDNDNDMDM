# RNV Tunnel VPN

Package `io.isvsoft.pub.rnvtunnelvpn`, build verificado
**v1.11.27.1 / código 103** (2026-12-18). Actualización sobre el
expediente anterior (v1.9.28.1 / 101): la tarjeta `rnv-tunnel-vpn`,
la ruta `.rnv` y el decoder ya existían desde CAT 129 (clave rotada
verificada en vivo sin el APK); este build confirma endpoint, body y
ambas claves rotadas en su `libgojni.so` arm64. La pareja
pre-rotación ya no está en el binario y queda solo como fallback
para archivos/catálogos viejos.

## Archivos

| Archivo | Descripción |
|---|---|
| `RNV_Tunnel_VPN.py` | Catálogo: POST + descifrado completo (sobre externo y campos internos K2, escaneo genérico recursivo con stats). |
| `RNV_Tunnel_VPN_archivos.py` | Archivos de perfil `.rnv` (mismo sobre K2 + campos internos). |
| `RNV_Tunnel_VPN.png` | Icono (sin cambio; mismo arte que el build 103, 512px). |
| `configfile.json` | Asset del build 103 para `--self-test`. |

Python 3.10+, solo biblioteca estándar en los scripts; el worker usa
argon2-cffi para la misma primitiva y descifra los campos internos
en paralelo.

## Catálogo (verificado 2026-12-18)

```
POST https://strongteam.co/api/rnvtunnelnew/
Content-Type: application/x-www-form-urlencoded
User-Agent: Go-http-client/1.1
Body: hash=xsandokUpdatex
```

Base64 con carácter marcador en el índice 3, sobre Argon2id
(time=3, memory=1024 KiB) + AES-256-GCM (AAD=salt), K1 rotada en
vivo y K2 rotada para asset/archivos/campos internos; pareja
pre-rotación (8192 KiB) como fallback.

Resultado en vivo: **Version 4.33, 27 Servers, 503 Networks**,
**220/220 campos internos abiertos, 0 sellados** (escaneo genérico
recursivo, sin whitelist; `decode_fields` devuelve conteos sin
valores). Asset incluido: Version 3.62, 24/566, abre con K2; solo
los 3 valores plantilla de `Networks[0]`
(Payload/SNI/V2rayConfig) no autentican y se reportan en
`decryptionStatus`, nunca se quitan. Parecidos planos excluidos con
evidencia de este build: `SlowDNSKey` hex de 64 (asset) y tokens
`V2rayUUID` de 38/76 caracteres (vivo; el único de 76 decodificable
en Base64 no autentica).

Texto: sin esquema propio (núcleo v2rayng genérico), sin registro.
Pendiente: archivo `.rnv` real exportado.
