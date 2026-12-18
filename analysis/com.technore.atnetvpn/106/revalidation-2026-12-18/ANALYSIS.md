# AT NET VPN v1.11.27.1 (106) — revalidación 2026-12-18

El APKS recibido es el mismo build ya integrado en CAT 129
(`com.technore.atnetvpn`, versionCode 106, versionName v1.11.27.1):
repetición de versión, no actualización ni app nueva. Se revalidó
contra el binario recibido: en `libgojni.so` arm64 están el endpoint
`POST https://strongteam.co/api/atnetvpnnew/`, el body
`hash=xsandokUpdatex` y ambas claves rotadas (K1 0x365647, K2
0x365667); la pareja pre-rotación ya no está en el binario y queda
solo como fallback para archivos/catálogos viejos. Método sin
cambio: Base64 con carácter marcador en el índice 3, sobre
Argon2id (time=3, memory=1024 KiB) + AES-256-GCM (AAD=salt), campos
internos K2 con escaneo genérico recursivo.

HMAC: no se observó HMAC separado; la autenticación de integridad es
el tag GCM del sobre externo y de cada campo interno. Transporte:
HTTPS con campo hash, sin auth ni cookies. Texto: sin esquema
propio (`textPrefixes: []`).
