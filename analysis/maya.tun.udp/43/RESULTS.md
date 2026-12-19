# Resultados — MAYA TUN PRO 43.0 (43)

| Ruta | Estado | Evidencia |
|---|---|---|
| Catálogo vivo | **MUERTO / parcial honesto, sin tarjeta nueva** | GET `https://jezvpn.xyz/api/app?json=38FD5AC7020E09D8203F` → **HTTP 302 a YouTube** (`watch?v=dQw4w9WgXcQ`) con UA plano/app/Dalvik/okhttp/navegador, 2026-12-18; el broker rechaza redirecciones y la tarjeta existente falla honesta. Último vivo verificado 2026-11-22: Version 1.3.41, 27/376, 2.449/2.449, 0 sellados |
| Catálogo incluido | **completo** | `res/raw/noobdev.js` 407.368 B SHA-256 `4493030c…e05a` → **Version 1.0, 29 servidores / 337 tweaks, 2.179/2.179 campos, 0 sellados** |
| Archivo `.maya` | **sintético verificado** | round-trip CBC+GCM/CBC + sellado reportado; **falta muestra real exportada** |
| Texto `maya://` | **sintético verificado, ya registrado** | round-trip ChaCha20-Poly1305; **falta enlace real** |
| Nube | **no existe que conectar** | sin share por código/cuenta; solo GET de catálogo, `.maya` y pegado `maya://` |

Pedro: si la app sí actualiza servidores en el teléfono, enviar el
catálogo descargado/local por el canal; si no, el endpoint tiene
que revivir del lado del operador. No repetir hasta build
realmente más nueva que 43.0/code 43.
