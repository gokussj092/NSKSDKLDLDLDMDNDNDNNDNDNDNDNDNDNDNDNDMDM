# AT NET VPN v1.11.27.1

Package `com.technore.atnetvpn`, versionCode 106. Clave rotada
verificada en vivo el 2026-12-17 y revalidada el 2026-12-18 contra
el APKS de este mismo build 106 (repetición de versión: endpoint,
body y ambas claves rotadas confirmados en `libgojni.so` arm64; la
pareja pre-rotación de v1.9.28.1/build 103 ya no está en el binario
y queda solo como fallback).

## Archivos

| Archivo | Descripción |
|---|---|
| `AT_NET_VPN.py` | Catálogo: POST + descifrado completo (sobre externo y campos internos K2, escaneo genérico recursivo con `decode_fields`/conteos). |
| `AT_NET_VPN_archivos.py` | Archivos de perfil `.atnet` (mismo sobre K2 + campos internos). |
| `AT_NET_VPN.png` | Icono. |
| `configfile.json` | Asset del build 106 para `--self-test` (Version 3.62, 24 Servers, 566 Networks). |

Python 3.10+, solo biblioteca estándar en los scripts (Argon2id +
AES-256-GCM puros); el worker usa argon2-cffi para la misma primitiva
y descifra los campos internos en paralelo.

## Catálogo (verificado 2026-12-17, revalidado 2026-12-18)

```
POST https://strongteam.co/api/atnetvpnnew/
Content-Type: application/x-www-form-urlencoded
User-Agent: Go-http-client/1.1
Body: hash=xsandokUpdatex
```

Respuesta HTTP 200 `text/plain`: Base64 con un carácter marcador
insertado en el índice 3 (la app reconstruye `body[:3] + body[4:]`).
Sobre: `Base64(salt[16] || nonce[12] || AES-256-GCM(key, nonce,
AAD=salt))`, `key = Argon2id(password, salt, time=3, memory=1024 KiB,
threads=1, 32 B)`. K1 rotada = catálogo en vivo; K2 rotada = asset,
archivos `.atnet` y campos internos. La pareja pre-rotación
(memory=8192 KiB) queda como fallback.

Resultado en vivo 2026-12-18: **Version 6.23, 40 Servers,
577 Networks**, escaneo genérico recursivo **274/277** campos con
forma de sobre abiertos; los únicos 3 sellados son la plantilla
`Networks[0]` (Payload/SNI/V2rayConfig, idénticos en el asset 3.62
y compartidos con REG Tunnel; no verifican con ninguna clave
conocida y quedan contados en `decryptionStatus`). Parecidos planos
excluidos: `SlowDNSKey` hex de 64 caracteres y tokens `V2rayUUID`
de 38/76 caracteres. Asset incluido del build 106: Version 3.62,
24 Servers, 566 Networks (abre con K2, mismos 3 plantilla).

El JSON de resultado es solo datos (`decryptionStatus` solo si algo
queda sellado, sin claves transitorias); nada se quita ni se recorta.

Texto: sin esquema propio (núcleo v2rayng genérico, `textPrefixes: []`).

Pendiente: archivo `.atnet` real exportado para confirmación extremo
a extremo.
