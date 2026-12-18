# AT NET VPN v1.11.27.1

Package `com.technore.atnetvpn`, versionCode 106. Actualización de
clave rotada verificada en vivo el 2026-12-17 (antes: v1.9.28.1,
build 103, cuyo catálogo en vivo ya no verificaba).

## Archivos

| Archivo | Descripción |
|---|---|
| `AT_NET_VPN.py` | Catálogo: POST + descifrado completo (sobre externo y campos internos K2). |
| `AT_NET_VPN_archivos.py` | Archivos de perfil `.atnet` (mismo sobre K2 + campos internos). |
| `AT_NET_VPN.png` | Icono. |
| `configfile.json` | Asset incluido para `--self-test` (sigue siendo el del APK anterior; el asset nuevo v3.62 no se sube). |

Python 3.10+, solo biblioteca estándar en los scripts (Argon2id +
AES-256-GCM puros); el worker usa argon2-cffi para la misma primitiva
y descifra los campos internos en paralelo.

## Catálogo (verificado 2026-12-17)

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

Resultado en vivo: **Version 6.22, 40 Servers, 577 Networks**, con
todos los campos internos abiertos salvo 3 de la red plantilla
`Networks[0]` (Payload/SNI/V2rayConfig, idénticos en el asset 3.62 y
compartidos con REG Tunnel; no verifican con ninguna clave conocida
y quedan contados en `decryptionStatus`) (ServerIPHost, OVPNUser, OVPNPass,
UDP_obfs, CustomCertificate, SlowDNSHost, SlowDNSKey y, en algunas
redes, Payload, SNI, V2rayConfig, BugDNS). Un valor con forma de
sobre que no autentica queda tal cual y se cuenta en
`decryptionStatus`; nada se quita ni se recorta. Asset incluido del
APK nuevo: Version 3.62, 24 Servers, 566 Networks (abre con K2).

Pendiente: archivo `.atnet` real exportado para confirmación extremo
a extremo.
