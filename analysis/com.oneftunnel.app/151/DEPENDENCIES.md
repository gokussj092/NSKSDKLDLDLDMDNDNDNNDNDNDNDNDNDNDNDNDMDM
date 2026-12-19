# DEPENDENCIES — 1FTunnel 0.7.25/151

## Runtime

| Dependencia | Versión | Uso | Licencia |
|---|---|---|---|
| Python | 3.12.3 | Runtime | PSF |
| pycryptodome | 4.4.0 verificado; pin worker 3.23.0 | AES-256-GCM en `codec.py` | BSD |

`1FTunnel.py` es stdlib puro. `codec.py` usa stdlib + pycryptodome.
Compacto base62, QR base45, varints y detección `1FTSEAL1:` no añaden
dependencias.

## Análisis / fixtures

| Dependencia | Versión | Uso |
|---|---|---|
| androguard | 4.1.4 | APK/DEX estático en `tools/analyze_151.py` |
| pycryptodome | 4.4.0 verificado | Generación de fixtures sintéticos |

No se necesita red, Android, Frida, servidor del perfil ni clave de
dispositivo para reproducir el análisis o los fixtures. Server security
real sí exigiría servidor+dispositivo autorizado y queda fuera de alcance.
