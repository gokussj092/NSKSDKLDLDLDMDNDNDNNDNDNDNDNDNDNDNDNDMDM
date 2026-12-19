# UT Loop Lite VPN 25.12.26

Paquete `loop.uchetechs.vpn`, versionCode **61**, código
`com.utloop.sshtunnel`. App nueva en CAT 151; distinta de UT Loop
Pro (desactivada por Play Integrity): esta Lite **no** pide Play
Integrity ni AppCheck y no necesita sesión.

| Ruta | Estado |
|---|---|
| Catálogo vivo | CONNECTED completo: Version 77.5, 4 servidores + 1.031 tweaks, 10.436/10.436 campos, 0 sellados (verificado en vivo 2026-12-18, firma RSA + AES-256-GCM) |
| Archivo | no existe (sin extensión ni intent-filter propio) |
| Texto | no existe (sin esquema propio) |
| Nube | no existe ruta que conectar |

El GET OTA manda header `X-Api-Key` con valor dentro de la app:
no va en git/chat, el broker lo inyecta desde el env del servidor
`SPDECODE_UTLOOPLITE_API_KEY` (Pedro lo integra manual al
desplegar, ZIP privado, como Cloud Custom/NOYPI). Sin eso la
tarjeta queda no configurada. Pedro no envía el catálogo por
canal. Resultado solo datos (fuera mensajes promo y URL de
actualización). No repetir hasta build más nueva que 25.12.26/61.

```bash
python3 UT_Loop_Lite_VPN.py --self-test
```
