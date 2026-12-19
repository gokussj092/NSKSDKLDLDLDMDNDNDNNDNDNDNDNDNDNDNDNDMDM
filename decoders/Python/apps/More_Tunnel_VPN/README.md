# MORE TUNNEL VPN 2.1

Paquete `com.more.tunnel.vpn`, versionCode **21**, familia RENZ.
App nueva en CAT 150; patrón de Ac Tunnel Pro con material nativo
propio y dos diferencias verificadas: modo 0 **sin** desplazamiento
de bytes y tweak Threefish modo 1 `(n, n*0xc0)`.

| Ruta | Estado |
|---|---|
| Catálogo vivo | CONNECTED completo: Version 16.70, 6 servidores / 88 redes, 464/464 campos, 0 sellados (200 dos veces byte-idéntico, 2026-12-18) |
| Archivo `.js`/`.rj` | sintético verificado, sin sufijo registrable; falta archivo real |
| Texto `moretunnelvpn://` | sintético verificado; falta enlace real |
| Nube | no existe ruta que conectar |

Seed incluido `res/ae/e.js` Version 1.0, 1/1, 10/10 campos.
Resultado solo datos, sin APIs de descarga ni IDs de anuncios.
Sin Play Integrity en la ruta: Pedro no envía el catálogo por canal.
No repetir hasta build más nueva que 2.1/code 21.

```bash
python3 More_Tunnel_VPN.py --self-test
python3 More_Tunnel_VPN_archivos.py --self-test
```
