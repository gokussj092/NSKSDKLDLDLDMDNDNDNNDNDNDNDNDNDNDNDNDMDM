# TunelGuard VPN 20.5

Paquete `tunnel.guard.vpn`, versionName **20.5**, versionCode **205**.
Tarjeta existente conectada en CAT 152: antes `remote:null` por el
404 de la build 12.8; ahora supplied CONNECTED.

| Ruta | Estado |
|---|---|
| Catálogo vivo | CONNECTED completo: GET plano a `tg.js` (GitHub raw, sin cabeceras propias, como la app), sobre STGCM3.TG, Version 7.3 rev73, 54 servidores + 1.065 tweaks, 12.706/12.706 campos, 0 sellados (verificado en vivo 2026-12-18; fuera `url_updater` y 7 IDs de anuncios) |
| Archivo `.tgv` | sintético verificado (AES-128-CBC + doble Base64 + Server JSON XOR; discriminador VC VPN intacto); **falta muestra real exportada por 20.5** |
| Texto | sin esquema propio (solo vmess/vless estándar) |
| Nube | sin enlace de config que conectar |

Sin Play Integrity sellando el catálogo (solo librería/PairIP):
Pedro no envía catálogo por el canal. Icono sin cambio
(byte-idéntico). No repetir hasta build más nueva que 20.5/205.
