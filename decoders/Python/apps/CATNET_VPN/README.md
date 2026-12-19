# CATNET VPN | FAST SECURE VPN — 1.3.9 (build 43)

Actualización de la tarjeta existente `catnet-vpn` (antes 1.2.7/build 29),
verificada en el APKS de Play `CATNET_VPN___FAST_SECURE_VPN_1.3.9_7_uqg1.apks`
(base + splits arm64/es/xhdpi; paquete `net.catnet.vpn`, minSdk 32,
targetSdk 36). App Flutter + núcleo Kotlin `net.xj.vpn`. Icono publicado
byte-idéntico al de 43 (`f6d8e484…`, 192×192), no se repone.

## Catálogo vivo — parcial honesto, Play Integrity

- Base de la app: `https://host.pussyvpn.com/xjvpn/` (antes
  `pussyvpn.com`); payloads en `https://xjdev.net/xjvpn/`.
- Preflight `mobile/public/app-update?app_key=pussy_vpn&
  current_version_code=43`: HTTP 200, latest 43/1.3.9,
  `integrity_required: true` + `integrity_challenge`.
- `servers`, `payloads`, `xray_payloads`, `v2ray-configs` y `accounts`:
  HTTP 403 `modified_app: true` en los tres hosts, también con las
  cabeceras estáticas exactas de 43. La app usa Play Integrity de sesión
  diaria (`X-XJ-Integrity-Token/Session/Challenge`, `X-XJ-Request-Hash`,
  `play_integrity_daily_session_v1`) y PairIP.
- No se fabrica attestation ni sesión: el preflight detiene la descarga
  (`CATNET_INTEGRITY_REQUIRED` / `REMOTE_NOT_CONFIGURED`). Si el servidor
  deja de exigir integridad, el catálogo (JSON plano completo, 41 campos
  `ServerDto` en 43) abre sin cambios.
- **Pedro: descargar/enviar el catálogo desde el teléfono por el canal,
  aunque nunca entre en la app.**

## Archivo / texto / nube

- Archivo `.xj` (`xj-config-v1`, libre o bloqueado con contraseña del
  exportador) y texto `xj://` (`xj-link-v1`) + `xjgcp://`: mismo
  `XjConfigCodec`/`GcpHostUpdateCodec` de XJ VPN (PBKDF2-HmacSHA256
  120 000, AES-256-GCM), ya registrados y decodificados por
  `decoders/Python/apps/XJ_VPN/XJ_VPN_archivos.py`. Sin cambio de conteos.
  Sintético con los 41 campos de 43: 43/43 hojas, 0 sellados (libre,
  bloqueado y enlace). Falta muestra `.xj`/`xj://` real exportada.
- Sin `xjdev://` ni `xjvpn://` en esta build (siguen registrados por
  XJ VPN). Sin deep-link en el manifiesto: importación en la app.
- Nube: `accounts`, `v2ray-configs` y rewards tras la misma puerta de
  integridad; sin esquema cloud registrable que conectar.
