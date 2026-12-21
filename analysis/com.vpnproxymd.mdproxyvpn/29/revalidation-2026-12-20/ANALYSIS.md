# MD PROXY VPN v1.0.8.8/code 29 — revalidación CAT 164 (2026-12-20, sin desplegar)

Repetición exacta: `base.apk` byte-idéntico al build 29 ya integrado
(SHA-256 `69b73ec1…`, 31,787,088 bytes). Splits: base +
`split_config.arm64_v8a` (12 libs nativas) + `split_config.es` +
`split_config.xhdpi`. Paquete `com.vpnproxymd.mdproxyvpn`, tarjeta
`md-proxy-vpn` ya existente, icono ya registrado. Conteos sin cambio
212 apps / 348 formatos / 135 supplied / 151 texto;
`CATALOG_VERSION` se mantiene 164.

## Rutas

- Archivo `.mdproxy`: SÍ declarado (`application/x-mdproxy`, VIEW
  content `.*\.mdproxy`) y sufijo ya registrado, pero rutaba al
  motor C0 congelado `ultra.py`. Overlay añade
  `MD_Proxy_VPN/file_decoder.py` (mismo sobre autenticado Ultra,
  escaneo genérico fail-closed, sin campo sintético) y override C8
  en `engine.py`, precedente .ultra/.ut/.ultratunnel CAT 116. La
  matriz C0 no se toca. Sintético golden completo; falta muestra
  `.mdproxy` real exportada.
- Texto: sin scheme propio; solo `v2rayng://install-config` /
  `install-sub` genérico, ya registrado. Falta enlace real.
- Cloud: suscripción genérica v2rayng, no conectada; falta
  referencia real.
- Vivo: petición exacta registrada (GET al updater fijo, UA
  `MD PROXY VPN`, sin token/auth): HTTP 200, 1,367,665 bytes,
  Version 5.54, 40 servidores / 900 redes, 20,294 hojas, 4,862
  campos cifrados únicos abiertos, 0 sellados (candidatos
  desconocidos: 0; campos conocidos fail-closed). Completo, no
  parcial: no entra en `PARTIAL_CATALOG_IDS`.
- Incluido `assets/configfile.json` Version 3.95: 56 servidores /
  859 redes, 17,622 hojas, 4,513 campos cifrados únicos, 0
  candidatos desconocidos.
- Play Integrity/AppCheck: no sella el catálogo (petición anónima
  verificada; sin PairIP). Pedro NO envía catálogo por canal.
- Tokens: ninguno; sin env que instalar.
