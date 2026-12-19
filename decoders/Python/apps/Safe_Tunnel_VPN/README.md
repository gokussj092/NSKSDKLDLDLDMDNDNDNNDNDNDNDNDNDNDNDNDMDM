# Safe Tunnel Vpn 1.5 — SP-DECODE

App `com.safetunnelvpn.app` 1.5 (build 15), familia RENZ. App nueva en el
catálogo: el perfil `safetunnel` ya existía en `decoders/Python/renz.py`
(`.safetunnel` / `safetunnel://`), pero no había tarjeta, supplied, icono
ni carpeta propia en CAT 145.

- `Safe_Tunnel_VPN.py` — catálogo en vivo. La app pide
  `https://24tunnel.xyz/api/files/app?json=e89b2dd4b2d9a8a3111a`, pero ese
  token devuelve el cuerpo **truncado a 20.000 caracteres** (prefijo exacto
  del completo; la propia app no puede actualizar). El módulo usa el token
  completo histórico del perfil `safetunnel`
  (`...?json=ff50be4e4a84ee43a260`): Version 1.3.54, 40 Servers /
  377 Networks, escaneo genérico 2.326/2.326 campos abiertos (2.270 sobres
  Base64 modo 0/1/2 + 56 portadores invisibles U+200B/U+200C/U+200D de
  Username/Password), 0 sellados. Nada se quita del JSON de resultado.
- `Safe_Tunnel_VPN_archivos.py` — archivo/texto: `safetunnelvpn://`
  (esquema que la app comparte/importa por pegado), alias `safetunnel://`
  y `rlb://`, archivos `.safetunnel` / `.rlb` (importación verificada en
  código) / `.mhr` (intent-filter del manifest; el código exige `.rlb`).
  El archivo de actualización `.js`/`.rj` lleva el mismo sobre; el sufijo
  genérico no se registra. Verificación sintética: falta muestra real.
- Sin ruta cloud de configs que conectar (Firebase solo
  mensajería/analítica). Sin Play Integrity ni solo-local: GET público.
- Solo stdlib. `--self-test` en ambos módulos.
