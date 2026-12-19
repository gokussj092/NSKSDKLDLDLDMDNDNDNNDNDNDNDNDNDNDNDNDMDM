# NOYPI VPN 1.8 — SP-DECODE

App `org.noypivpn.xyz` 1.8 (build 18), familia RENZ. App nueva en el
catálogo: sin tarjeta, supplied, icono, sufijo ni carpeta propia en
CAT 146 (`889a4f93`, 186 apps / 332 formatos / 110 supplied), y sin
perfil `noypivpn` en `decoders/Python/renz.py` (el material coincide
con el perfil `vipsnipherpro`).

- `NOYPI_VPN.py` — catálogo en vivo. La app pide
  `https://raw.githubusercontent.com/Civ3snipher/NOYPI-VPN-PRO/refs/heads/main/update.js`
  con cabeceras GitHub y `Authorization: Bearer <token embebido en la
  app>`. Sin token devuelve HTTP 404 (repo privado); con él, HTTP 200
  dos veces el 2026-12-18, 2.752 B, SHA-256 `9a3f6232…`. El token no
  va en el repo: al desplegar se configura la env de operador
  `SPDECODE_NOYPI_GITHUB_TOKEN` (secretHeader del supplied, patrón
  Cloud Custom); sin ella, `REMOTE_NOT_CONFIGURED`. Catálogo vivo:
  Version = correo del operador (cadena no numérica), 1 servidor /
  1 red, escaneo genérico 18/18 campos abiertos (modo 0: 10, modo 1
  Threefish tweak `(0,0)`: 4, modo 2: 4), 0 sellados. Nada se quita
  del JSON de resultado.
- `NOYPI_VPN_archivos.py` — archivo/texto: `noypivpn://` (esquema que
  la app comparte/importa por pegado) y archivo de actualización
  `.js`/`.rj` (mismo sobre modo 0; sufijo genérico no registrado).
  `.noypivpn` se registra como override C8 (patrón `.letsvpngo`) para
  enrutar al decoder; la app no declara sufijo propio. Verificación
  sintética más el cuerpo vivo abierto como `.js`: falta muestra real
  exportada y enlace real.
- Sin ruta cloud de configs que conectar (Firebase solo
  mensajería/analítica). Sin Play Integrity ni solo-local: PairIP es
  licencia, no puerta del catálogo; no hace falta que Pedro envíe el
  catálogo descargado/local, solo configurar la env del token al
  desplegar.
- Solo stdlib. `--self-test` en ambos módulos.
