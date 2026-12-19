# RA Tunnel Lite — org.ratunnellite.xyz

**App:** RA Tunnel Lite · **Paquete:** `org.ratunnellite.xyz` · **Versión:** 1.4
(build 14, minSdk 24, targetSdk 36) · **Familia:** RENZ · **Estado: CATÁLOGO
VIVO DESCIFRADO Y VERIFICADO (actualización de tarjeta existente)**

APKS analizado: `RA_Tunnel_Lite_1.4_36_tdat.apks` (el `36` del nombre es
compileSdk, no versionCode; manifiesto y BuildConfig dicen 1.4/code 14).
Splits: base + `split_config.arm64_v8a` (10 `.so`: libdns, libgojni,
libhysteria2, libmmkv, libotensahorse, libovpn3, libpdnsd, libtun2socks,
libudp, libv2raysocks) + es + xhdpi. El cifrado RENZ vive en `libovpn3.so`.

## Catálogo en vivo (verificado 2026-12-18)

- **URL nueva:** `https://raw.githubusercontent.com/rajon-apps-2026/RA-Tunnel-Lite-Updater/refs/heads/main/update.js`
  (la URL de 1.3 en el host anterior ya no responde: cierra sin respuesta).
  La URL va ofuscada en el dex (`hl.a(long)`, desofuscada y verificada contra
  el nombre de paquete).
- **Petición exacta de la app:** GET Volley `StringRequest`, sin cabeceras
  ni cuerpo, User-Agent Dalvik por defecto. Sin Play Integrity ni sesión:
  PairIP solo chequea licencia local y el GET público responde 200 completo
  desde el servidor. Pedro no tiene que enviar el catálogo por el canal.
- **Respuesta:** una sola línea Base64 (155.608 B en la verificación).
- **Versión del catálogo:** `460` · **Servidores: 13** (4 OpenVPN proto 0,
  3 UDP proto 2, 5 V2Ray proto 3, 1 SlowDNS proto 4) · **Networks: 182**
  (83 con Payload, 104 con SNIHost) · **SSLNetworks: 0**.
- **Campos:** escaneo genérico recursivo sin whitelist (incluye V2Ray,
  SlowDNS y ProxySettings anidados, que el decoder de 1.3 dejaba sellados):
  **1.092/1.092 sobres abiertos, 2.870 campos hoja, 0 sellados**, sin
  segunda capa. Dos campos contienen un enlace `vmess://` ya en claro tras
  descifrar (JSON Base64 estándar, verificado por dentro).

## Cifrado (sin cambios desde 1.3)

Cuerpo = `Base64( AES-128-CBC( XXTEA( JSON ) ) )`, clave
`SHA-256(SIGN_KEY)[:16]`, IV cero, PKCS#7; cada campo string cifrado igual.
La semilla sigue en `libovpn3.so` (ver decoder). Sin paso "-2 por byte".

## Rutas

- **Archivo:** importa actualización de catálogo `.js`/`.rj` (mismo sobre
  RENZ; sintético verificado con el cuerpo vivo). `.js`/`.rj` son sufijos
  genéricos compartidos por otras apps RENZ: sin sufijo registrable, por eso
  no hay `RA_Tunnel_archivos.py`. Falta muestra `.js`/`.rj` real de usuario.
  Importa además `.ovpn`/`.conf` genéricos (ya cubiertos).
- **Texto:** sin esquema propio (solo enlaces estándar vless/vmess internos).
- **Nube:** no existe ruta cloud que conectar.
- **Catálogo vivo:** CONNECTED completo, arriba.

## Uso

```bash
python3 RA_Tunnel.py                 # descarga y muestra el catálogo vivo
python3 RA_Tunnel.py --json          # + vuelca el JSON descifrado
python3 RA_Tunnel.py --out out.json  # guarda el JSON descifrado
python3 RA_Tunnel.py --file body.b64 # decodifica un cuerpo guardado
python3 RA_Tunnel.py --self-test     # pruebas de respuesta conocida
```

Solo biblioteca estándar de Python.

## Pendientes

- Muestra `.js`/`.rj` real suministrada por un usuario (la sintética ya abre).
- No repetir hasta build realmente más nueva que 1.4/code 14.
