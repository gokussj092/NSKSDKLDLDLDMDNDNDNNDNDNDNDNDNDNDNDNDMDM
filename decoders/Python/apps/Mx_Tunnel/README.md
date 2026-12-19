# Mx Tunnel Mx-Build36 — staging (sin push, sin deploy, sin CAT bump)

Paquete `com.mxdev.tunnel`, versionCode 36, versionName Mx-Build36.
**REPETICION** de la tarjeta ya conectada `mx-tunnel-pro` (Mx Tunnel PRO,
agente Mx-Build48, proveedor legado en `server-vpn-provider.mjs`): misma
familia rased.vpn, mismo `gremlin.json`, mismo Base64 -> XXTEA modificado.
No crear tarjeta ni supplied nuevos. La aportacion nueva es la ruta de
archivo `.mxt`, no registrada en CAT 148 (191 apps / 336 formatos /
115 supplied / 126 texto).

- Catalogo vivo: GET `rasedpanel.xyz/updater/750b71355b025b19884ee835b759d6`,
  200 sin auth/integridad (agentes Build48 y Build36, cuerpo identico),
  Version 611, 40 Free_servers, 0 Premium/Vip/Private, 1452 Payloads,
  16336/16336 campos hoja, 0 sellados. Asset `gremlin.json` Version 472,
  34/1419, 15919 campos. LIAPP presente pero no bloquea la descarga;
  Pedro no tiene que enviar el catalogo por el canal.
- Archivo `.mxt`: manifiesto `ImportTweakActivity` `.*\.mxt`;
  hex -> XOR clave compartida 12 B (presente en `libputils.so` de este
  APK, .rodata 0xc5387) -> JSON. Sintetico verificado; **falta muestra
  `.mxt` real exportada**.
- Texto/nube: sin esquema propio ni ruta cloud que conectar.
- Icono: `res/drawable/ic_app_icon.png` 512x512, SHA-256 `bcdaa944c2d85c6c976d2817cedd22f9e83ac0767915bf4f52af98c8132550b8`.
  La tarjeta existente conserva su icono `mx-tunnel-pro.png`; este PNG es
  el del decoder/expediente.
