# REG Tunnel VPN v1.11.27.1 (102) — actualización verificada

Paquete `io.isvsoft.pub.regtunnelvpn`, versionName `v1.11.27.1`,
versionCode **102**, minSdk 32, targetSdk 37. No es repetición: el
expediente integrado era v1.9.28.1 / 101 y la tarjeta `reg-tunnel`
se encendió en CAT 129 con la clave rotada verificada en vivo sin
este APK. Este build confirma en su propio binario lo que CAT 129
infirió de la familia StrongTeam:

- Endpoint `POST https://strongteam.co/api/regtunnelnew/` y body
  `hash=xsandokUpdatex` presentes en `libgojni.so` arm64.
- Ambas claves de formato rotadas presentes en `.rodata`
  (0x36564d / 0x36566d); la pareja pre-rotación ya no está en el
  binario y queda solo como fallback en el decoder.
- Asset `assets/configfile.json` (566,352 B, SHA-256
  `7175cecf8fa92bf8b89708f1d87c897c4d0f752b3b60e466eae01226c9c1d8c9`):
  Version 3.62, 24 Servers, 566 Networks, abre con la clave de
  campos. Sus únicos campos con forma de sobre son los 3 valores
  plantilla de `Networks[0]` (Payload/SNI/V2rayConfig), que no
  autentican y se reportan en `decryptionStatus` (mismo patrón
  plantilla que AT NET / RNV). El resto va en claro. Sustituye al
  asset viejo (Version 1.01, 1/1) que seguía en el repo.
- Vivo 2026-12-18: HTTP 200, 588,909 B, SHA-256
  `fd253a1743b65c735f446e5df57a5201df0e01522aa2775f47b030ac58635885`
  (dos descargas idénticas), Version **3.96**, **22/573**, escaneo
  genérico recursivo **172/175 campos abiertos**; los 3 sellados son
  la misma plantilla `Networks[0]`, reportados. Parcial honesto por
  esa plantilla, igual que en CAT 129 (3.95, 22/573, 172/175).
- Parecidos planos excluidos con evidencia de este build:
  `SlowDNSKey` hex de 64 caracteres (vivo 6/22 en claro, resto
  sobres; asset 24/24) y tokens `V2rayUUID` de 38/76 caracteres.
- Decoder refrescado: escaneo genérico recursivo en catálogo y
  archivos (antes whitelist de nombres en el catálogo y sin apertura
  de campos internos en archivos), stats con conteos sin valores,
  resultado JSON solo datos.

## Rutas

- **Archivo**: `.reg` (mime `application/x-reg` en el manifiesto),
  mismo sobre que el asset; sintético verificado con campos
  internos abiertos, **falta muestra real exportada**.
- **Texto**: sin esquema propio (núcleo v2rayng genérico); sin
  registro nuevo (`textPrefixes: []` se mantiene).
- **Nube/catálogo vivo**: tarjeta existente `reg-tunnel` CONNECTED/
  encendida, sin cambio de endpoint, broker ni conteos
  (183 apps / 329 formatos / 107 supplied en CAT 143).
- **Icono**: mismo arte que el integrado (512px, otro recorte); se
  conserva el integrado.
