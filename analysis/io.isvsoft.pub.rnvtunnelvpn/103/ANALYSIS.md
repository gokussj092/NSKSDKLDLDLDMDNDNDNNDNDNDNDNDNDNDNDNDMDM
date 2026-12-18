# RNV Tunnel VPN v1.11.27.1 (103) — actualización verificada

Paquete `io.isvsoft.pub.rnvtunnelvpn`, versionName `v1.11.27.1`,
versionCode **103**. No es repetición: el expediente integrado era
v1.9.28.1 / 101 y la tarjeta `rnv-tunnel-vpn` se encendió en CAT 129
con la clave rotada verificada en vivo sin este APK. Este build
confirma en su propio binario lo que CAT 129 infirió de la familia:

- Endpoint `POST https://strongteam.co/api/rnvtunnelnew/` y body
  `hash=xsandokUpdatex` presentes en `libgojni.so` arm64.
- Ambas claves de formato rotadas presentes en `.rodata`
  (0x36564d / 0x36566d); la pareja pre-rotación ya no está en el
  binario y queda solo como fallback en el decoder.
- Asset `assets/configfile.json` (566,352 B, SHA-256
  `7175cecf8fa92bf8b89708f1d87c897c4d0f752b3b60e466eae01226c9c1d8c9`):
  Version 3.62, 24 Servers, 566 Networks, abre con K2. Sus únicos
  campos con forma de sobre son los 3 valores plantilla de
  `Networks[0]` (Payload/SNI/V2rayConfig), que no autentican y se
  reportan en `decryptionStatus` (parcial honesto del asset; mismo
  patrón plantilla que AT NET / REG). El resto va en claro.
- Vivo 2026-12-18: HTTP 200, 537,045 B, SHA-256
  `a62ebe2f49711a0d1bd522bec97de34cc5915cc963819be77252ddf053e29316`
  (dos descargas idénticas), Version **4.33**, **27/503**,
  escaneo genérico recursivo **220/220 campos abiertos, 0 sellados**.
- Parecidos planos excluidos con evidencia: `SlowDNSKey` hex de 64
  caracteres en el asset (24/24) y tokens `V2rayUUID` de 38/76
  caracteres en vivo (19 + 8; el único de 76 decodificable en
  Base64 no autentica, es token plano).

## Rutas

- **Archivo**: `.rnv` (mime `application/x-rnv` en el manifiesto),
  mismo sobre K2 que el asset; sintético verificado, **falta
  muestra real exportada**.
- **Texto**: sin esquema propio (núcleo v2rayng genérico); sin
  registro nuevo.
- **Nube/catálogo vivo**: tarjeta existente `rnv-tunnel-vpn`
  CONNECTED/encendida, sin cambio de endpoint ni de conteos
  (182 apps / 328 formatos / 106 supplied).
- **Icono**: mismo arte que el integrado (512px); se conserva.
