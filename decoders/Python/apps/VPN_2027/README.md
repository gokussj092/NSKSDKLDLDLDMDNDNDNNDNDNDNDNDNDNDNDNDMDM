# VPN - 2027 (com.free.supervpn.andr) 1.1.1, code 11

Nueva en SP-DECODE (no estaba en CAT 168, 227 apps), parcial
honesta de catalogo: no hay lista de servidores, hay UNA config
Xray de sesion por descarga firmada.

- Live: GET https://boot.fastun.us/v1/config/sz0e?uid=<uuid>&token=<base64>
  [&country=<iso2>] (defpackage.uz1/k93). uid = UUID aleatorio
  persistido; token = Base64("ts:nonceHex:hmacHex"),
  HMAC-SHA256 con clave de la app sobre "ts:nonceHex".
  El secreto NO va en el repo: env SPDECODE_VPN2027_HMAC_SECRET,
  fail-closed (broker firmado, como Singapore Plus).
- Respuesta binaria con trailer de 48 B (A|B|C):
  C=MD5(A+B+A+B), clave AES-128=MD5(A+C), IV=MD5(B+C),
  AES/CBC/NoPadding + padding manual -> JSON Xray completo.
- Verificado 2026-12-24: vivo HTTP 200, 3.264 B, 74 hojas,
  3 inbounds, 4 outbounds (DIRECT/REJECT/S0 http/S1
  vless+reality), 6 reglas, 0 sellados. Cuerpo guardado previo
  abre igual; unica diferencia: puerto de S0.
- Archivo/texto/nube: sin formato propio; QR/clipboard con
  esquemas genericos v2rayNG (vmess/vless/ss/socks/trojan/
  wireguard/horizon). SUrlBox del DEX es heredado sin uso.
