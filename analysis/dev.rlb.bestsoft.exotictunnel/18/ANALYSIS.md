# Exotic Tunnel Plus 1.8/code 18

Package `dev.rlb.bestsoft.exotictunnel`, base.apk SHA-256 `fd53752273147c2281f0157853ecf2f0683c034e8ad2f9cd9f3429102a651fbe`,
.apks SHA-256 `3137b5494fa7bf39904918131a296ae9dcf73ae61517e438328ccb97a975b8d5`. Splits: base, arm64_v8a (libovpn3.so con
RENZ nativo), es, xhdpi. Identidad NUEVA en remoto 2342d6c5 (sin
tarjeta/supplied/texto; distinta de exoticfast-vpn ya integrada).

Catalogo vivo GET `exoticfastvip.xyz/api/app` con token en query
(solo env `SPDECODE_EXOTIC_TUNNEL_PLUS_CATALOG_TOKEN`, secretQuery;
nunca en git/chat). Correccion 2026-12-21: el literal
`tigervipfastvpn.xyz/api/app` integrado en CAT 164 es un senuelo
muerto del DEX (en onResume solo se lee su host y se descarta; en
produccion no resuelve DNS). La descarga real esta en
`yp.onPostExecute` tras el chequeo anti-tamper: URL ofuscada
`exoticfastvip.xyz/api/app` con un token distinto, sin fallback.
El kill-switch remoto (pastebin) no rota el host. Fetch fresco
2026-12-21: 11.480 B, Version 17.7, 7 servers, 8 networks, 253
hojas, 0 sellados, completo (mismo cuerpo que los dos preservados
de 2026-12-20, 93/93 sobres abiertos). Bundled Version 1.0, 1/1.
Auth de cuenta en el mismo host (`/api/<segmento>/auth`): no es
cloud de configs, no conectada. Sin Play Integrity en el catalogo.
