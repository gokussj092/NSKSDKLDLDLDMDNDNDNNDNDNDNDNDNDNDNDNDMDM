# Aura Net VPN v1.11.06.4 (24) — análisis

Paquete `civ.snipher.v2ray`, versionCode 24, versionName `v1.11.06.4`
(manifiesto binario). Bundle `.apks` (44,644,124 B, sha256
`c074a994987233b12ecb436e1e621793917375636111f735abdcd8014254de79`):
base + split_config.arm64_v8a + es + xhdpi. Familia StrongTeam/Sandok:
fork v2rayNG, núcleo Go `libgojni.so` (AndroidLibXrayLite v2.5),
`assets/configfile.json` incluido, strings dex ofuscadas LSParanoid.

## Estado previo (CAT 140, head 8a4f3ed5)

181 apps / 326 formatos / 103 supplied. Aura ya tenía tarjeta
`aura-net-vpn`, ruta `.aura` (C0/C8, "Aura Net VPN AuraNet_v9"),
decoder `Aura_Net_VPN/` y broker GET
`https://strongteam.co/api/kidvpn/v4/aurav1.txt` (build 19). Esto es
**actualización con rotación de endpoint**, no app nueva: sin cambio
de conteos.

## Método (verificado en esta build)

- Vivo: `POST https://strongteam.co/api/auranetv2/` (URL en .rodata
  0x36d25f de libgojni.so), body `hash=xsandokUpdatex` (`xsandokUpdatex`
  en .rodata 0x349297), `User-Agent: Go-http-client/1.1`. GET a la
  misma URL devuelve HTML (9,514 B), no el catálogo.
- Sobre: Base64 con una letra marcadora insertada en el índice 3
  (Encrypt/decrypt), `salt(16)||nonce(12)||AES-256-GCM ct+tag(16)`,
  AAD=salt, clave Argon2id t=3, m=8192 KiB, p=1, 32 B.
- Claves sin rotar respecto a build 19: EXPORT 32 chars (.rodata
  0x365dfa) y FIELD 32 chars (.rodata 0x365e1a, EO/DO; asset y campos
  internos, sin marcador). Literales solo en `codec.py`.
- Funciones Go (pclntab 0x13fde60): GV, Encrypt, randomLetter,
  decrypt, EO, DO, CU, GetVerNotes en
  `github.com/2dust/AndroidLibXrayLite`.
- Campos: escaneo genérico recursivo de todo string candidato a sobre
  (base64 ≥60 chars, ≥44 B decodificados) en cualquier clave/sección,
  FIELD y luego EXPORT, recursivo si el claro es otro sobre. Sellados:
  se conservan y se reportan por ubicación; catálogo parcial honesto
  vía `decryptionStatus.complete=false` (el worker lo mapea a
  `isPartial`), archivo estricto sin fallback legacy.

## Evidencia (2026-12-18)

- Vivo POST: HTTP 200, 695,249 B, sha256
  `08e4c06faf7e6ce134367a0285a6d4fd47ab2d46efb6fc801f3119d7812379b3`
  en dos descargas idénticas; Version 2.31, 12 servidores / 693 redes,
  510 ubicaciones sobre / 510 únicos, **510/510 abiertos, 0 sellados**.
- Asset `configfile.json` (585,016 B, sobre FIELD sin marcador):
  Version 1.01, 4/663, 40/40 abiertos, 0 sellados.
- Endpoint viejo GET aún responde Version 2.22, 23/688, 535/535: es
  otro catálogo, no el de esta build; el broker debe rotar.
- Archivo `.aura`: sintético con método real (EXPORT con marcador,
  FIELD, JSON plano, campo interno, sellado estricto); **falta muestra
  real exportada en teléfono**.
- Texto: solo `v2rayng` genérico; sin esquema propio.

## HMAC

Sin HMAC aparte de archivo/catálogo; integridad = tag AES-GCM del
sobre externo y de cada campo. No se verificó autenticación al
conectar la VPN (fuera de alcance).
