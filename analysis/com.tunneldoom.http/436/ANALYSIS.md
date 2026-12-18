# TunnelDOOM VPN 4.3.6 (build 436) — actualización de tarjeta existente

Paquete `com.tunneldoom.http`, versionName 4.3.6, versionCode 436
(manifest binario; minSdk 24, targetSdk 36). APKS aportado por el dueño:
`TunnelDOOM_VPN_4.3.6_6_bwwo.apks`, 54,766,568 B, SHA-256
`5bd4a26c6e4a9f9d6224934ab2988cd67063512617d5de891df52bb517ede597`
(base `41f25f18…c78e3aa` + splits arm64/es/xhdpi).

No es app nueva ni repetición: la tarjeta `tunneldoom-vpn`, la ruta `.sks`
y el decoder ya existían (builds 424/427/430/432/435). Sin rotación de
endpoint ni de claves en 436.

## Método (sin cambios vs 435, confirmado en este binario)

- Catálogo: GET plano a `https://free.tunneldoom.space/config.json`
  (literal en classes4.dex; sin auth ni cabeceras propias, el broker manda
  `Dalvik/2.1.0`). Sobre StringCrypter: Base64(XOR con SHA-256 de
  `test_key`, literal también en classes4.dex), salt hex de 32 caracteres.
- Campos: NoobCrypt AES-256-CBC IV 0 (clases `StringCrypter`/`NoobCrypt`/
  `NoobPass` presentes en classes4.dex), Base64 con saltos Android.
- Escaneo genérico recursivo (nuevo en esta integración): toda cadena del
  documento se prueba contra el sobre NoobCrypt (padding PKCS#7 + UTF-8
  imprimible autentica), sin whitelist de nombres. Un campo conocido
  sellado queda codificado y se reporta en `decryptionStatus` (parcial
  honesto) en vez de tumbar el catálogo. Parecidos planos excluidos con
  evidencia: 4 nombres de servidor cuya forma sin espacios es Base64
  (p. ej. `1 Redicopel congelamegas`) no autentican y quedan planos.
- JSON solo datos: claves de descarga/actualizador/IDs de anuncios fuera
  (ninguna presente en la Version 560; raíz Version/ReleaseNotes/Servers).
- Asset `res/raw/noobdev.txt` byte-idéntico a 435 (SHA-256
  `e662093e…438b4`, Version 3, 1 servidor, 13/13 campos) e icono
  byte-idéntico al ya integrado (`ce33bc4e…87980`).

## Rutas

| Ruta | Estado |
|---|---|
| Catálogo vivo | CONNECTED completo: Version 560, 398 servidores, 5,174/5,174 campos, 0 sellados |
| Archivo `.sks` | parser legado Fenix (GCM/DES) sintético verificado; sin literal `.sks` en el DEX 436; falta muestra real exportada |
| Texto propio | no existe (solo ss/hy2/vless genéricos de la ruta V2Ray existente) |
| Nube individual | no identificada |

HMAC: no observado en la ruta de catálogo (igual que 435); la integridad
es el padding AES-CBC por campo, sin MAC separado.
