# ANALYSIS — MinaProNet 88.0.0 revalidación 2026-12-18

Paquete `vpn.minapronet.com.eg`, versionName 88.0.0, versionCode 88.
Base CAT 147 `82ed393e` (188 apps / 334 formatos / 112 supplied /
124 texto). Staging sin push, sin deploy, sin CAT bump.

## Repetición exacta

- `MinaProNet_VPN_88.0.0_5_isjo.apks` (65.806.546 B, SHA-256
  `55b983dd05c459f0ae6d9e2237905d45bf814a93fc06818dc88668960ca7f132`)
  y el anterior `MinaProNet_VPN_88.0.0_1_ci8x.apks` (mismo tamaño,
  SHA-256 `45a98eab074709ae47b31e46ccce4b9efea7b8688c0d12a6f4eca1dd820062b8`)
  son **idénticos por dentro**: base.apk 20.213.448 B
  (`fc05ba3d…`), split arm64 54.318.903 B (`8822e114…`), split xhdpi
  53.215 B (`03d1ee18…`); solo difiere el envoltorio zip.
- Ya integrada: tarjeta `minapronet-vpn` CONNECTED (supplied),
  formato `.mina`, decoder `MinaProNet.py` + `MinaProNet_archivos.py`,
  icono `minapronet-vpn.png`, expediente `analysis/…/88/`.
  Conteos intactos 188/334/112/124. No repetir hasta una build
  realmente más nueva que 88.0.0/code 88.
- Icono del APK `res/drawable/ic_launcher.png` 1024×1024
  (`c8c21472…`) reducido a 512×512 LANCZOS = pixel-idéntico al
  integrado (`8d53eeb7…`); se añade copia `MinaProNet.png` en el
  appDir (sourceIcon declarado pero ausente).

## Play Integrity / solo local

Solo Firebase AppCheck Play Integrity en el DEX. El catálogo público
responde 200 sin token ni firma; MinaConfig no está gateado por
integridad, está muerto del lado del vendedor. **Pedro no tiene que
descargar ni enviar catálogo por el canal.**

## Método (sin cambio) + refresco

k(): basura [A-Z][0-9][a-z] en 5-7/23-25 → Base64 → xde → PBKDF2-
HmacSHA1(10000) + AES-256-CBC. Refresco de esta revalidación:
escaneo genérico recursivo de sobres k() (forma exacta, sin
whitelist) en catálogo y archivo, solo-datos (fuera IDs de anuncios
y APIs de descarga/actualización), sellado futuro en
`decryptionStatus`, `decode()` nuevo en archivos y extensión
`mina` en supplied (antes vacía: el .mina nuevo no estaba cableado,
solo la ruta legacy C0, que queda como fallback).
