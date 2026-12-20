# SuperFlash VPN 187.0.1/code187 - analisis (CAT 161)

Actualizacion de la tarjeta existente `superflash-vpn` (184.0.1/code184,
PR #96); no es app nueva ni repetida sin cambios: el updater rota de host.
Paquete speicers.diablo.vpn, versionName 187.0.1, versionCode 187,
minSdk 23, target/compileSdk 36. .apks SHA-256
0dfa9c21d9552360970dba47c491d6690fa1cf47bb75c18e2c94ddb0cd7de245;
base.apk SHA-256
902dd6d32a26586c9b44819350e47e024118aa644387b77eca7aad4d64226ae7.
Splits: base + arm64_v8a + es + xhdpi. Icono mipmap-xxxhdpi identico al
de 184 (192x192, SHA-256 69a0efc8...), sin cambio de icono.

Catalogo: SV5C v2 release 157 (Configs + sfZL2MT9qNr7 + nativo
libspeigoshield.so, x.h7.q con PlayAutomaticIntegrityProtection en la app,
pero el material offline ya recuperado en 184 sigue abriendo todo sin
sesion/integridad/Keystore). Updater sfS3t0u5TKMD caso 5: GET plano
HttpURLConnection, Accept application/octet-stream, sin UA propio (Dalvik),
sin auth, limite 8 MiB; URLs ofuscadas XOR en sfLZGvPE1o19.sfdyCE8BBYQF:
servidores y usuarios en gen.spei.click/updates/superflash/. Assets
vault_updates/servers.sv5c (Version 1, 267) y users.sv5c (Version 1, 1);
fallback flags/config.png (Version 2, 234, presentacion antigua).

Archivo: importacion interna por selector (onActivityResult) que escribe
el contenido como r5b2_web1_servers.sv5c, sin sufijo/intent registrable;
falta muestra real de importacion, no se registra formato. Texto: ninguno.
Nube: ninguna (catalogo paired servers/users existente).
