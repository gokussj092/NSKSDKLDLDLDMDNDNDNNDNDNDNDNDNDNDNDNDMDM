# Kumasi VPN 205.0.0 (com.kumasi.kumasivpn) — CAT 167 staging

APK `.apks` 48 MB, SHA-256 2b9d0c133c6b529a26acfd66edd33abcef27c8646a7b00c00228bd96a2c9dc54;
base.apk d0aafb243ab91d10391e57d5a00c211d56f449f38eb9053e7f21584f2a77f7ec.
versionCode 205, minSdk 32, targetSdk 36. Familia Tekidoer
(`com.tekidoer.sshbase`), R8 + cadenas `fm3`, PairIP presente pero el
catálogo responde sin integridad/auth. Nueva: sin kumasi/kmv en CAT 166.

## Catálogo vivo
Semilla embebida `ps1.b` (v1.0, 1 servidor/1 tweak) apunta a
`url_updater` GitHub raw. Sobre: Base64 → XXTEA variante `g92`
(clave `TekidGen.v1ByTekidoerDevs` truncada a 16 B, delta no estándar
de aritmética Java) → JSON. Campos con XOR UTF-16 `po1`
[30482,14551,22566,~] por índice%4; escaneo recursivo genérico.
Resultado sin `url_updater` ni IDs de anuncios.

## Archivo / QR / nube
`.kmv` = Base64(JSON `KUMASI_CONFIG`, bytes −18); internos doble-Base64;
`Server` JSON anidado XOR. Expiración/DeviceID/root/instalador y
contraseña (`MyPass` en claro) son chequeos del cliente. QR = mismo
payload sin prefijo. Nube = mismos bytes en Firebase Storage
(`primeplus-vpn.firebasestorage.app`) como `<clave 27>.kmv`.
