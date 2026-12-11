# AMBER CUSTOM — archivos .rr

App: AMBER CUSTOM, paquete `com.ambercustom`, versionCode 14,
versionName `1.2.7` (verificado en el AndroidManifest descompilado).
APK `app-arm64-v8a-release.apk`, SHA-256
`fabf71ea269b5b002f1886256a086edb4888a00ef6b2756f261e8ac1bd5a035c`.

**No es Amber V2Ray** (la app integrada antes con `.amberv2ray`):
paquete distinto (`com.ambercustom` vs. la de V2Ray), formato distinto
(`.rr` con magic `RR01`) y base distinta (RustRay/Xray con puente SSH
en Rust, `io/rustray/app/RustSshBridge.java`). En el worktree de
referencia no existe ningun decoder de `com.ambercustom` ni ninguna
mencion a "amber" en `decoders.json`, `RECENT_DECODERS.md` ni en los
`manifest.json` de los decoders (busqueda 2026-12-11).

## Formato .rr

Extraido del APK 1.2.7 (`RustSshBridge.decryptRr/encryptRr`, `O0/A.java`):

- Layout: `"RR01" || nonce[12] || ciphertext || tag[16]`
- Cifrado: AES-256-GCM, AAD = `RR01-RUSTRAY-CONFIG-V1`
- Clave AES-256 fija de la app: `SHA-256(AAD || mezclado)`, donde el
  mezclado parte de 32 bytes a 106 y se transforma con la cadena ASCII
  `K9GTbjpPXZ0z60POq/SZ3cdCJly2sutmdDcxS4eJcAo=` (rotaciones de 8 bits
  + XOR) y 4 rondas de difusion. Clave resultante:
  `0ea98fee4308217796b9fcb07833f076fff23e78961938bae7cfee071ac6c0ff`
- Contenido: JSON UTF-8
  `{"v":1, "lockServer":bool, "lockPayload":bool, "expiryEpochMs":int,
    "notesHtml":str, "profile":{...}}` con 41 campos de perfil en claro
  (servidor, puerto, credencial/UUID, SNI, host, path, network,
  sshUsername, payload, slipstream...). Ver `amber_custom.py` para el
  listado completo.

## Catalogo en vivo

**No hay.** Evidencia: el descompilado no contiene ningun cliente HTTP
(ni `HttpURLConnection`, ni OkHttp/Retrofit, ni `new URL(`), no hay
ninguna URL en el codigo ni en `assets/`, y el manifest solo registra
la importacion de archivos `.rr` (content/file, `.*\.rr`). La app
tambien importa enlaces estandar `vless://`/`vmess://`/`trojan://`/
`ss://` (via Xray), que SP-DECODE ya decodifica por sus vias
habituales. Por tanto: decoder solo de archivos, 0 servidores de
catalogo.

## Uso

```sh
python3 amber_custom.py <archivo.rr> [-o salida.json] [--link]
python3 amber_custom_archivos.py <archivo.rr> [-o salida.json]
python3 test_amber_custom.py   # 7 tests: round-trip, archivo real, rechazos
```

Requiere: `cryptography`, Python >= 3.10. Sin acceso a red.

## Archivos

- `amber_custom.py` — decoder principal (.rr -> JSON, `--link` para el
  `vless://` equivalente).
- `amber_custom_archivos.py` — wrapper de archivos (misma salida).
- `test_amber_custom.py` — 7 tests (7/7 OK).
- `amber_custom.png` — icono original 200x200 (de `mipmap-xxxhdpi`,
  WebP 192x192), SHA-256
  `2aed2bca388d6455500baa46104d275e86a94a3e88d9c2b3adb26407bec17eed`.
- `danaelssh-bababa.json` — resultado descifrado del archivo real
  (solo datos descifrados, sin APIs de descarga).
- `manifest.json`, `REPORT.md`.
