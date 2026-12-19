# B SHIELD NET 2.9 — pruebas

```bash
python -m unittest tests.test_bshieldnet -v
python decoders/Python/apps/BShieldNet/bshieldnet.py --self-test
cd cloud/web && npm test -- tests/bshieldnet-remote.test.mjs
```

`tests/test_bshieldnet.py` construye fixtures sintéticos con el
generador inverso de `bshieldnet.py` (`encrypt_profile` /
`encrypt_text`, verificado byte-idéntico contra el blob vivo) y
encryptores sintéticos de modo 1 (Threefish tweak `(i, i*64)`) y
modo 2 (PBKDF2 + AES-256) en el propio test. Valores ficticios
(`test.invalid`); ningún byte del catálogo vivo ni credencial real
va en Git.

Cobertura:

1. Catálogo sintético por codec, CLI stdin y worker aislado
   (`decode_provider_catalog('bshield-net', ...)`), vector dorado
   `tests/golden/bshieldnet_catalog_vectors.json`.
2. Escaneo genérico: campo futuro modo 0, modo 1, modo 2, campo
   sellado reportado en `decryptionStatus` por ubicación, y
   parecidos planos (hex-64, puerto, UUID, vacío) intactos.
3. Regresión modo 1: cifrado AES que termina en `0x00` abre igual
   (el pase laxo compartido lo dejaba sellado; caso vivo
   `Networks[601].Payload`).
4. Round-trip `.bshield` y enlaces `bshieldnet://` / `bshield://`
   por `file_decoder`, ruta canónica C0 y `text_bridge.dispatch`;
   rechazo de truncado, basura, HTML y perfil ajeno.
5. Manifest/registros revalidados: paquete/código, vivo 7.34
   90/792, formatos 329, supplied 108 sin `bshield-net`.
6. Resultado sin API de descarga, rutas de script ni `privateKey`.

Evidencia viva 2026-12-18 (no almacenada): GET 200 dos veces,
911.896 B, SHA-256 `17975a39…`, Version 7.34, 90/792,
4.891/4.891 campos abiertos (2.037 únicos), 0 sellados.

Pendiente:

- Un `.bshield` real exportado por la app.
- Un enlace `bshieldnet://` (o `bshield://`) real.
