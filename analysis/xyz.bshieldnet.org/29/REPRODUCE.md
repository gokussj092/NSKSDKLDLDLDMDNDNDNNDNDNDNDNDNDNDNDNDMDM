# REPRODUCE — B SHIELD NET 2.9 (29)

Sin ejecutar el APK; análisis estático + GET público.

1. Extraer el APKS; manifest binario de `base.apk` da paquete
   `xyz.bshieldnet.org`, 2.9/code 29, intent-filter `.bshield`.
2. En `split_config.arm64_v8a.apk`, `lib/arm64-v8a/libovpn3.so`
   contiene seed/IV/salt del perfil `bshield` de
   `decoders/Python/renz.py` en 0x27f4a8 / 0x27f4c8 / 0x27f488.
3. Decoder:
   - `python decoders/Python/apps/BShieldNet/bshieldnet.py --self-test`
   - `python decoders/Python/apps/BShieldNet/server_catalog_decoder.py --download`
     (vivo 7.34, 90/792; no almacenar la salida en Git)
   - `python decoders/Python/apps/BShieldNet/bshieldnet.py perfil.bshield`
   - `python decoders/Python/apps/BShieldNet/bshieldnet.py --text 'bshieldnet://...'`
4. Tests: `python -m unittest tests.test_bshieldnet -v` sobre el
   árbol CAT 144 + overlay + shared.
