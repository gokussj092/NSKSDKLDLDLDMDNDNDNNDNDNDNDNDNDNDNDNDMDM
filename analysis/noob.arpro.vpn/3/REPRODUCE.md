# Reproducir

1. Descomprimir el `.apks`; `tools/axml.py base/AndroidManifest.xml`.
2. `tools/dex_strings.py base/classes.dex` (inventario de strings).
3. Extraer `res/raw/noobdev.js` de base.apk y correr
   `tools/verify_embedded.py <ruta a arpro.py> <noobdev.js>`
   (solo conteos, nunca valores).
4. `tools/live_check.py` con la URL registrada en supplied (solo
   estado/longitud/Location, sin seguir redirecciones).
5. `python3 arpro.py --self-test` (9 checks, lento: Python puro).
