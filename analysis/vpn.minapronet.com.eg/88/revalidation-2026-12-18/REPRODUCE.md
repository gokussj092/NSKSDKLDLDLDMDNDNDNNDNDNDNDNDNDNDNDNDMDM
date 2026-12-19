# REPRODUCE

1. Comparar los dos `.apks`: SHA-256 de base.apk y splits idénticos.
2. `python3 MinaProNet.py --self-test` y
   `python3 MinaProNet_archivos.py --self-test` (stdlib puro).
3. Catálogo vivo: GET a la URL de `supplied-integrations.json`
   (UA okhttp/4.12.0) y `decode_public_servers(body)` →
   374/374/39 al 2026-12-18 (el contenido rota; el método no).
4. MinaConfig muerto: GET updater/minapronet.json → 404;
   `fetch_site(<hwid de prueba>, app_version="88")` →
   UPDATE_REQUIRED.
5. `.mina` sintético: `seal_mina(cfg)` → `decode(...)` idéntico.
