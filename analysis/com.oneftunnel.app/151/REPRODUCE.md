# REPRODUCE — 1FTunnel 0.7.25/151

Rutas relativas a la raíz del repo. Los fixtures son sintéticos; no hay
red ni credenciales reales.

## 1. Análisis estático del APK

```bash
~/workspace/http-custom-update/venv/bin/python   analysis/com.oneftunnel.app/151/tools/analyze_151.py   /ruta/a/1FTunnel-v0.7.25-build151.apk
```

Esperado: package `com.oneftunnel.app`, versionName `0.7.25`,
versionCode `151`, SHA-256 del APK registrado en `MANIFEST.json`,
clases `ConfigSeal*`, prefijos compacto/QR y etiquetas KDF v1/v2 sin v3.

## 2. Regenerar fixtures sintéticos

```bash
~/workspace/http-custom-update/venv/bin/python   analysis/com.oneftunnel.app/151/tools/make_fixtures_151.py
```

Esperado: 16 textos en `tests/fixtures/` (plain/locked/sealed/v6 ×
file/compact/qr_compact/qr_full) y `expected.json`. Hosts
`*.ejemplo.test`, usuario/clave inventados y sello sintético.

## 3. Self-test del decoder stdlib

```bash
python3 decoders/Python/apps/OneFTunnel/1FTunnel.py --self-test
```

Esperado: **17/17 OK**, incluido enlace corto 151, QR `1FTC:` y
`1FTSEAL1:` parcial.

## 4. Tests del método y del repo

```bash
~/workspace/http-custom-update/venv/bin/python -m unittest   analysis.com.oneftunnel.app.151.tests.test_method_151 -v
~/workspace/http-custom-update/venv/bin/python -m unittest   tests.test_oneftunnel151 -v
```

Si el árbol no tiene paquetes `__init__.py` para el expediente, ejecutar
el archivo directamente:

```bash
~/workspace/http-custom-update/venv/bin/python   analysis/com.oneftunnel.app/151/tests/test_method_151.py -v
~/workspace/http-custom-update/venv/bin/python   tests/test_oneftunnel151.py -v
```

## 5. Compilación y JSON

```bash
python3 -m py_compile   decoders/Python/apps/OneFTunnel/1FTunnel.py   decoders/Python/apps/OneFTunnel/codec.py   cloud/workers/python/engine.py   cloud/workers/python/text_bridge.py   tests/test_oneftunnel151.py
python3 -m json.tool cloud/web/content/text-formats.json >/dev/null
python3 -m json.tool cloud/web/content/supplied-integrations.json >/dev/null
python3 -m json.tool cloud/web/content/file-formats.json >/dev/null
python3 -m json.tool decoders/Python/apps/OneFTunnel/manifest.json >/dev/null
```

## 6. Muestra real pendiente

Cuando exista, probar fuera del repo y no copiar credenciales:

```bash
python3 decoders/Python/apps/OneFTunnel/1FTunnel.py   --file /ruta/fuera-del-repo/perfil-151.1ftnl
```

Registrar solo payloadVersion, tipo, transporte, `isPartial`,
`minimumAppBuild` y si el campo sellado fue detectado.
