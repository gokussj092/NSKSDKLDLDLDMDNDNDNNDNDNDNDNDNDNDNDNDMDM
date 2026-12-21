# REPRODUCE — STLRAY 47

1. Confirmar identidad: AndroidManifest de base.apk =
   `com.stlray.thvpn`, versionName 1.1.47, versionCode 47.
2. Reintentar la fuente viva histórica de `../36/REPRODUCE.md`:
   responde HTTP 410 Gone (2026-12-20).
3. Inspeccionar el split arm64: `libnetcodec.so` presente;
   la ruta de catálogo 47 exige identidad de dispositivo
   nativa, no reproducible offline con el material actual.
4. Verificar overlay: `tests/test_cat164_stlray.py`.
Pendiente: ZIP de catálogo del teléfono + `.sray` + `sray://`
reales para cerrar vivo/archivo/texto.
