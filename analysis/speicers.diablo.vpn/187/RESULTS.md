# Resultados (2026-12-20)

- Vivo como la app (GET, Accept octet-stream, UA Dalvik): servidores
  gen.spei.click HTTP 200, 411783 bytes, Version 3, 267 registros,
  3750 campos hoja / 3040 no vacios, 0 sellados, descifrado completo
  con el decoder existente (firma + todos los registros + campos).
- Usuarios host nuevo: HTTP 404 "Todavia no hay un catalogo publicado".
  Se conserva la fuente anterior GitHub (Version 5, 1 registro, 8 hojas,
  0 sellados; registro identico al asset 187 Version 1) porque el broker
  paired exige ambas fuentes y cambiarla romperia el catalogo entero.
  Cuando el host nuevo publique usuarios, rotar tambien esa URL.
- Control fuente anterior servidores GitHub: Version 32, 267 registros,
  completo; difiere del nuevo en 5 registros. La app 187 ya no la usa.
- Assets 187 completos: servidores Version 1/267, usuarios Version 1/1.
- Sin Play Integrity/sesion/Keystore en descarga ni descifrado: Pedro no
  tiene que enviar catalogo por el canal. Falta muestra real de archivo
  importado (sin sufijo registrable).
- Conteos: sin cambio (actualizacion en sitio; CAT 161 se mantiene,
  apps/formatos/supplied/texto sin variacion por esta app).
