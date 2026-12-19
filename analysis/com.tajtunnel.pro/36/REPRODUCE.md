# Reproducir

1. `Taj_Tunnel_Pro.py` sin argumentos descarga el catalogo vivo y
   emite el JSON completo; con ruta de archivo descifra un cuerpo
   guardado (asset `gremlin.json` o respuesta del updater).
2. `Taj_Tunnel_Pro_archivos.py <archivo.taj>` emite el JSON del
   perfil; round-trip con `encrypt_profile_text`/`decode`.
3. Tests: `python3 -m unittest tests.test_taj_tunnel_pro`.
