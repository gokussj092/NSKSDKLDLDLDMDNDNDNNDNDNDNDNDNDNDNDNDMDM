# REPRODUCE — Fx Tunnel 4.8 revalidación 2026-12-18

1. Verificar SHA-256 del APKS y de cada split (ver MANIFEST.json);
   los 4 splits coinciden byte a byte con el APKS de 2026-11-17.
2. `python3 decoders/Python/apps/Fx_Tunnel/Fx_Tunnel.py --apks base.apk --summary`
   → Version 10288, 29 libres, 1.353 payloads.
3. Regenerar a un temporal y comparar con el bundled.json del repo:
   difieren solo Username/Password (sellados en el repo).
4. `python3 decoders/Python/apps/Fx_Tunnel/Fx_Tunnel_archivos.py --self-test`
   → pass 5/5.
Sin red. No se tocó bundled.json.
