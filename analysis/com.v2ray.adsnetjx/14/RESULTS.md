# Katiba VPN com.v2ray.adsnetjx v1.11.06.1 (code 14) — RESULTS

Revalidación 2026-12-18. Detalle completo en `../../README.md`
(raíz del staging-katiba).

- APKS sha256 b5a4a89a67396dd7b66761c4f5a219a14a19e30d682fd1ae4345fd532c5b315c.
  Misma build que CAT 100; no es versión nueva.
- Vivo: Version 1.13, 95 servidores / 236 redes; 1261 campos blob,
  1240 descifrados, 21 sellados en 15 redes (parcial honesto).
- Asset 1.01: 5/258; 98 blob, 50 descifrados, 48 sellados.
- .katiba: sintético + asset; sin muestra real exportada.
- Texto: v2rayng://install-config / install-sub estándar.
- HMAC: ninguno aparte; integridad por tag AES-GCM. Autenticación
  de conexión VPN no verificada.
- Tools: parse_pcln.py (tabla de funciones Go), disasm_katiba.py
  (EO/DO/Encrypt/decrypt/GV/CU con capstone), scan_refs.py
  (referencias rodata), fetch_live.py, count_fields.py.
  Ningún script contiene contraseñas ni valores del catálogo;
  las constantes se leen de libgojni.so en tiempo de análisis.
- Tests sintéticos 4/4 OK; decoder verificado contra asset real
  y sobre vivo real (conteos arriba). Sin push, sin despliegue.
