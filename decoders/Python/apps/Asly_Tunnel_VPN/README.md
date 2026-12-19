# Asly Tunnel VPN v1.0.8.9 (codigo 126)

Paquete `org.aslytunnelvpn.xyz`. Catalogo vivo CONNECTED:
`GET https://strongteam.co/api/asly/aslyv1.txt` (CU en libgojni.so,
User-Agent `Asly Tunnel VPN`, sin auth/integridad), Version 3.14,
17 servidores / 559 redes, 692/692 campos internos abiertos, 0
sellados (verificado dos veces 2026-12-18, cuerpo identico).
Asset incluido `assets/configfile.json` Version 1.01, 1/540, 10/10.

Sobre: Base64(salt16||nonce12||AES-256-GCM, AAD=salt),
Argon2id t=3 m=8192 KiB p=1. Vivo/archivo `.asly` pw27
(decrypt/Encrypt), asset/campos internos pw25 (DO). Escaneo
generico recursivo: todo sobre con forma se intenta, un sellado
futuro queda codificado y se reporta en `decryptionStatus`.
Resultado solo datos.

Archivo `.asly` sintetico verificado; falta muestra real exportada.
Texto: sin esquema propio (solo `v2rayng://` generico). Nube: no
existe ruta que conectar. Sin Play Integrity; Pedro no tiene que
enviar el catalogo por el canal.
