# Hum Tunnel Plus 2.0 (com.humtunnel.plus, code 11) — analisis

APK unico sin splits, solo arm64-v8a. App nueva: ausente del head
remoto CAT 151 (6868acad) y de sus registros.

Catalogo: GET raw.githubusercontent.com/aujazkosh123/VPN-config/main/H111.json
con User-Agent HumTunnelPlus, Accept application/json y
Authorization token <token embebido en thread/checkUpdate.java>
(repo privado; anonimo 404). Cuerpo AAK3: AES-256-GCM+gzip;
campos internos AAK2: AES-256-CBC / AAK3: con escaneo generico
recursivo. Legado XXTEA base64 clave 4669 DELTA 772515655.
Sin Play Integrity/AppCheck en la ruta (libreria presente, codigo
de la app no la usa; vivo completo solo con token).

Archivo: exporta <FileName>.json AAK3: e importa */*; sin sufijo
registrable. Texto: pegar AAK3:/AAK2: desde portapapeles. Nube: no
(campos cloud/upload vacios, sin codigo que los use).
