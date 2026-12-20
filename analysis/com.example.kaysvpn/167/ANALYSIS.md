# Kays VPN 0.1.67/code167 — analisis (CAT 161)

Paquete com.example.kaysvpn, minSdk 27, target/compileSdk 34, APK SHA-256
50528df0b6ac75acb9268ef99d649e645c27920c58a4c8d4a59541cd9b88196f. Views +
databinding + Material, Room, WorkManager, BouncyCastle, sshj, AdMob/UMP
(IDs de prueba), Xray-core nativo (libgojni) + tun2socks. R8 con nombres
falsos pronunciables, sin packer: 3 dex en claro. Unico cifrado de strings
Cloak.open (base RPC, publishable key, p_key, secreto de sellado) con
keystream SHA256 y tag; anti-tamper propio Vigil/Gurdo; Keystore solo para
prefs locales. Sin Play Integrity/AppCheck en codigo app.

Cloud: Supabase RPC POST (apikey publishable + p_key embebida + p_device
aleatorio local). kv_app_catalog plano {ads, plugs, servers, profile,
requestable}; kv_app_payload2 sellada por entrada (proof HMAC-SHA256,
respuesta AES-256-CBC con claves HMAC derivadas y tag); kv_app_boot da las
claves .kvpn por epoch (TTL cliente 12h); kv_app_unlock da el extra de
lock con integridad del dispositivo; kv_app_trial es el campo del codigo
trial. Valores secretos solo en env del servidor (SPDECODE_KAYS_*), nunca
en git ni en este expediente.

Archivo .kvpn: v2 actual (env [2,lock,epoch,fileId], doble AES-256-GCM +
HMAC, secreto local epoch 0 o clave boot; lock=1 exige unlock online),
v1 legado (senuelo 600000..6000000, env/indice ocultos, doble GCM,
PBKDF2 30000) y KVP3 passphrase (scrypt + AES-256-GCM). Texto kvpn1: es
Base64 de los mismos bytes; clipboard acepta links ssh/vless/vmess/
trojan/ss y JSON Xray. Sin deep links ni intent-filters de archivo.
