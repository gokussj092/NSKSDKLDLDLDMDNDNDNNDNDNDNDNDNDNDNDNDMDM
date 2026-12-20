# IZPH VPN PRO 6.2/code62 — analisis (CAT 161)

Paquete com.izphprov2.net, nombre IZPH VPN PRO, minSdk 24, targetSdk 36.
.apks con base.apk (26601883 bytes, SHA-256
ecd48aa6531618b09001de31be170f442defee9d00958aef99f42e36ff38563a) y
splits arm64/es/xhdpi. Firma identica a 6.0/codigo 60 (SHA1
b54eb2646f84cafdab35d6c55bd7e01608cdd43d): es actualizacion de la
tarjeta existente izph-vpn-pro, no app nueva ni repetida.

R8 + LSParanoid (q01.D(long), array de 5 strings, resuelto por
aritmetica sin ejecutar la app). Actualizador IZPHPROMain.M(): Volley
StringRequest GET sin cabeceras a la misma URL de 6.0
(raw.githubusercontent.com/kiranoble/config/.../izph49). Sin Play
Integrity, sesion ni Keystore en la ruta del catalogo.

Archivo/texto: exportacion izphvpnpro://<JSON servidor modo0>, el
archivo .izph lleva el mismo texto; importacion exige el prefijo.
Rutas .izph, izph:// e izphvpnpro:// ya registradas, sin cambios y sin
prefijos con doble guion bajo ni :: en servidor.

Catalogo incluido nuevo R.raw.servers (res/ae/e.js) Version 3390
89/339; servers_old (res/ae/f.rj) byte-identico al incluido de 6.0.
Icono byte-identico al publicado. Primitivas y mapas de campos sin
cambios frente a 6.0 (modos 0/1/2 en decoders/Python/izph.py y
apps/IZPH_VPN_PRO/codec.py). Sin secretos ni env nuevas.
