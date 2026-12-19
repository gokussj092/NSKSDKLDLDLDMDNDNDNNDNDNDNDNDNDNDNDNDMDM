# RH SECURE VPN Rk1 (com.rkbuild.rhsecurevpn, code 1)

Codigo com.rksoft.tunnel; strings LSParanoid RkBuildFreeApp_v1.
Catalogo: GET update_api por defecto (bd-rh-team.xyz) sin auth,
JsonManager.ServerUpdate. Sobre BAES: caracteres de bloque ->
Base64 -> AES-256-CBC/PKCS7 IV cero (Utils.Parser/BAES), clave
primaria + reserva. Campos internos Base64(XXTEA) con clave
corta de OpenVPNClient.decrypt. Archivo offline .rj/.js mismo
sobre; sin texto propio; sin nube de configs (auth=login).
Sin Play Integrity/AppCheck en app ni ruta.
