/** Operator defaults for documented upstream limitations; no decoder changes. */
export const PENDING_CATALOGS=Object.freeze({
  "ignix-vpn-max":"Descifrado y token del catálogo pendientes de captura autorizada.",
  "yla-vpn":"Firma del proveedor pendiente de captura autorizada en un teléfono real.",
  "xj-vpn":"Requiere una captura autorizada con la app de Play y su identidad real.",
  "vertexsnipher":"Requiere una captura autorizada con la app de Play y su identidad real.",
  "docnet-vpn":"Clave de los campos de configuración pendiente; el resultado sigue siendo parcial.",
  "ip-tunnel":"Catálogo sellado por Play Integrity/sesión y sobre de dispositivo (build 55, HTTP 401 missing_session); Pedro descarga/envía el catálogo desde el teléfono por el canal.",
  "zynet-vpn":"Catálogo sellado por Play Integrity/sesión e identidad de dispositivo (build 23, HTTP 403 device_identity_required); Pedro descarga/envía el catálogo desde el teléfono por el canal.",
  "mobivpn":"Catálogo sellado por Play Integrity/sesión y sealed_connection RSA (build 157); Pedro descarga/envía el catálogo desde el teléfono por el canal. mobi:// texto sí decodifica.",
  "sn-vpn":"Catálogo en vivo v2.0.28 (SNX1) pendiente: el intercambio de clave con el worker de autoridad necesita red y el worker de catálogos es offline; los archivos .sn siguen disponibles.",
});
export const catalogDefaultEnabled=id=>!Object.hasOwn(PENDING_CATALOGS,id);
