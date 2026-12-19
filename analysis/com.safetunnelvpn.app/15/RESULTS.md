# Safe Tunnel Vpn 1.5 — resultados

- Catálogo vivo completo (token histórico, 2026-12-18, dos GET
  idénticos): Version 1.3.54, 40 Servers, 377 Networks, escaneo
  genérico recursivo 2.326/2.326 campos abiertos (2.270 sobres Base64
  + 56 portadores invisibles), 0 sellados. JSON de resultado solo
  datos (Version/Servers/Networks/Username/Password/Notes); nada se
  quita, sin claves de API/descarga que retirar.
- Token de la app 1.5: cuerpo truncado a 20.000 caracteres, no abre;
  la actualización de la propia app está rota en el servidor.
  `decode()` falla en vez de inventar datos.
- Archivo/texto: verificado sintético (round-trip
  `safetunnelvpn://`, `safetunnel://`, `rlb://`, cifrado directo,
  JSON en claro, campos modo 1 + portador, sellado reportado).
  Falta muestra real `.safetunnel`/`.rlb`/`.mhr` y enlace real.
- Nube: no existe ruta cloud de configs que conectar.
- Play Integrity: no aplica/no observado. Solo local: no aplica.
- Estado staging: CONNECTED con el token completo histórico; sin
  push, sin deploy, sin bump de CATALOG_VERSION.
