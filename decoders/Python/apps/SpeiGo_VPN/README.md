# SpeiGo VPN 1.3.54/build165

Actualización de la integración de build159 (1.3.48). Dos catálogos separados:
speigo-vpn-configs (configuraciones/Servers) y speigo-vpn-ssh (usuarios
SSH/Usuarios). Cada entrada descarga y abre solo su propia fuente; no se
fusionan documentos ni versiones.
[Método, pruebas y límites](../../../../analysis/netfree.mx.speigovpn/165/ANALYSIS.md).

Cambio de build165: la app migró la descarga a `gen.spei.click`. La fuente
nueva de configuraciones responde y abre completa (Version 3, 267 registros,
3750 campos hoja, firma Ed25519 y cada registro XChaCha20-Poly1305
verificados con el material SV5C v2/release112 ya integrado, sin cambios).
La fuente heredada de GitHub de configuraciones quedó degradada a un
documento de 1 registro (Version 33), por lo que ya no se usa.

La fuente nueva de usuarios todavía no está publicada: el endpoint de la app
respondió HTTP 404 el 2026-12-20 y el asset incluido es Version 1 con
1 registro. La tarjeta SSH conserva la fuente heredada, que sigue
respondiendo completa (Version 3, 1 registro, 8 campos hoja). Cuando el
endpoint nuevo publique, hay que migrar también esa URL y re-verificar.

Sin formato de archivo ni texto certificados: no hay muestra real exportada;
el importador interno lee líneas de texto y escribe el update de servidores,
lo que no certifica un sufijo. Icono PNG 192x192 idéntico al de build159.
