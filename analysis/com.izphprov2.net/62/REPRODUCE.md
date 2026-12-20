# Reproducir

- `python -m unittest tests.test_izph_vpn_pro tests.test_izph_kind2 -v`
  (vectores Java independientes, catalogo sintetico completo, perfil
  izphvpnpro:// y archivo .izph sinteticos, agente 6.2).
- `node --test cloud/web/tests/izph-vpn-pro.test.mjs` (broker con red
  simulada: URL/agente exactos, sin Authorization, redirecciones y DNS
  privado rechazados, icono/ficha).
- Vivo: `python decoders/Python/apps/IZPH_VPN_PRO/server_catalog_decoder.py --download`
  descarga la fuente fija y entrega el JSON completo descifrado.
  No se guardan catalogos reales en fixtures ni Git.
