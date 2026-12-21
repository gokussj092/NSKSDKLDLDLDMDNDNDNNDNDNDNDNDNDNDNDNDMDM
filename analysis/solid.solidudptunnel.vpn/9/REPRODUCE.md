# Reproduce

1. Extract .apks splits; identity from AndroidManifest.xml
   (solid.solidudptunnel.vpn, v1.0.8.8, code 9).
2. jadx base.apk: ConfigUpdate -> Libv2ray.cu/gfc; strings in
   split arm64 libgojni.so give the live URL.
3. GET the URL with agent Go-http-client/2.0; decode with
   decoders/Python/apps/Solid_Tunnel_VPN/solid_tunnel_vpn.py
   decode_catalog (generic recursive scan, workers=6).
4. Synthetic .solid via encode_synthetic + decode_file in
   tests/test_cat164_solid.py. No secrets in this dossier; envelope
   material lives only in the operative script (same as the repo
   NUR decoder).
