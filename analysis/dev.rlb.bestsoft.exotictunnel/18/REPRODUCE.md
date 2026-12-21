# Reproduce

1. Extract .apks splits; identity from AndroidManifest.xml
   (dev.rlb.bestsoft.exotictunnel, 1.8, code 18).
2. jadx base.apk: ExoticTunnelPlusMain (catalog GET, .js/.rj import,
   exotictunnelplus:// share), s41 mode wrappers, RenzUtils native.
3. Native libovpn3.so: decrypt mode dispatch (1 special, 3 DEX,
   else modo 0), material in .rodata, XXTEA/Threefish parameters.
4. Decode preserved body with Exotic_Tunnel_Plus.py --body (token
   only via env for live fetch; never in this dossier).
5. Synthetic text/file in tests/test_cat164_exotic_tunnel_plus.py.
