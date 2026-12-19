# REPRODUCE — Ac Tunnel Pro 1.6 / code 16

1. Unzip the APKS; manifest (binary AXML) gives package
   `xyz.actunnel.pro`, versionName 1.6, versionCode 16.
2. jadx on base.apk; LSParanoid strings are
   `defpackage.xp.a(long)` — deobfuscate with the standard
   LSParanoid algorithm (chunks array in `defpackage/xp.java`)
   to recover the catalog URL, `actunnelpro://` and the
   `.js`/`.rj` import rule in `AcTunnelProMain`.
3. Native constants: seed/salt/IV in
   `lib/arm64-v8a/libovpn3.so` .rodata at
   0x206628/0x206608/0x206648 (byte-identical to AC TUNNEL VPN).
4. `python3 Ac_Tunnel_Pro.py --self-test` (real seed vectors +
   round-trips), then `--body <saved live body>` or no `--body`
   to download live and compare Version/counts/fields.
5. `python3 Ac_Tunnel_Pro_archivos.py --self-test` for the
   `actunnelpro://` / `.js`/`.rj` routes.
6. Icon: `base.apk:res/o/cs.png` (`@drawable/ic_app_icon`),
   240×240, SHA-256 `d30218e9…9a72`.
