# Mx Tunnel Mx-Build36 (com.mxdev.tunnel, code 36) — ANALYSIS

State: VERIFIED (catalog + synthetic file); real .mxt sample PENDING.
REPETITION of existing connected card mx-tunnel-pro (Mx Tunnel PRO,
agent Mx-Build48, legacy provider); previously only seen as the mistaken
AC TUNNEL app-data ZIP (no catalog inside). New contribution: .mxt file
route, absent from CAT 148 (191/336/115/126).
APKS Mx_Tunnel_Mx-Build36_9_eu04.apks SHA-256 5237d47792f3f25df1b182d2e2a4660ebc2aa032e552bc3da880b7e929cbd2a5;
base.apk e61a7a0f63b1a5985cd569b04c1c688e069d323e6f3d152328bfa98c6b8bbc65.
minSdk 24, targetSdk 36. LIAPP v5.1.1.190 present (assets/LIAPP.ini,
com.liapp.x) but catalog GET answers 200 complete without auth/integrity
headers; not Play-Integrity/local-only; Pedro need not send catalog.
Family rased.vpn; assets gremlin.json + server.psi + prince.ovpn.
HMAC audit: no HMAC in file/catalog integrity (XXTEA / XOR only);
transport/auth HMAC not evidenced.
