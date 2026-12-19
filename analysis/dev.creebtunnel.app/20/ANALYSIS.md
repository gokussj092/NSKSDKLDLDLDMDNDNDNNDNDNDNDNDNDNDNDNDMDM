# CreebTunnel 2.8/code 20 — analysis (2026-12-18)

Splits: base (2 dex, assets) + arm64 (11 .so) + es + xhdpi.
Assets unchanged from 2.6: `creebtun.hs` shanz 1.1 (1/1, 10 placeholder
fields sealed) + `shanConfig.zip/mtk.hs` MtkNEw 1.0.2 (12/10, 0 failed).
Field crypto: XXTEA delta 772515655, key `shan` (c_01, StringFog);
AES-CBC SHA-256 `mtk`/`tknetwork1987`; Z5 for .cret/assets.
Phone catalog v8.9 (Harlie DBs): 21 servers/100 networks, 2,140 fields,
290 sealed -> 290 decrypted + 7 nested V2rayID (2nd XXTEA + decodeID),
0 sealed. Hex-64 ServerCloudFront on DNS servers is the SlowDNS key in
clear by design.
Live: GET `_CONFIG_URL` (MTK JSON already in broker), UA Mozilla,
Accept-Language en-US,en;q=0.8, Referer google.com, proxy 127.0.0.1:10808
only while tunnel active. Retested 2026-12-18: empty reply from sandbox.
No Play Integrity/session.
Routes: file `.cret`; text `shanS://` server / `shanP://` network;
cloud Firebase Storage random 10-char ID + `.cret` (not connected).
