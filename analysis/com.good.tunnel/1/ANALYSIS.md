# Good Tunnel VPN 1.0 (com.good.tunnel, versionCode 1)

CAT 167 staging over CAT 166 head `279b2842` (219 apps / 352 formats /
144 supplied / 153 text). New app: no good-tunnel card, supplied
entry, icon, decoder dir or `.arewrssdfsd`/`.opdr` route in that head;
GOOD VPN (`com.ovpnsevice.goodvpn`) and PPH GOOD VPN are different
apps. Input `Good_Tunnel_VPN_1.0_4_cs48.apks` SHA-256
`8ead598acfb9323ac70021480f8fbc149d6450612f283940fc53d53a592ec72c`;
base.apk SHA-256
`10da505f74b6daccd940230ab5f15e6633a4eec86b715642da0ea7f0636643e9`.
Manifest versionName 1.0 / versionCode 1 (filename `_4` is not the
manifest code).

## Catalog (CONNECTED, live verified 2026-12-22)

Plain GET, no app headers/token, to the decrypted `DefUpdateURL`
`https://raw.githubusercontent.com/uptechvpn/Good-tunnel-/refs/heads/main/Good%20tunnel`.
Twice HTTP 200, 37,664 B, SHA-256
`aa83ae523fc995c84cb61f5e779e6b7908d5221f7fded381195a1029028d7e36`.
Outer `Base64(XXTEA-custom(JSON))` delta `0x9A7393B4`; inner E
AES-256-CFB128 (top level + Servers), F AES-256-CBC/PKCS7 (Tweaks);
generic recursive scan, no whitelist. Live Version 5.1.4, 8 Servers,
25 Tweaks, 400/400 envelopes open, 0 sealed. Seed
`res/raw/noobdev.js` Version 1.0.1, 1/1, 29/29. Result JSON drops
download APIs and ad IDs.

## File `.arewrssdfsd` / `.opdr` (synthetic verified, real sample missing)

Export writes `OmegaTunnel_<yyMMddhhmmss>.arewrssdfsd`; manifest
VIEW intent imports `.*[.]opdr` into the same `Main.M()` handler.
Envelope `Base64(nonce[12] || AES-256-GCM(key, nonce,
"Good Tunnel VPN" || JSON) || tag[16])`, key = first 32 bytes of
UTF-8(SX.a). Inner sealed fields same GCM envelope; embedded Server
JSON uses catalog CFB. `isPassON`/`MyPass` password gate checked
(`PASSWORD_REQUIRED`/`AUTH_FAILED`); expiry/root/DeviceID/PSInstall
are app import checks, reported in the document, not invented.
Deterministic synthetic round-trip verified; a real exported file
is still missing.

## Text / cloud

`seres://<20 lowercase alphanumerics>` is a Firebase Storage object
reference (uploaded as `<key>.arewrssdfsd`, imported by pasting the
key): cloud exists in the app but is not connected and not
registered as offline text. QR payload is the bare file envelope
(no prefix). Generic vmess/vless/trojan/ss/socks/http/wireguard/
hysteria2 parsers are not app text routes.

## Icon

`res/drawable/icon.png` 512x512 genuine artwork resized to 192x192,
SHA-256 `ed43f08940a2da546a41492f8fb5e20ef75b5404360412bc498448d465e6990a`. Launcher mipmap is a JEZ PROXY leftover.
