# Singapore Plus VPN 65.8 (4000112) — com.redoy.myapplication

CAT169 preparation, 2026-12-24. Not pushed, not deployed.
APKS SHA-256: 9808dcd91dda067f8ea1341c0dd184b829044252a75546b326896c1929b4bd3f

## Repeat check vs CAT168 (227 apps)

New. No match for package, name or "singapore" in supplied-integrations
(152), file-formats (356) or text-formats (158). It is a v2rayNG fork
(com.apppulse.vpn, AngApplication, libgojni/libhev-socks5-tunnel/
libopenvpn) rebranded "Singapore Plus VPN" (also AtomVPN/65.8 UA,
com.apppulse.atomvpn referenced in code).

## Routes

- File: no own extension. Imports standard configs only.
- Text: no own scheme. Standard vless/vmess/ss/trojan/hy2/wg/ovpn
  links, QR/clipboard, v2rayng://install-config and
  v2rayng://install-sub intents. Generic formats, nothing to register.
- Cloud: no own cloud link/code scheme observed.
- Live: CONNECTED, honest partial (below).

## Live catalog (verified 2026-12-24, fresh)

- POST https://vpn.usermatrix.my.id/api/servers.php
  action=app_list&device_id=<ANDROID_ID>, HMAC-SHA256 signed headers
  (X-App-Distribution=playstore, X-App-Package, X-App-Timestamp,
  X-App-Signature over POST/path/ts/sha256(body)/distribution/package).
  Unsigned = 401; no Dalvik UA = Cloudflare 403/1010. The HMAC secret
  is embedded in the APK; in the integration it lives only in env
  SPDECODE_SINGAPORE_PLUS_HMAC_SECRET (fail-closed, never git).
- app_list: 322 servers (ovpn-udp 151, ovpn-tcp 150, vmess 15,
  shadowsocks 2, trojan 2, vless 2), summary all/streaming/gaming/
  ovpn/v2ray = 322/8/11/301/21. Metadata complete for 322/322;
  Vconfig/Username/Password/allowed_package empty for 322/322 there.
- Real config per server: POST /api/remote_session.php
  action=create&device_id&server_id, same signing, returns
  encrypted_bundle AES-256-GCM-DEVICE-ID, key SHA-256(device_id +
  "error502!"), plaintext {id: {Vconfig, Username, Password,
  allowed_package}}. Verified decrypting live bundles.
- Access_Granted=1: 18 free servers, 18/18 opened complete
  (Vconfig non-empty 18/18; Username/Password present only on the
  ovpn one, empty in source for the v2ray ones).
- Access_Granted=0: 304 premium servers, session answers
  success=false, error=access_denied, "Premium access is required for
  this server" without premium/reward entitlement. Their
  Vconfig/Username/Password stay sealed.
- Result: honest partial, 322 metadata / 18 configs open / 304 sealed.
  Card needs partial:true (PARTIAL_CATALOG_IDS). Decoder
  Singapore_Plus_VPN.py --live --summary reproduced exactly
  322/18/304/isPartial=true; without the env secret it fails closed.
- Missing: nothing for the free route. Premium configs would need a
  premium/reward entitlement on the catalog device_id (Pedro decision;
  not attempted). A fixed synthetic device_id shares the daily
  request counter/reward state server-side (device_request_count_daily
  observed); env override SPDECODE_SINGAPORE_PLUS_DEVICE_ID provided.

## Forensic security analysis (publishable)

🔍 Security forensic analysis: Singapore Plus VPN 65.8

⚠️ Permissions: asks CAMERA (QR import) and QUERY_ALL_PACKAGES (sees
every installed app, for split-tunnel selection), plus advertising ID.
No location, contacts, SMS, microphone or phone permissions observed.
⚠️ Real IP & location: no GPS, but the app resolves your public IP and
country through third parties (ipify, ipapi.co, api.country.is,
Cloudflare speed meta) and sends a persistent device ID (your Android
ID) to its own servers before/without the tunnel.
⚠️ Device data: persistent Android ID tied to server requests, premium
and reward state; advertising ID for ads. Disguise launcher icons
(calculator/calendar/camera/clock/files/mail/notes) are bundled.
⚠️ Trackers: Google AdMob, Firebase Analytics and Crashlytics; its own
ads backend (ads.usermatrix.my.id) receives package name + api token.
⚠️ Data destinations & encryption: HTTPS everywhere observed
(cleartext disabled, backup disabled); catalog configs are delivered
encrypted per device, but the key is derived only from the device ID
plus a fixed word inside the app, and the server list itself exposes
backend host/IP notes. The API signing secret is embedded in the APK.

Verdict: DOUBTFUL — a real VPN core (v2rayNG/OpenVPN) with encrypted
delivery, but persistent device identification, third-party IP/country
lookups, ads/analytics and disguise icons go beyond what a VPN needs.

ℹ️ Nobody pays us for this analysis and we do not recommend any other
app. This is information so you can decide for your own security
whether to keep using it.

— Ghost Developer (@GhostDeve) / SP-DECODE
