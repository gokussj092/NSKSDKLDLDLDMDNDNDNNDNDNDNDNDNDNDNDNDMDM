# ARTHUR VPN

- Package `com.arthur.vpn`; sent `base.apk` 1.10.1/code 25, live signed
  in-app update 1.15.1/code 38 (EC P-256 signature and APK SHA-256
  verified 2026-12-21). New app, not in the 216-app CAT 164 catalog.
- No file, text or cloud config route: manifest declares only
  MAIN/LAUNCHER, no VIEW/SEND intent, no config scheme/extension.
- Live catalog (free networks, complete): `GET /v1/free` lists
  `items[{id,label}]`; `POST /v1/free/connect {"id":...}` returns
  `{label, tunnel}` with host/port/user/password/host_key/payload/
  sni/proxy_host/proxy_port/max_devices in clear. No auth, activation
  code, Play Integrity or AppCheck on this route. Verified live
  2026-12-21: 1 network, 10 tunnel fields, 0 sealed.
- Coded network (Orange): `POST /v1/activate {code,device,nonce}`
  returns a signed plan plus the tunnel config; it needs the user's
  own activation code and enforces a device limit, so it is not part
  of the SP-DECODE catalog. On-device storage is AES-256-GCM under an
  AndroidKeyStore master key.
- Missing real sample: none for the free catalog; a real activation
  code would be needed only to verify the coded route.
