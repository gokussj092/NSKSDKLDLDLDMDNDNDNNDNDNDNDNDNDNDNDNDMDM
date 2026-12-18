# MNR TUNNEL PLUS 3.7 (com.hamo.vpn, versionCode 37) — analysis

Owner-supplied APKS `MNR_TUNNEL_PLUS_3.7_37_3j61.apks`
(46,993,078 B, SHA-256
`c053a7f2eeb6fd0d6597a1ef01ee7cee401dc90a203f89bcc2af971fd1f9b439`;
base.apk 23,756,079 B, SHA-256
`a8dcdbfdd9496d4ae074dd643d8476127c2f058f5303261cb583a2a735e4b15c`;
splits arm64/es/xhdpi). Binary manifest: package `com.hamo.vpn`,
versionName 3.7, versionCode 37, minSdk 24, targetSdk 36, `.stp`
intent patterns. This is an UPDATE of the existing `mnr-tunnel-plus`
card (manifest was 3.6/36, `.stp` label/agent still 3.1), not a new
app and not a repeat. It is not the sister MNR TUNNEL PRO build.

## Method (unchanged in build 37, confirmed in jadx output)

- Catalog envelope `F5.a.b("devpro", ...)`: symbol pairs over the
  16-symbol outer alphabet -> Base64 bytes -> AES-256-CBC/PKCS7,
  IV zero, key SHA-256 of the uppercase hex of the constant.
  Asset `assets/config/config.json` (1,460,003 B, SHA-256
  `04c59e2fb9e47e04f088b4e4d525021b7908b29373128da99c99e5491f467cb0`)
  and the live body both open with it; no rotation.
- Inner fields `F5.g`: U+2000..U+200F carrier alphabet, same AES
  construction with the internal constant already in `codec.py`.
  Generic recursive scan of the whole document: asset 507/507 and
  live 737/737 carriers open, 0 sealed, no partial carriers, no
  nested carrier after decoding. Known slots are a subset of the
  carriers found (Servers: ServerIP/ServerUser/ServerPass/v2rayurl/
  UdpIP/Obfs_Str/Auth_Str/chaveKey/serverNameKey, plus
  XudpProfile/XudpPublicKey where present; Networks:
  Payload/SNI/dnsKey/ProxyIP, plus PREFIX/DNS_RESOLVER_MANUAL where
  present).
- File/text/cloud profile `F5.a.c("demondevs", ...)`: `G5.f` writes
  `.stp` or the same ciphertext to the clipboard (local schema
  http_p/ssl_h/v2_c/udp_s/...); `G5.h` uploads the cloud schema
  (CPayload/V2Ray/UdpServer/...) as a Firebase Storage object
  `mnrtunneludp://` + 10 chars from [0-9A-Za-z] + `.sky`
  (ExportActivity.d, bucket `hamovpn.firebasestorage.app` in
  resources). Import decrypts before the isPassON/MyPass, expiry and
  DeviceID checks (MainActivity.I); the decoder preserves the whole
  profile including those restrictions. `devpro7` in the dex is only
  an unrelated log tag in the SSH library.
- Catalog source `vagol.Updater` =
  `https://raw.githubusercontent.com/buttacuore2025/up/refs/heads/main/plusfast`
  (plain GET; `plusfastapp` is the APK updater, not the catalog).
- Icon `res/drawable/logo.png` is new art, 1254x1254, and now reads
  MNR TUNNEL PLUS (the previous served art read PRO); served at
  512x512.

## Result JSON

Data only: the 3.7 catalog carries no download API or ad IDs
(top keys Version/ReleaseNotes/UseTimer/ImportantNotes/Servers/
Networks); known download/ad keys are dropped at the top level if a
future catalog adds them. A carrier that ever fails to open stays
encoded and is reported in `decryptionStatus`
(complete/unresolvedFields/locations), and the worker marks the
catalog partial. Nothing else is dropped or renamed.

## HMAC audit

Files/catalogs integrity HMAC: NOT_OBSERVED (AES-CBC PKCS#7 padding
only, no MAC). Transport integrity: TLS to the fixed catalog host /
Firebase Storage. VPN connection authentication: UNCONFIRMED, out of
scope for the catalog/file method. No key values beyond the format
constants already in the decoder, no credentials, no user data in
this dossier.
