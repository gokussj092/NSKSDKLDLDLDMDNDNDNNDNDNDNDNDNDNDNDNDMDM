# N4 VPN 1.0.11 (13) — CAT 171, pending, not deployed

Package `com.n4vpn.app`, new supplied FILE_ONLY integration.
The APK file was named 1.0.1; the manifest inside it says
versionName 1.0.11 / versionCode 13, and that is what is registered.
Counts: apps/cards 232, formats 360 (.n4 was already registered;
its credentialFields now include password), supplied 159->160,
text 162->163 (n4://), CATALOG_VERSION 170->171 once.
CAT 171 is pending: not deployed.

## Routes

- File `.n4` and text `n4://` are the same JSON container
  (n4:// is the JSON in Base64 URL-safe, no padding):
  `alg:"none"` carries the profile JSON in clear in `p`;
  `alg:"AES-256-GCM"` carries salt/iv/ct where the key is
  PBKDF2-HmacSHA256(user password, salt, 120000, 32) and the
  plaintext is `{p, expiry, hwid, locked}` with an inner/outer
  tamper check. Both complete synthetic (also verified against an
  independent Node AES-256-GCM vector), 0 sealed, real sample
  missing. Without the user password the GCM form is honestly
  PASSWORD_REQUIRED; a wrong password is AUTH_FAILED.
  Expiry and HWID binding are surfaced in the result, not enforced.
- Live catalog: the app's GitHub catalog source
  (raw-s-x/core `config.json` / `version.json`) returns HTTP 404
  today, and VIP is an account login service
  (snot.nandavip.tech/n4vip: login / get_vip_keys / pricing), not a
  public server list. No card, nothing sealed.
- The manifest also accepts `.n4vpn` (the export suffix); it was
  not registered as a new format in this delivery, so formats stay
  360 and only `.n4` routes. Generic vmess/vless/trojan/ss/
  wireguard/socks/hysteria links the app imports stay generic.

## Security forensic

Verdict: DOUBTFUL. Permissions are mostly VPN-appropriate
(internet, network state, foreground service special-use,
notifications, wake lock, boot completed, vibrate,
battery-optimization exemption, legacy write-external-storage up
to SDK 28; no location/contacts/camera/mic/SMS/ad ID, allowBackup
false, no Firebase/analytics SDK found). Against that: the device
HWID is derived from ANDROID_ID and is sent to the operator's
heartbeat endpoint together with the server id/group (VIP username
when logged in), so the operator can tie a device/account to the
servers it uses; the app queries for known packet-capture apps
(HTTP Canary, Reqable, PCAPdroid-style packages) and blocks
sniffers/proxies, which also blocks the user's own auditing; there
is a disguised Calculator launcher alias; and the config lock is
only as strong as the export password (alg none exports are plain
JSON anyone can read, including SSH/OpenVPN credentials).
Encryption in transit is standard (SSH/OpenVPN/Xray cores, DoH to
Cloudflare/Google), but a VPN operator still sees destination
metadata for everything routed through its servers.
Nobody pays for this analysis, no other app is recommended, and
each user decides whether to keep using it.

Signed: Ghost Developer (@GhostDeve) / SP-DECODE

## Integration

- Decoder `decoders/Python/apps/N4_VPN/n4_vpn.py` (selftest: none +
  AES-256-GCM/PBKDF2 file/text, password gates, 0 sealed), icon
  from the APK (xxxhdpi launcher), supplied entry FILE_ONLY,
  `.n4` credentialFields password, `n4://` text format, engine
  route + file/text password credential allowlists.
- Count assertions updated (supplied 160, text 163,
  CATALOG_VERSION 171; formats 360, apps/cards 232 unchanged).
- Untouched: switches.json, C0_FORMAT_MATRIX.csv, decoders.json,
  android/.
