# ANALYSIS — MobiVPN 0.0.157 (157) CAT 168

Package `codes.juanscript.vpn`, versionName 0.0.157, versionCode 157
(minSdk 32, targetSdk 36). APKS SHA-256
`526e8d013b93b9a7741e40da71ad12b9244649bcd6489a15b0da701c28055296`;
base.apk SHA-256
`4ab53c66c22356cc103fd1d470ab9ccb359a879cb5f15302163611981522d3a8`.
**New app**: no mobivpn / codes.juanscript.vpn in CAT 167 catalog
(225 apps); `mobi://` text and `.mobi`/`.juan` file formats were
already registered as JuanScript, not duplicated. Same author
family as VertexSnipher / Vex Tunnel / Zynet (juanscript).

## Routes

- Text `mobi://`: complete, synthetic. Codec (app class ht0):
  v2 `mobi://2:<b64url(container)>.<sha256(payload)[:16]>`,
  v3 same with password suffix `|device-lock-v3` (password only,
  no device key), v1 legacy double-base64 + full SHA-512 checksum.
  Container: int32BE(16)|salt|int32BE(12)|iv|AES-256-GCM ct+tag,
  PBKDF2-HMAC-SHA256 120000 iterations; v2/v3 plaintext gzip(JSON).
  Shared decoder `decoders/Python/juanscript.py` extended in
  CAT 168 (v3 + v1 + case-insensitive prefix); synthetic
  round-trips v1/v2/v3 verified, 0 sealed. Real code missing.
- File: no own extension observed; import is paste-code
  (MOBI / CLOUD / V2RAY). `.mobi`/`.juan` already registered.
- Cloud: cloud import code exists in UI, not connected;
  real code missing.
- Live catalog: sealed. `GET /api/catalog?users=1&xray_payload_proxy=1`
  requires X-Play-Integrity-Session (challenge/verify with a real
  Play Integrity token bound to catalog keys) and returns
  `sealed_connection` v1 records encrypted to a device RSA key
  (AndroidKeyStore). No bypass, no fabricated attestation.
  State PLAY_INTEGRITY_REQUIRED, pending card like zynet-vpn;
  Pedro downloads/sends the catalog from the phone via channel.

Counts CAT 168: apps 225->226, formats 355, supplied 150->151,
text 157. Not deployed.

## Forensic security (publishable)

Verdict: **DOUBTFUL**.

- Permissions beyond VPN need: SYSTEM_ALERT_WINDOW (overlay),
  SCHEDULE_EXACT_ALARM, READ_BASIC_PHONE_STATE, AD_ID /
  ACCESS_ADSERVICES_* (advertising), RECEIVE_BOOT_COMPLETED.
  No location/contacts/SMS/camera/microphone observed.
- Real IP/location: no GPS observed; it queries an IP-lookup
  service (ipwho.is) which sees the real IP, and its own API,
  ads and Firebase contact the network before the tunnel.
- Device fingerprint: advertising ID via SDKs; device-access and
  reward-ads sessions against juanscript.codes; Play Integrity
  session bound to catalog keys.
- Trackers/SDKs: Google AdMob, Firebase Analytics and Firebase
  Cloud Messaging from startup.
- Data destinations: juanscript.codes API (catalog, integrity
  challenge/verify, device-access, account-recovery, reward-ads,
  openvpn-files) over HTTPS; ipwho.is; AdMob/Firebase endpoints.
- Encryption in transit: HTTPS for its API and the sealed catalog
  (RSA sealed_connection); no cleartext credential leak observed
  in the code reviewed. The mobi:// export codec is authenticated
  AES-256-GCM with a fixed app password (anyone with the app can
  open a shared code; v3 device-lock is only a password suffix).
- Before tunnel: ads/analytics/push, IP lookup and integrity
  session expose the real IP to those services.

Public message (English, copy-ready):

Security forensic analysis: MobiVPN 0.0.157

Permissions: asks for overlay, exact-alarm, basic phone-state and
advertising-ID permissions a VPN does not need; no location,
contacts or SMS observed.
Real IP & location: no GPS, but it queries an IP-lookup service
and its ads, analytics and push contact the network before the
tunnel, exposing your real IP to those services.
Device data: advertising/analytics identifiers and a device-access
session are used; the server list is bound to a Play Integrity
session and a device key.
Trackers: Google AdMob and Firebase Analytics/Messaging start
with the app.
Data destinations & encryption: its API and server list use HTTPS
and the catalog records are sealed to the device; shared mobi://
codes use a fixed app password, so anyone with the app can open
one you share.

Verdict: DOUBTFUL — unnecessary permissions, IP lookup and
trackers before the tunnel; no cleartext credential leak observed.

Nobody pays us for this analysis and we do not recommend any
other app. This is information so you can decide for your own
security whether to keep using it.

— The SP-DECODE team
