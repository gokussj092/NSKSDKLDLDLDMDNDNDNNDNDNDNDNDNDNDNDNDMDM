# Click Tunnel 1.0 (com.clicktunnel.vpn) — addendum CAT 167 misma tanda

Revalidación 2026-12-22: la app **ya estaba integrada** en el
catálogo (supplied CONNECTED, decoder `Click_Tunnel`, icono, live
GitHub raw, extensiones `.sup`/`.wsuiou` ya registradas y contadas);
no se rehízo ni se duplicó el conteo. Esta tanda solo conecta la
ruta cloud que faltaba y deja el forense.

## Rutas (estado tras esta tanda)
- Archivo `.wsuiou` (y `.sup` compartido, ahora también con LAGOS
  VPN: el bridge prueba Lagos y luego Click, el tag GCM decide):
  Base64(IV[12] || AES-256-GCM("Click Tunnel" + JSON)), campos
  internos GCM individuales. Sintético verificado; falta muestra
  real exportada.
- Texto: mismo blob Base64 sin prefijo (detección por GCM+cabecera).
- Cloud `xfsd://<20>` (nuevo): Firebase Storage bucket
  `click-tunnel.firebasestorage.app`, objeto `xfsd:/<id>.wsuiou`,
  broker c35 -> worker `.wsuiou`. Bucket público verificado
  (objeto ausente -> 404); falta una clave cloud real.
- Live: GitHub raw `Click Tunnel`, Base64 -> XXTEA -> JSON, campos
  Servers AES-CFB / Tweaks AES-CBC. Revalidado en vivo 2026-12-22:
  v5.2.2, 7 servidores, 21 tweaks, 579 campos hoja, 0 sellados.
  Sin token.

## Security forensic (publishable)

- Permissions: INTERNET, network/Wi-Fi state, CAMERA (QR),
  external storage (to SDK 32), notifications, wake lock,
  vibration, foreground service (+SPECIAL_USE), boot start, AD_ID,
  launcher badges. No location, contacts, SMS, microphone or
  accessibility. Camera/storage only serve QR/file import; AD_ID
  and boot/badge are advertising/persistence, not VPN needs.
- Real IP / location: no GPS. Reads SIM operator/country and
  shows it on screen (send to own server not observed). Before
  the tunnel it contacts GitHub (catalog), Firebase and ad SDKs
  with the real IP, like any app. IP-check screen and
  speed.cloudflare.com/meta references exist.
- Device data: device-lock ID is an MD5 of Build.SERIAL plus
  BOARD/PRODUCT/MODEL/MANUFACTURER/DEVICE lengths and HARDWARE
  (local comparison observed); ad/analytics SDKs collect brand/
  model/Android and the advertising ID themselves.
- Trackers: Google AdMob, Unity Ads (embedded game ID), Firebase
  Analytics/Messaging/Storage, OneSignal SDK present
  (initialization not observed in decompiled app classes), Play
  Install Referrer / AdServices attribution.
- Destinations / encryption: GitHub raw catalog, Kaidtunnelnew
  repo (broken update check pointing at another app), Firebase
  Storage `click-tunnel.firebasestorage.app` (cloud configs
  downloadable by anyone holding the `xfsd://` key), Google/Unity
  Ads, Firebase Analytics/Messaging, Telegram, catalog VPN
  servers (SSH/UDP/DNS). Own endpoints use HTTPS; no
  `usesCleartextTraffic` observed. Crash logs are sent over HTTPS
  to the Telegram Bot API with a bot token embedded in the APK
  (value not reproduced) — anyone extracting it can impersonate
  that bot. AES/XXTEA/GCM keys are embedded and space-obfuscated:
  config/catalog "encryption" is obfuscation only. Privacy policy
  entry exists; its text was not contrasted in this pass. No
  out-of-Play self-update observed.

### Verdict: DOUBTFUL

No location or contacts access, but heavy ad tracking, a
hardcoded Telegram bot token receiving crash logs, and cloud
configs protected only by a short key. Nobody pays for this
analysis and no other app is recommended; each user decides.
