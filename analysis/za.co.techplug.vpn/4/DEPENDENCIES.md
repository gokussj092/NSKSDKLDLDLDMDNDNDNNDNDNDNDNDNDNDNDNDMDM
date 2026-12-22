# Dependencies — TECHPLUG VPN 1.0.3 (code 4)

## App runtime (from the APK)

- AndroidLibXrayLite (LGPL-3.0), revision
  `76a6e2172210613fcb4aa32b6de55bcd9452ce43`, and Xray-core (MPL-2.0),
  shipped as `libgojni.so` for arm64-v8a, armeabi-v7a, x86 and x86_64
  (per `assets/licenses/NOTICE.txt` in the APK; GPL-3.0/LGPL-3.0/MPL-2.0
  texts bundled alongside).
- Bundled data assets: `geoip.dat`, `geosite.dat` (Xray routing data).
- No other third-party SDKs found: no ads, analytics, crash-reporting
  or attribution libraries in the dex. App code is plain Android/Java
  (`org.json`, `HttpsURLConnection`, Android Keystore).

## Decoder (this repo)

- Python >= 3.10, standard library only (`json`, `copy`).
- Icon rendering used Pillow at authoring time only; the committed
  512×512 PNGs are static files, not a runtime dependency.
