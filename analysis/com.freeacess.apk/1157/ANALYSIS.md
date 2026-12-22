# Free Acess 1.0 (1157) analysis

New app, not in the CAT 165 catalog and not a repeat.
Package `com.freeacess.apk`, SocksRevive VOID / CakeDragon family,
native-ized Java logic (nmmedit), Xray/SlowDNS native components.

File: export/import in-app, no VIEW/SEND intent or text scheme found.
Legacy layer matches the already-registered generic `.skvoid`/`.sksrv`
AES-GCM/PBKDF2 profile embedded in the APK. New `SRV3` wrapper
(NativeConfigProtector) was reversed and verified against an emulator
oracle: salt/nonce/length/ciphertext/HMAC, HMAC-SHA256 keystream.
The Java identity strings and inner payload remain unverified without
a real exported sample; unauthenticated SRV3 files are honest partial.

Cloud/live: official panel secure-main endpoint with the operator
online key from the phone data ZIP (panel origin + access key only in
server env/private token ZIP, never git/chat). Protocol verified live
2026-12-21: GET secure-main?key&device_key&v=2, UA
SocksRevive/secure-online-native, X-Secure-Online 2; device_key1 =
SHA256 VOIDPRO_ONLINE_DEVICE_KEY_1_V2|package|synthetic android
id|cert SHA256; AES-256-GCM key SHA256
VOIDPRO_REMOTE_MAIN_JSON_AES_V2|device_key1. Result: 4 groups,
14 profiles, cachedSettingsJson clear, 448 settings fields,
282 non-empty, 0 sealed, complete. Invalid key: HTTP 404 {ok:false},
degrades honestly (REMOTE_PROVIDER_UNAVAILABLE). Device-bound
catalog blob is unnecessary and not used. Supplied CONNECTED card;
apps 219, formats 352, supplied 144, text 153, CAT 166 (same tanda,
not deployed).
