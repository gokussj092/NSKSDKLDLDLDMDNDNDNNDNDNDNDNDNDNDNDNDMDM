# Free Acess 1.0 (1157) analysis

New app, not in the 218-app CAT 165 catalog and not a repeat.
Package `com.freeacess.apk`, SocksRevive VOID / CakeDragon family,
native-ized Java logic (nmmedit), Xray/SlowDNS native components.

File: export/import in-app, no VIEW/SEND intent or text scheme found.
Legacy layer matches the already-registered generic `.skvoid`/`.sksrv`
AES-GCM/PBKDF2 profile embedded in the APK. New `SRV3` wrapper
(NativeConfigProtector) was reversed and verified against an emulator
oracle: salt/nonce/length/ciphertext/HMAC, HMAC-SHA256 keystream.
The Java identity strings and inner payload remain unverified without
a real exported sample; unauthenticated SRV3 files are honest partial.

Cloud/live: official panel secure-main endpoint requires the user's
own online key (invalid-key response verified). No public catalog,
no server/field/sealed count without a key, no card forced.
