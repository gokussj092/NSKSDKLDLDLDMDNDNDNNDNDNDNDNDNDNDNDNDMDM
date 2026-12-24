# Forensics — Amber V2Ray 1.8.9/37

Verdict: DOUBTFUL. Nobody pays, no alternative recommended, user chooses.
— Ghost Developer (@GhostDeve) / SP-DECODE

- Excessive permissions for a VPN (camera, mic, phone state, query all
  packages, request install packages, bluetooth, wifi state; LiveKit
  chat/calls explain camera/mic/screen but widen the surface).
- Destinations: api.amberss.site (config/lease/payments), IP checkers
  incl. cleartext HTTP ip-api.com revealing real IP/location.
- Weak TLS on direct lease route (trust-all + hostname verifier true),
  cleartext allowed; anti-interception/root/Frida checks.
- Persistent subscription UUID + device public key + cert hash per
  request. No Firebase/AdMob trackers found. Config v2/lease crypto
  (ECDH+HKDF+AES-GCM, pinned ECDSA) is well built; allowBackup=false.
