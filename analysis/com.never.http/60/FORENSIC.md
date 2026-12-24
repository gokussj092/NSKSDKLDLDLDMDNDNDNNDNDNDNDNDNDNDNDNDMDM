# Forensics — NEVER VPN 60/60

Verdict: DOUBTFUL. Nobody pays for this analysis, no alternative is
recommended, the user chooses. — Ghost Developer (@GhostDeve) / SP-DECODE

- 18 permissions, none dangerous for personal data; AD_ID + AdServices,
  notifications, FGS special-use, battery exemption, wake lock, vibrate.
- Trackers/ads: AdMob, Firebase Messaging/Analytics/Installations, Flurry
  key embedded in stub (value not reproduced).
- usesCleartextTraffic=true with global cleartext allowed; allowBackup=true.
- Premium account/HWID binding; exact destination sealed in KovSec code.
- Generic template privacy policy; does not detail HWID/premium/destinations.
