# KSH VPN 1.3.6 — CAT 170 repeat update

Package `com.kshvpnteam.yannaing`, Flutter + sing-box. Live moved from the
1.3.2 GitHub `enc` AES-256-GCM catalog to `https://vpn.kshadmin.com/api/servers`
(plain JSON, catalog v104): 11 servers, 3 free complete with `accessUrl`,
8 premium `locked:true` with empty host/accessUrl. Premium is activated by a
`KSH-XXXX-XXXX-XXXX` code bound to one device (`/auth/client/codes/redeem`);
without a code the backend does not deliver premium configs, so the card is
honest partial `(Parcial)`, never presented complete. Legacy `enc` decoder kept.
No own file extension, text scheme or cloud-by-ID route found.

Forensic: DOUBTFUL. Firebase Messaging/AppCheck, device-bound premium code,
backend sees real IP before tunnel, self-update APK from own server
(`update.json`, forceUpdate), split-tunnel installed-apps inventory.
Nobody pays for this analysis, no other app is recommended, the user chooses.
Signed: Ghost Developer (@GhostDeve) / SP-DECODE
Permissions seen: fine/coarse location, camera, media images/video/audio,
read external storage, notifications — beyond VPN need.
