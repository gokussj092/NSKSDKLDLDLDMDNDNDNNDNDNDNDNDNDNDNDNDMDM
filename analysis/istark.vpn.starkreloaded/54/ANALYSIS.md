# Stark VPN Reloaded 8.4-rc/code 54 — analysis

Identity NEW as supplied/catalog identity on remote base
6674a67caf6e5656d38b54775149b886c092d0c2 (212/348/135/151): no card,
no supplied entry and no text prefix existed; only the `.stk` file
format ("Stark VPN") and legacy `decoders/JavaScript/stk.js` existed.
APK SHA-256 33eb4f90270ac790682fe7009f2efe4d6374f42258557da60a8f06df9f3a3c26,
byte-identical to the 2026-11-27 copy, never integrated before.

Manifest: package istark.vpn.starkreloaded, minSdk 23, targetSdk 36,
no custom VIEW scheme (only https/sms/tel queries). Application logic
is DexProtector-protected: ProtectedStarkVPN stub, LibStarkVPN native
VMP dispatch, encrypted assets/assets.dat (439160 bytes) and
assets/conf.ovpn; no endpoint URL strings in classes*.dex or
resources.arsc; Firebase limited to FCM/analytics; no Play
Integrity/AppCheck strings.

Routes: file `.stk` verified synthetic (see RESULTS.md); text none
registrable; cloud none found; live Auto Server catalog PARTIAL
honest, not obtained, owner phone catalog/app-data ZIP pending for
the channel. No bypass attempted.
