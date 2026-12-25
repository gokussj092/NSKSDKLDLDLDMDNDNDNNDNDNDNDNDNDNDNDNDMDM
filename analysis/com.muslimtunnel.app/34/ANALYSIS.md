# Net Spark 1.0.28 (com.muslimtunnel.app) — CAT 173

- DarkTunnel fork/rebrand ("Net Spark x Smoker") with different native
  keys, recovered statically from its Go core (pclntab + ARM64 xrefs in
  liblockedconfig/util; outer 32-byte, inner/field 24-byte, one shared
  16-byte IV, AES-CFB128): its own supplied FILE_ONLY entry.
- File .smok + text muslimtunnel:// (same Base64url JSON envelope):
  unlocked and locked configs complete, 0 sealed/unresolved fields.
  Real locked sample verified complete (outer LockedAppConfig, inner
  Inject/Ssh/V2Ray maps and every non-empty Encrypted* field opened).
- Cloud: none. Live catalog: none (remote JSON is update/announcement
  only, no servers), so no card.
- Forensic: DOUBTFUL — READ_PHONE_STATE, legacy storage, AD_ID/AdMob,
  Firebase Analytics/Crashlytics, QUERY_ALL_PACKAGES, Shizuku/root
  features, remote force-update APK from a personal GitHub repo,
  AES-CFB static-IV locked configs without authentication. Nobody pays,
  no other app recommended, user chooses.
  Ghost Developer (@GhostDeve) / SP-DECODE.
