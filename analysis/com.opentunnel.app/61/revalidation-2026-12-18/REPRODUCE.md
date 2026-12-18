# Reproduce

1. Unzip the `.apks`; parse `base/AndroidManifest.xml` (package
   com.opentunnel.app, versionCode 61, versionName 1.1.1, `.tnl`
   pathPatterns) and compare base.apk sha256 with the prior
   expediente identity.json.
2. DEX: `tools/dex.py` + `tools/scan.py`/`scan2.py`/`dump_class.py`
   locate ba0.a (servers/?username=, POST generate), MainActivity
   u/y/w/B/J (pair invention, tnl- prefix, 7-day local expiry,
   device_id UUIDv3), pf.n (legacy framing), PublicServersActivity.
3. Live: GET the public list; POST generate once with an invented
   app-shaped pair and once broker-shaped; repeat the first POST to
   observe `internal_error`; GET ?username= for created/unknown.
   Do not store the invented passwords; usernames are credentials
   too — keep only counts/shapes in evidence.
4. Public list: GET apps.roosterkid.com/opentunnel/servers/public,
   open with `tools/legacy.py` (lenient Base64 padding).
5. Run `decoders/Python/apps/OpenTunnel/test_opentunnel.py` (3/3).
