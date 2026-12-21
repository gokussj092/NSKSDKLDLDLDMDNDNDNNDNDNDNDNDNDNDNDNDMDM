# Reproduce

1. Extract every split from the .apks; identity from the base
   manifest (package, versionName v1.0.8.8, versionCode 138).
2. Decode assets/configfile.json with the catalog bridge decoder
   and count leaves / listed candidates / sealed fields.
3. Repeat the exact live GET (fixed strongteam.co endpoint from
   the native lib, User-Agent `NUR TUNNEL VPN`, Accept-Encoding
   identity, no auth) and decode the same way. The endpoint value
   lives only in the private server env (CLOUD_NUR_CATALOG_URL).
4. Run tests/test_cat164_nur.py plus the existing NUR tests.
