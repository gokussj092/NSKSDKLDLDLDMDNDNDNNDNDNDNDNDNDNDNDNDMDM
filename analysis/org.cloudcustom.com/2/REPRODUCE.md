# Reproduce

1. Unpack the .apks, parse AndroidManifest.xml (package/version),
   decompile base.apk (jadx). Key classes: `defpackage.ft` (TCC
   crypto), `defpackage.hq` (cloud IDs), `defpackage.up2`
   (public/servers catalog), `defpackage.c43` (.cld import/export).
2. Catalog: GET both `api.github.com/repos/custom-codes1/
   {public,servers}/contents/config?ref=main` with the app token
   as Bearer, then each listed `.json` contents file; decode with
   `Cloud_Custom.decode_catalog_bundle`.
3. `python3 decoders/Python/apps/Cloud_Custom/Cloud_Custom.py
   --self-test` and `python3 -m unittest tests.test_cloud_custom`.
