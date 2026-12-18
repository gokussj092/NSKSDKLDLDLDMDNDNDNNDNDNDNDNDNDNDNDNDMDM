# Reproduce

1. Confirm package/version from the binary AndroidManifest
   (`com.hamo.vpn`, 3.7/37) and the APKS/base SHA-256 in MANIFEST.json.
2. jadx (no-res) on base.apk; check `F5/a.java`, `F5/g.java`,
   `G5/f.java`, `G5/h.java`, `G5/k.java`,
   `com/hamo/vpn/view/ExportActivity.java`, `MainActivity.I` and
   `vagol.Updater` for the constants, schemas, scheme and endpoint
   named in ANALYSIS.md.
3. Decode `assets/config/config.json` and a plain GET of the fixed
   catalog URL with `decoders/Python/apps/MNR_TUNNEL_PLUS/codec.py`
   (`--apks` / `--input` / no args); expect asset 13.9 13/94 and a
   live Version with every U+2000 carrier open or reported sealed.
4. Run `python3 -m unittest tests.test_mnr_tunnel_plus` (needs
   PyCryptodome and a JDK for the golden oracle) and
   `node --test tests/mnr-tunnel-plus.test.mjs` in `cloud/web`.
