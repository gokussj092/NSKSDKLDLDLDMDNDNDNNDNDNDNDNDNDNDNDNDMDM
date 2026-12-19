# REPRODUCE

1. Unzip the .apks; jadx base.apk (OOM at ~88% on this VM, but
   `j3/AbstractC1846b.java` + `j3/AbstractC1856l.java` +
   AndroidManifest.xml were recovered).
2. Check manifest versionCode 7 / 1.7, `.sa`/`.st` pathPatterns.
3. Grep dex strings: SVPN1:-SVPN4:, SPW1, cloud_url, no SVPN5.
4. Run decoder `--selftest` and `tests.test_surya_sa`.
