# Reproduce

- APKS sha256 `4f4485d437f7de49b68c5bac0bcdd8c4fe65d47117db15a8897273f6d50c1beb`
  (base.apk + split_config.arm64_v8a.apk).
- Manifest via jadx --no-src: package `com.hypervpn.mmk`,
  versionCode 10, versionName 2.9.3.
- Native channel values: jadx single-class
  `com.hypervpn.mmk.MainActivity$$ExternalSyntheticLambda1`,
  Base64 + XOR `invisiVpnSecure2024` (field 5 secret stays in script).
- Live: `MKK_Hyper_VPN.py --url`, `--url --source subscriptions`,
  `--expand --allow-partial`; static/legacy expect HTTP 404.
- Tests: `python -m unittest tests.test_mkk_hyper` in full tree.
