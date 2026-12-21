# Reproduce

- Identity: unzip the `.apks`, read `AndroidManifest.xml` in
  `base.apk` (42.0/code 42, `zam.freevipnet.com`); compare the icon
  SHA-256 with `cloud/web/public/server-vpn-icons/zam-vip-net.png`.
- Live: run the supplied catalog decoder against the app's exact GET
  (endpoint and UA live only in the operative script / supplied
  inventory, never in this record) and tally leaves/candidates/sealed
  with `decode_catalog`.
- Synthetic: `Zam_VIP_NET.py --self-test` and
  `Zam_VIP_NET_archivos.py --self-test`; `tests/test_cat164_zam.py`.
