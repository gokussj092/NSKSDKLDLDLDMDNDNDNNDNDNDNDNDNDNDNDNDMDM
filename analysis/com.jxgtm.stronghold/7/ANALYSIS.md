# IRFAN VPN V3 — analysis (build 7, revalidation 2026-12-18)

- Supplied: `IRFAN_VPN_Irfan_V3_15_e6gk.apks` (42,930,602 B,
  sha256 251d57ca7fbe265c47d1733b3c0ab18440a12ca4a16701cd720f987c23da1465).
  Splits: base.apk (30,595,137 B, sha256 238c70e6...), arm64-v8a
  (23,192,811 B, sha256 9dae5c5d...), es, xhdpi.
- Manifest (binary AXML parsed directly): package
  `com.jxgtm.stronghold`, versionCode 7, versionName `Irfan V3`,
  minSdk 23, targetSdk 36. Despite the "V3.15" filename this is the
  same build already integrated in CAT 100 (2026-11-25): revalidation,
  not a new version. Intent filter: `application/x-irfan`,
  `content://*/.*\.irfan`.
- Previous integration: catalog provider `irfan-vpn`, file suffix
  `irfan`, icon `irfan-vpn.png`, decoder
  `decoders/Python/apps/IrfanVPN/` (CAT 100). No analysis expediente
  existed locally for this package; this folder starts it.
- Native `libgojni.so` (Go AndroidLibXrayLite) still contains the
  same two method passwords, the same catalog URL
  `https://strongteam.co/api/irfan/irfan1.txt` and UA `IRFAN VPN`:
  no key/endpoint rotation.
- DEX scan (`tools/dexscan.py`, const-string + invoke scan):
  export `NetworkAdapter.u` uses `.irfan` + `Libv2ray.encrypt`;
  import `ConfigFileParser.onCreate` / `rc0.onActivityResult` use
  `Libv2ray.parseConfig` + `gc`; catalog update
  `Hometab$configUpdate$1` uses `KidConfig7` + `cu/getVerNotes/gfc`;
  text schemes in `EConfigType`: vmess/vless/trojan/ss/socks/
  wireguard/hysteria2 (+ hy2 alias elsewhere). No `irfan://` scheme.
- HMAC audit: no HMAC in file/catalog format (AES-256-GCM tag +
  AAD=salt is the integrity mechanism); transport is HTTPS GET;
  VPN connection authentication was not assessed (out of scope,
  catalog/file decoding only). No key values or decrypted
  credentials are stored in this expediente.
