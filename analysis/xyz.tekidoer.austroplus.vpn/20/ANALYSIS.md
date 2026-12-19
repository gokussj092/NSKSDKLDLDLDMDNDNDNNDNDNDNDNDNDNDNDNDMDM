# AustroPlus VPN 20.0.0 (code 20) — analysis

Package `xyz.tekidoer.austroplus.vpn`, versionName 20.0.0, versionCode 20
(manifest; the .apks filename suffix `_21_` is not the versionCode),
minSdk 24, targetSdk 37. Splits: base (22,500,165 B, no .so) +
split_config.arm64_v8a (13 .so: gojni/Xray, hysteria, hysteria2, ovpncli,
dns, tun2socks, v2tun2socks, pdnsd, mmkv, conscrypt, datastore, unity
coherence, toolChecker/RootBeer) + es + xhdpi. No app keys in native libs;
crypto is in the Java layer. Jadx decompile (48 errors in unrelated
classes) + string resolver (mh2 long[] / java.util.Random) resolved 6,991
strings. No APK code executed.

## Routes
- File: YES `.aro` (MainActivity VIEW file/content, pathPattern *.aro,
  priority 999; in-app picker "Select .aro File", 5 MB cap). Build 20
  envelope is NEW (see RESULTS); app 20 no longer imports build-15 .aro.
- Text: NO own scheme (no austroplus://, aro://, App Link, ACTION_SEND or
  paste import). Generic vless/vmess/ss/trojan/wireguard/hysteria2 parsers
  exist in-app only (v2rayNG-derived), no intent exposure.
- Cloud: NO account/login/premium/billing/backend. Only the GitHub raw
  catalog updater serves catalog data.
- Live catalog: YES, complete, verified live 2026-12-18 (see RESULTS).
- Play Integrity: integrity.properties (1.4.0) and PairIP license check are
  present, but no IntegrityManager/AppCheck call exists and the catalog is
  a public GitHub raw file that downloads without any token. Pedro does
  NOT need to send the catalog from his phone via the channel.

## Catalog request (exact)
Embedded `res/raw/tekidoer.js` (2,304 B) decodes to version 0.0, 1 server,
1 tweak, `url_updater` = https://raw.githubusercontent.com/spkhexx/vpnupdates/main/update-v16.json
(XOR-obfuscated in the blob; BaseActivity stores it as URL_UPDATER).
Download (rv4.i): plain `HttpURLConnection` GET of that URL, 15 s connect/
read timeouts, no custom headers, no auth, no body (default Dalvik UA).
The broker keeps the repo convention agent `AustroPlus VPN/20.0.0`; GitHub
raw accepts any UA. Response is stored only if its version (parsed as
double) is newer than the stored one; url_updater is re-saved each cycle.

## Crypto
Catalog: Base64 -> standard XXTEA (key AustroPlusVPN_GenPass@2244) -> JSON;
protected fields Base64 + XOR "BaseZh", including new ovpn_server/
ovpn_user/ovpn_pass/ovpn_cert (ovpn_port plain).
File v2 (dc0): Base64("APVC"||0x02||nonce12||AES-256-GCM||tag16), header
as AAD, fixed 32-byte key. CONFIG fields fa3-encrypted:
Base64(salt16||nonce12||AES-256-GCM||tag16), key via HMAC-SHA256 chain
over the signing-cert SHA-256 hex (allowlist ci1.c: Play cert + upload
cert 84f53321...), info "app-data-encryption-v1". Server double-Base64
JSON text, inner string fields Base64/XOR incl. ovpn_*.
Legacy v15 (key AustroPlusVPN-File-Secret-KeyY-!, double-Base64 fields)
and v13 envelopes remain decodable; historical byte+18 stays frozen.
