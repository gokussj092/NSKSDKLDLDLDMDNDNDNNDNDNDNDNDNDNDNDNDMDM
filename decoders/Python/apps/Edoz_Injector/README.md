# Edoz Injector 1.71 (now Chizzytribe VPN) — live catalog + `.zoba` files

- **App:** Edoz Injector, now renamed **Chizzytribe VPN** (same package),
  package `net.androidtechvilla.edozinjector`, versionCode 4, versionName
  `Edoz Injector Reloaded`, minSdk 21, targetSdk 35. Play last update
  2025-11-19; 10,000+ installs. SSH/SSL/SLOWDNS/WEBSOCKET VPN, free,
  inbuilt servers, import/export `.zoba` (older listings: `.ezi`).
- **Catalog (live, verified):**
  `GET https://raw.githubusercontent.com/chrisrepair/Updates/refs/heads/main/Chizzy%20Tribe%20VPN%20V1`
  (plain Apache DefaultHttpClient HttpGet: no custom headers, no
  User-Agent, no body; response read as ISO-8859-1). OpenSSL `Salted__`
  envelope, AES-256-CBC, EVP_BytesToKey/MD5, password `securedjson`
  (Apache Commons SSL `OpenSSL.decrypt("aes256", ...)`). **Version 1.71:
  15 servers, 30 tweaks, 0 sealed.** Every field is clear text after
  the one decryption, except two standard base64 fields per server
  (TCPCertificate / UDPCertificate = plaintext OpenVPN configs, decoded
  in the result). The catalog JSON tolerates trailing commas (org.json);
  the live file has one after the last Server and the last Tweak.
  Servers: Germany, United States, United Kingdom, Canada, Cloudfront
  Server 1 - SSH, France, Singapore, Australia, Netherlands, South
  Africa, USA (2nd), Psiphon Server 1/2/3, Random Server 1. Only
  Servers 1, 2 and 8-USA carry V2Ray/VMess/VLess/Trojan (all three share
  the same endpoints). WSDomain `chizzyws.dozapp.xyz`. The bundled
  `assets/defconf` fallback is Version 1.0 (4 servers, 9 tweaks), same
  password + envelope.
- **Timing (measured 2026-12-07, staged module):** `run()` on the live
  blob **0.006 s** (decrypt + parse + cert decode) — far inside the
  CATALOG_TIMEOUT_SECONDS=120 catalog budget and the 20 s file cap.
  The live re-fetch itself took 0.76 s (network, broker-side).
- **Files (`.zoba`, UNVERIFIED vs a real file):** base64 of XXTEA-encrypted
  UTF-8 JSON, key `technore_008515`, non-textbook delta **-1704280**
  (0xFFE5FEA8; dex bytecode verified with androguard on `LJ3/l;` methods
  m/r), rounds 6 + 52/n, key zero-padded/truncated to 16 bytes.
  Plaintext JSON: tweak fields (Direct, Websocket, Bug, OVPN, Trojan,
  V2Ray, Vless, WS, DNS, DNSAddress, SSL, Payload, CPort, Name,
  CustomProxy, ProxyHost, ProxyPort) + optional `Server` object +
  ExpireDate, HWID, MobileData, BlockRoot, Note. Import rejects when
  HWID is set and differs from the device fingerprint, when ExpireDate
  is past, or when BlockRoot is set on a rooted device. Round-trip 3/3
  on synthetic configs, but **no real `.zoba` file has ever been
  observed** — a real export from the app is still needed to confirm
  end to end. No `.ezi` handling exists in this version (zero matches
  in the decompiled sources).
- **Text:** none — no custom URI scheme exists (no `edoz://`, `zoba://`
  or similar); SplashActivity only answers ACTION_VIEW for
  file/content schemes with path `.*.zoba`.
- **Decoders:** `EdozInjector.py` (bridge adapter:
  `run(data) -> str` and `decode(data) -> dict` for the supplied
  bridge; no network I/O; OpenSSL decrypt + lenient JSON + base64 cert
  decode; requires pycryptodome) and `EdozInjector_archivos.py`
  (`.zoba` worker adapter: `decode()`, `run(data) -> str`; pure stdlib
  XXTEA; accepts base64 text first, then raw XXTEA bytes — same
  fallback as the frozen C0 route `decoders/Python/zoba.py`, because
  supplied file routes have no C0 fallback retry).
- **Icon:** `icons/edoz-injector.png` (1080x1080 PNG converted from the
  APK JPEG `res/drawable/ic_launcher.jpg`).
- **Dossier:** worker A (batch 32 dossier, `analysis/`).
