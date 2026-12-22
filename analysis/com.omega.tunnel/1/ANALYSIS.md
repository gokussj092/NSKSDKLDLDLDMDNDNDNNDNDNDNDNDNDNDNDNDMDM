# Omega Tunnel 1.0 (1) analysis

New app, not in the CAT 166 catalog and not a repeat (no omega/opdr
route, format or text prefix at production head 279b2842).
Package `com.omega.tunnel`, versionName 1.0, versionCode 1 (binary
AndroidManifest parsed; the `_2` in the supplied file name is not the
versionCode). APKS SHA-256
7b3d8e072061dde5ec125db64863496978b7628e8c48dd0eebb574d66876b185,
base.apk d73c9a22164ddc7af4d19b19a64dda80d3293cf1767c7f0a1cdaac8ae669bf27.
NoobDev/JEZ family (`com.noobdev.vpn`, PairIP present), but this build
uses Java crypto instead of the native NoobCrypt modes of HANA/AR PRO.
Strings are obfuscated through a long-constant decoder; all keys below
were recovered from the decompiled dex and verified by decryption.

Live catalog: bundled seed `res/raw/noobdev.js` (2,672 B, SHA-256
adcffadbd696e0bbad4fbdfd969883d2ffc890b20a798162fd45380458c45407) is
inserted into SQLite on first run and decrypted with XXTEA (key =
first 16 UTF-8 bytes of 33x U+3164; sum constant -1703701580, LE
words, last word = plaintext length). Seed: v1.0.1, 1 server, 1 tweak,
0 sealed. Its DefUpdateURL is the live catalog:
GET https://raw.githubusercontent.com/uptechvpn/Omega-Tunnel/refs/heads/main/Omega%20Tunnel
plain HttpURLConnection, no custom headers/auth. The catalog
`updater` field is the app-version check, not the catalog.
Fields: top-level/servers AES/CFB/NoPadding (key SHA-256 of
61 spaces + "'" + 12 spaces + "." + 8 spaces, fixed IV); tweaks
AES/CBC/PKCS7Padding (key MD5-hex ASCII of 29 spaces + "." + 33
spaces, fixed IV); tweak Flag is the literal NOOB_DEV.
Live re-fetched 2026-12-22: HTTP 200 text/plain 23,248 B, catalog
v2.1.1, 3 servers, 16 tweaks, 410 leaves, 251 non-empty,
43 CFB + 192 CBC fields opened, 0 sealed, complete. Result JSON
excludes DefUpdateURL/updater/cardLink and ad IDs.

File: manifest intent-filter declares `.*\.opdr`, but export in this
build writes `.arewrssdfsd` (literal in the dex) and the cloud object
is `seres://<id>.arewrssdfsd`; both suffixes are registered for the
same container: Base64(nonce 12 B + AES-256-GCM(key = 32 spaces,
tag 16 B) of UTF-8("Omega Tunnel" + profile JSON)). Import requires
the prefix and validates ExpireDate, RootBlock, DeviceID, PSInstall
and password; MyPass is plaintext inside the envelope, so decoding
needs no credential. Inner fields (Payload, SNIHost, ProxyHost/Port,
DNSHost, UDP*, v2rayConfig/Sni, WireGuardConfig) are individually
GCM-sealed when the TunnelType uses them and are opened too.
Synthetic exact round-trip + tamper rejection verified; a real
exported sample is still missing.

Cloud/text: `seres://<20 chars [0-9a-z]>` uploads/downloads the same
container in Firebase Storage bucket omega-eb25a.firebasestorage.app
(object `seres://<id>.arewrssdfsd`, getDownloadUrl on import).
Connected via the c35 broker (fixed host
firebasestorage.googleapis.com, metadata + download token inside the
broker, MNR pattern; bytes go to the .opdr worker). Public read rules
verified against the real bucket 2026-12-22 (missing object 404, not
403). No real seres:// link sample yet. Standard
vmess/vless/ss/trojan/socks/wireguard/hysteria2/hy2/tuic schemes are
already covered generically and are not re-registered.

Integration CAT 167 (staging, not deployed): supplied CONNECTED card
omega-tunnel; counts apps 219->220, formats 352->354 (.opdr +
.arewrssdfsd), supplied 144->145, text 153->154 (seres:// cloud),
CATALOG_VERSION 166->167. Icon mipmap-xxxhdpi-v4/ic_launcher.png
extracted from the Omega APKS (192x192, SHA-256
a0274ae3a8cb59ea5dce0abb1846355b30f1de2c4289725b5efa308278ce31b2,
byte-identical to HANA PRO VPN, same template).
