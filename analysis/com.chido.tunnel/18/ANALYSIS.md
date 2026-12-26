# CHIDO TUNNEL VIP 18 (com.chido.tunnel) — CAT 175

Supplied CONNECTED, free/guest catalog complete. Live catalog:
`GET http://chidito1-gc.com:81/chidotunel/api.php?hwid=spdecode`
plain JSON, no secret needed (verified 2026-12-25): 41 servidores
with nombre/tipo/payload_encriptado/puerto_defecto and, on some,
cloudflare/ip_cf/ss_cf/audiencia/cuentas opened as-is.
Admin/update/evento/saldo noise is dropped.

Payload cipher: Base64 of bytes `((plain[i] ^ 90) + i) & 0xFF`;
decode `((b - i) mod 256) ^ 90`. 31/41 payloads decode clean ASCII;
10/41 decode garbled upstream — the app decodes them identically, so
they are output exactly as decoded and flagged
`payload_garbled_upstream`, never repaired. 0 sealed. Each server
carries decoded payload, extracted SNI/Host, port and the hardcoded
VPS endpoints MX1 neogamez.myftp.biz / MX2 chipmex.ddns.net.

No file format, no text scheme, no cloud-by-ID. VIP catalog
unverified (no VIP HWID); only free/guest is claimed. Real sample
missing.

## Forensic verdict: DOUBTFUL

- READ_PHONE_STATE requested, unnecessary for a tunnel client.
- REQUEST_INSTALL_PACKAGES with auto-update APK fetched over
  cleartext HTTP (panel update_url) — install path is interceptable.
- usesCleartextTraffic + user CA trust; hostname verifier always
  true, so TLS identity is not checked.
- ANDROID_ID sent as HWID to the panel; AdMob / AD_ID present.
- Payload protection is XOR obfuscation, not encryption; shared
  auth material rides inside catalog payloads.
- Nobody pays for this verdict and no other app is recommended;
  the user chooses.

Signed: Ghost Developer (@GhostDeve) / SP-DECODE.
