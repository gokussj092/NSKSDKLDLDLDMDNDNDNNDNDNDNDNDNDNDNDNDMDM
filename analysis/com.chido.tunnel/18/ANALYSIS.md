# CHIDO TUNNEL VIP 18 (com.chido.tunnel) — CAT 175

Supplied CONNECTED, free/guest catalog complete. Live catalog:
`GET http://chidito1-gc.com:81/chidotunel/api.php?hwid=spdecode`
plain JSON, no secret needed (verified 2026-12-25): 41 servidores
with nombre/tipo/payload_encriptado/puerto_defecto and, on some,
cloudflare/ip_cf/ss_cf/audiencia/cuentas opened (`ss_cf` uses the
same payload cipher and is output decoded). The result never
carries `catalog_url` or the raw `payload_encriptado`, only the
decoded `payload` (UTF-8, as the app reads it).
Admin/update/evento/saldo noise is dropped.

Payload cipher: Base64 of bytes `((plain[i] ^ 90) + i) & 0xFF`;
decode `((b - i) mod 256) ^ 90`. Payloads carrying intentional unicode padding decode as UTF-8;
the rest that are not valid UTF-8 decode garbled upstream — the app decodes them identically, so
they are output exactly as decoded and flagged
`payload_garbled_upstream`, never repaired. 0 sealed. Each server
carries decoded payload, extracted SNI/Host, port and the hardcoded
VPS endpoints MX1 neogamez.myftp.biz / MX2 chipmex.ddns.net.

No file format, no text scheme, no cloud-by-ID. VIP: SP-DECODE generates the user's own HWID for CHIDO (labelled in
the CHIDO card, copyable); the user buys VIP for that HWID and the
server then fetches api.php with it, bypassing the shared guest
cache, and the VIP response (usuario/vence/servidores) is opened
and labelled VIP. Without VIP the free/guest catalog is served.
Real VIP HWID still missing for live verification.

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
