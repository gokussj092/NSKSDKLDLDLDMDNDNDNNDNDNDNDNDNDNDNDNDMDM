# TAMJ Connect 5.0.18 (com.tamj.secure, versionCode 20262026) — CAT 169 prep

Total first: new app, not in CAT 168 (227 apps). No repeat: package,
name, .noc, tamjconnect:// and opencfg:// absent from supplied (152),
file-formats (356) and text-formats (158). OpenCFG itself is not in
the catalog either. If integrated alone: 227 -> 228 apps, formats
356 -> 357 (.noc), text 158 -> 160 (tamjconnect:// + opencfg://
legacy alias), supplied unchanged (no live catalog).

## What it is
OpenCFG client (SSH, V2Ray/Xray, OpenVPN, Shadowsocks/R, WireGuard,
Hysteria2, DNSTT, Slipstream, SlowDNS). In-app text: it operates no
servers and collects no personal data; online subscriptions are
explicitly unsupported. Only 6 unobfuscated own classes; profile
types serialize to JSON with type/host/port/username/password/
payload/SNI/proxy fields.

## Routes
- Live catalog: NONE. No catalog endpoint in DEX; do not invent a
  supplied card. (Utility HTTPS endpoints only: Cloudflare trace,
  dns.google, cp.cloudflare generate_204, StevenBlack hosts.)
- Text plain: COMPLETE synthetic. tamjconnect://server/<base64url
  no-pad profile JSON>, legacy opencfg://server/<same> (import
  rewrites opencfg:// to tamjconnect://). All JSON fields in clear.
- File plain: COMPLETE synthetic. .noc with profile JSON, or
  exported bundle JSON with profiles[].
- Text/file locked v3/v4: COMPLETE synthetic (2026-12-24, Pedro
  order, static only, no live capture/root). KEK recovered from
  libopencfg_lock.so: NativeLockBridge n0/n1 stage secrets are
  48-byte keys generated from an embedded table; out0=HMAC(secret0,
  0x31||salt||header46||0x31), out1=HMAC(secret1,
  0xa7||reverse(header46||salt||"m")), PRK=HMAC(salt,out0||out1),
  KEK=HMAC(PRK,"OpenCFG portable v4 wrap"||0x01). The per-process
  /dev/urandom mask only hides out0 between n0 and n1 and cancels.
  Signature/anti-tamper checks gate the native calls but do not
  enter the key. V3 (n3): HKDF-SHA256(salt16, SHA256(ikm70),
  info="OpenCFG portable connect-only config key v3"), AES-256-GCM
  AAD="OpenCFG|locked-config|v3|AES-256-GCM|HKDF-SHA256".
  Cross-verified: containers encrypted with an independent
  AES-GCM implementation decrypt complete, all fields, 0 sealed.
  Legacy OCFGLOCK2./locked?/JSON opencfg-locked is password-locked
  and rejected by the current app itself: honest partial.
  Optional expiry/device-lock live inside the profile JSON and now
  come out with it. Imported profiles re-sealed on-device
  (opencfg-device-protected v1, AndroidKeyStore) stay device-bound.
- Cloud: NONE. No cloud code/link service; a locked link carries
  the sealed payload itself.

## Missing real samples (ask Pedro)
- Real .noc plain and/or locked, real tamjconnect://server/ and
  tamjconnect://locked/ links. Synthetic round-trips verified;
  locked container parsing verified against the export code path,
  not against a real export.

## Integration prep (not pushed, not deployed)
- tamj_connect.py stdlib-only, decode_text/decode_file/decode,
  --selftest (plain + locked v3/v4 complete, legacy v2 partial).
- format-entries.json with file/text entries; icon
  TAMJ_Connect.png (192x192 launcher).

Signed: Ghost Developer (@GhostDeve) / SP-DECODE.
