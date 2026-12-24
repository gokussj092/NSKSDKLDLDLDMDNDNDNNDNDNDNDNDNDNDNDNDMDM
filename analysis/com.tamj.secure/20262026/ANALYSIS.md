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
- Text/file locked: HONEST PARTIAL. tamjconnect://locked/<b64url>,
  OCFGLOCK4./3./2.<b64url>, .noc containing that text, or JSON
  {format:"opencfg-locked"}. V4 container mapped exactly:
  "OCFG" 04 01 id[16] salt[32] nonceWrap[12] nonceData[12]
  wrappedDEK[48]=AES-256-GCM(KEK,DEK,AAD=header78),
  data=AES-256-GCM(DEK,profileJSON,AAD=header78||wrappedDEK).
  KEK comes only from libopencfg_lock.so via NativeLockBridge
  n0/n1 (two native calls, app-signature hashes + anti-tamper/
  anti-Frida/Xposed checks in the .so); no key material in DEX.
  Offline the profile stays sealed: decoder returns container
  metadata + decryptionStatus{complete:false,sealedFields:1}.
  Optional expiry and device lock (bound Hardware ID / android_id,
  "only 1 phone") are inside the sealed profile. Imported locked
  profiles are re-sealed on-device with an AndroidKeyStore key
  (opencfg-device-protected v1), also not exportable.
- Cloud: NONE. No cloud code/link service; a locked link carries
  the sealed payload itself.

## Missing real samples (ask Pedro)
- Real .noc plain and/or locked, real tamjconnect://server/ and
  tamjconnect://locked/ links. Synthetic round-trips verified;
  locked container parsing verified against the export code path,
  not against a real export.

## Integration prep (not pushed, not deployed)
- tamj_connect.py stdlib-only, decode_text/decode_file/decode,
  --selftest (plain complete + locked partial).
- format-entries.json with file/text entries; icon
  TAMJ_Connect.png (192x192 launcher).
- Locked route must be wired as honest partial, never complete.

Signed: Ghost Developer (@GhostDeve) / SP-DECODE.
