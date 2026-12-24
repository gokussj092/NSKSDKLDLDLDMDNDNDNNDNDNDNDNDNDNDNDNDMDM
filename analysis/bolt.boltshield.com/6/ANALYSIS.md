# Bolt Shield 6.0 (bolt.boltshield.com, versionCode 6) — CAT 169 prep

Total first: new app, not in CAT 168 (227 apps). No repeat: package,
name and catalog URL absent from supplied-integrations (152),
file-formats (356) and text-formats (158). If integrated alone:
227 -> 228 apps, supplied 152 -> 153, formats/text unchanged
(catalog-only, no own file/text/cloud route).

## Routes
- Live catalog: COMPLETE. ConfigUpdate GETs the GitHub raw
  ConfigUpdater file (no auth/token/Play Integrity/device binding).
  Verified fresh 2026-12-24 twice, byte-identical, HTTP 200, 6,829 B.
  Outer: Base64 -> AES-256-CBC/PKCS7, IV zero, key SHA-256 of the
  catalog password in ConfigUtil -> JSON {Version 1.6.3, IsTimer,
  ReleaseNotes, Servers[15]}. Inner encrypted fields (ServerHost,
  Username, Password, Payload, SNI, ProxyIP): Base64 AES-256-CBC/
  PKCS7, IV zero, key SHA-256 of the field password used by
  MainActivity/ServerDialog. Result: 15 servers, 129 leaves,
  57/57 encrypted fields opened, 0 sealed. TunnelTypes present:
  0 (SSH payload), 1 (SSH proxy+payload), 2 (SSL/SNI), 3 (SSH+SNI+
  payload), 5 (UDP). Bundled seed assets/config/config.json
  (Version 1.0.0, 2 servers) opens 6/6 with the same codec.
- File: none own. No config import/export, no extension, no VIEW
  intent for config files (manifest only launcher + VPN service).
- Text: none own. No scheme/prefix; servers come only from catalog
  or manual settings (ConfigGeralActivity).
- Cloud: none. No cloud code/link; the GitHub catalog is the live
  route, not a per-user cloud config.

## Missing
- Nothing for live. No real file/text/cloud sample exists to ask for
  (routes do not exist in the app).

## Integration prep (not pushed, not deployed)
- bolt_shield.py: stdlib-only decoder, decode_catalog()/decode()/
  catalog_output(), --selftest, stats-only mode. Sealed fields are
  kept and counted (honest partial degradation if format changes).
- supplied-entry.json: CONNECTED entry ready to append; icon
  Bolt_Shield.png (500x500 from res/drawable/icon.png).
- Counts if merged with TAMJ also new: see CAT169 report.

Signed: Ghost Developer (@GhostDeve) / SP-DECODE.
