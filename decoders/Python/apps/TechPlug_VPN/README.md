# TECHPLUG VPN decoder

TECHPLUG VPN 1.0.3 (code 4), package `za.co.techplug.vpn`.

The app has no file export and no public catalog. Access is an
activation code (`techplug://` cloud text) bound to an EC P-256 device
key kept in Android Keystore. The account service
(`https://techplug-vpn-production.up.railway.app`) runs a
challenge/sign activation, then serves the assigned profiles
(`GET /v1/profiles`) and, per profile, a complete Xray VLESS/Trojan
config (`POST /v1/connect`, with a short-lived lease released through
`/v1/xray/disconnect`).

The SP-DECODE broker performs that authenticated fetch server-side
(the code lives only in protected server env, never in git, the bundle
or logs; the device key is derived deterministically from the code so
re-activations register exactly one device) and hands the worker a
plain JSON bundle:

```json
{"kind": "spdecode-techplug-v1",
 "account": {"...": "..."},
 "profiles": [{"id": "...", "engine": "xray", "...": "..."}],
 "connects": [{"profile": {"...": "..."}, "config": {"...": "..."}}]}
```

`techplug_vpn.py` (stdlib only) exposes:

- `decode_bundle(raw) -> (doc, stats)` — strict validation (kind,
  account object, 1–64 profiles, one connect per profile with matching
  ids, Xray config with at least one vless/trojan outbound, size/depth
  bounds), strips `lease`/`lease_seconds`/`token`/`access_token`/
  `code`/`activation_code` keys at every level, and returns the clean
  `{account, profiles, connects}` document. Every field is cleartext,
  so `stats["sealed"]` is always 0 for an accepted bundle.
- `decode_catalog(raw)` — same contract, catalog entry point.

Live verification (2026-12-22, operator code): 1 assigned profile,
1 connect, complete config (VLESS over WebSocket + TLS,
`allowInsecure: false`, TLS min 1.2), 105 leaves, 0 sealed. Synthetic
bundle tests cover stripping and rejection of malformed bundles.

Icon: `TechPlug_VPN.png` (512×512) rendered from the APK's
`ic_launcher` vector paths, black background with gold shield+plug;
identical copy at `cloud/web/public/server-vpn-icons/techplug-vpn.png`.
