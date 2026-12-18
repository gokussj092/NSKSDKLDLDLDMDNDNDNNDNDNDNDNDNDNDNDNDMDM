# SNY Tunnel v1.11.27.1

New live card (CAT 138). Package `civ.snipher.ssh`, versionCode 44.
No prior card/supplied/icon/.sny route in remote CAT 137.

- Live: `POST https://strongteam.co/api/snytunnelnew/` form
  `hash=xsandokUpdatex`, User-Agent `Go-http-client/1.1`. Verified
  2026-12-18: Version 3.69, 5 servers / 715 networks, 41/41 field
  envelopes open, 0 sealed, nothing dropped (generic recursive scan).
- Asset `configfile.json`: Version 1.01, 1 server / 566 networks,
  10/10 field envelopes open.
- File: `.sny` (`application/x-sny`) synthetic verified with the real
  method; a real exported sample from a phone is still pending.
- Text: no own scheme, only generic `v2rayng`.
- Method: Base64 with marker letter at index 3, Argon2id t=3
  m=1024 KiB + AES-256-GCM (AAD=salt); KEY_LIVE live/export,
  KEY_FIELD asset/fields. Keys live only in the decoder scripts.
