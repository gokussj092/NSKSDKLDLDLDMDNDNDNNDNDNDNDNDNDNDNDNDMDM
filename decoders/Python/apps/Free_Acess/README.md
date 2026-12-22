# Free Acess

- Package `com.freeacess.apk`, version `1.0`, code `1157` (SocksRevive VOID family).
- File `.skvoid`/`.sksrv` (already registered): legacy generic AES-GCM/PBKDF2
  complete; new SRV3 wrapper reversed and oracle-verified, but the identity
  pair/inner layer need a real exported sample, so SRV3 files that do not
  authenticate report honest partial (sealed), never complete.
- No text scheme, no cloud route.
- Live catalog CONNECTED (CAT 166 same tanda): broker GETs the panel
  `secure-main` endpoint (AES-256-GCM envelope, VOIDPRO V2 device_key from a
  fixed synthetic android id). Panel origin and online access key live only
  in server env `SPDECODE_FREE_ACESS_PANEL_URL` /
  `SPDECODE_FREE_ACESS_ACCESS_KEY` (private token ZIP), never in git.
  Verified live 2026-12-21: 4 groups, 14 profiles, 448 settings fields,
  282 non-empty, 0 sealed. Invalid/revoked key answers HTTP 404 and
  degrades honestly (`REMOTE_PROVIDER_UNAVAILABLE`, no invented catalog);
  the card is decode-enabled only when configured. Layout HTML/logo/theme
  presentation fields are dropped from the result JSON.
