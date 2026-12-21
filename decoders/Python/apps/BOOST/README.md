# BOOST 3.7.11/code 100112 (`com.proxy.fastnode`)

CAT 164 same tanda, not deployed. New app (not in repo/account before;
support add-request 2026-12-20).

- File: none registrable (OpenVPN library import only, no own format).
- Text: none for configs (`boost://com.proxy.fastnode/mobile` and
  `https://static.getboost.app/mobile` deeplinks are login/restore).
- Cloud: no config-by-code route.
- Live catalog: complete, verified 2026-12-20. Guest oath_login +
  main/game/stream sources, AES-128-CBC + RSA wrapped key exactly like
  the app (see manifest). Main 26 countries/124 nodes, game 8/29,
  stream 7/32, 3773 leaves, 0 sealed.
- Secret: `SPDECODE_BOOST_ANDROID_ID` only in server env / private
  tokens.env. Without it the broker fails REMOTE_NOT_CONFIGURED.
- No Play Integrity/AppCheck; no channel ZIP needed from Pedro.
