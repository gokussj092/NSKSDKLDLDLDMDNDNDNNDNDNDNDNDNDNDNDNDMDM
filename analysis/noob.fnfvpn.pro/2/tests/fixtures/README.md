# Fixtures — FNF VPN Pro v2.0 (synthetic only)

- `synthetic_catalog.json` — a minimal synthetic catalog (Version
  1.1.57, 1 server, 1 tweak). The tests seal its string fields with
  NoobCrypt modes 0/1 and the whole blob with mode-5 XTS at test
  time, using the app's own format keys. All hosts are
  `test.invalid`; all credentials are synthetic.
- `synthetic_fnf.json` — a synthetic `.fnf` profile. The tests seal
  it with the decoder's own `encode_fnf` (mode 1) and decode it
  back. All values fictitious.

No fixture contains a real credential, a real server, or live
catalog bytes. The `TweakId` (32 hex) and `Flag` (`NOOB_DEV`)
values are plaintext-by-design, as in the live catalog.
