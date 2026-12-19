# Results

- Live catalog 2026-12-18: public listing 11 files, servers
  listing 5 files; every file fetched and decoded: 16/16
  complete, 840 leaf fields (686 public + 154 servers),
  0 sealed, 0 remaining TCC strings, no download URLs/token.
- Synthetic `.cld` plain + password-sealed round-trips OK;
  PASSWORD_REQUIRED / AUTH_FAILED gates OK.
- Synthetic `cld.` text code OK (file and text routes).
- Tests: `tests/test_cloud_custom.py` 6/6 OK; self-test OK;
  supplied_bridge catalog/file/text in test tree OK (16/16);
  Node supplied import 109 + card + secretHeader gating OK;
  file-formats-order 3/3 OK.
- Missing: real exported `.cld`, real cloud ID (`gh-`/`dp-`/
  jsonblob) to connect the cloud route.
