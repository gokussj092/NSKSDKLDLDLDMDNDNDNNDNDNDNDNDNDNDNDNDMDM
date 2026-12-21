# SSH T PROJECT 1.1.5/code 6018

Package `app.sshtproject.lite`. CAT 164 integration (VTunnel platform).

- **Live (CONNECTED, complete):** REST GET https://grpc-vtunnel.sshtproject.com/api/v1/config/bundle (301 to painel-vtunnel.sshtproject.com) with X-App-Id from the SPDECODE_SSHTPROJECT_CLIENT_ID server env; plain JSON {configs,categories,endpoints,hash,timestamp}. 80 configs, 22 categories, 10 endpoints, 5908 leaf fields, 0 sealed (username/password/uuid empty by design: the user supplies the SSH account).
- **Text:** `vt://` / `vtunnel://` offline-share (registered once on
  the SSH T PROJECT supplied entry; the decoder tries both VTunnel app
  keys). `dt://` stays Dark Tunnel's.
- **File/cloud:** No registrable file extension (the embedded config_bundle.bin is the bundled catalog, not a user format). No cloud reference. No Play Integrity. Real vt:// sample still missing (synthetic 160/161/162 + plain JSON verified).
- Result JSON is decrypted data only: `checkUserUrl` stripped, no ad
  IDs, no tokens.
