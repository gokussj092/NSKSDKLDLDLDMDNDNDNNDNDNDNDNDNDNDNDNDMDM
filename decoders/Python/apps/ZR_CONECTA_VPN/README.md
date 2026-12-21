# ZR CONECTA VPN 1.1.6/code 456

Package `app.zrconectavpn`. CAT 164 integration (VTunnel platform).

- **Live (CONNECTED, complete):** gRPC com.app.config.ConfigService/GetConfigBundle on grpc-vtunnel.sshtproject.com:443, empty request, x-app-id from the SPDECODE_ZR_CONECTA_VPN_APP_ID server env; plain protobuf ConfigBundleResponse. 1 config, 1 category, 0 endpoints, 54 leaf fields, 0 sealed (username/password empty by design: template config).
- **Text:** `vt://` / `vtunnel://` offline-share (registered once on
  the SSH T PROJECT supplied entry; the decoder tries both VTunnel app
  keys). `dt://` stays Dark Tunnel's.
- **File/cloud:** No registrable file extension and no cloud reference. The vt://vtunnel:// text route is shared with SSH T PROJECT and registered once there (this app's key is the second key tried). PairIP present but the live catalog answers without Play Integrity. Real vt:// sample still missing.
- Result JSON is decrypted data only: `checkUserUrl` stripped, no ad
  IDs, no tokens.
