# TRY MOS 5.0.0/code 3

Package `com.trymos.lite`. CAT 164 integration: live catalog only
(DTunnel framework white-label, distinct from dtunnel-vpn/dtunnel-mod/
conecta-http cards).

- **Live (CONNECTED, complete):** broker gRPC `getConfigsV2`
  (client-version 5.0.0) with the user_id from the `SPDECODE_TRYMOS_REQUEST_ID`
  server env only (private ZIP; never git/chat). catalog v1341, 9 profiles, 4 categories, 312 leaf fields (303 after stripping url_check_user), 0 sealed, auth empty.
- **File/text/cloud:** Card like conecta-http (not a supplied entry). No registrable file route; dt:// and dtunnel:// import already belong to Dark Tunnel (never duplicated), real import sample still missing. No cloud reference. No Play Integrity/AppCheck/PairIP/Keystore.
- Result JSON is decrypted data only: `url_check_user` stripped, no
  download/check APIs, no ad IDs, no user_id.
