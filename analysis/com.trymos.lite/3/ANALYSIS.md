# TRY MOS 5.0.0/code 3 — CAT 164

Package `com.trymos.lite`. New app integrated 2026-12-20 (Pedro order,
tanda 18:51). Live catalog verified complete, 0 sealed fields.
catalog v1341, 9 profiles, 4 categories, 312 leaf fields (303 after stripping url_check_user), 0 sealed, auth empty.

Card like conecta-http (not a supplied entry). No registrable file route; dt:// and dtunnel:// import already belong to Dark Tunnel (never duplicated), real import sample still missing. No cloud reference. No Play Integrity/AppCheck/PairIP/Keystore.

Secrets live only in server env (private ZIP for the future deploy);
never in git/chat. Result JSON is decrypted data only (check-user APIs
and ad IDs stripped).
