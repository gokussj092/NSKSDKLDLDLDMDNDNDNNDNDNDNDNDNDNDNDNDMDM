# SSH T PROJECT 1.1.5/code 6018 — CAT 164

Package `app.sshtproject.lite`. New app integrated 2026-12-20 (Pedro order,
tanda 18:51). Live catalog verified complete, 0 sealed fields.
80 configs, 22 categories, 10 endpoints, 5908 leaf fields, 0 sealed (username/password/uuid empty by design: the user supplies the SSH account).

No registrable file extension (the embedded config_bundle.bin is the bundled catalog, not a user format). No cloud reference. No Play Integrity. Real vt:// sample still missing (synthetic 160/161/162 + plain JSON verified).

Secrets live only in server env (private ZIP for the future deploy);
never in git/chat. Result JSON is decrypted data only (check-user APIs
and ad IDs stripped).
