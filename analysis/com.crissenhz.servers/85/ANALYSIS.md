# CrissenHz Servers 8.5/code 85 — CAT 164

Package `com.crissenhz.servers`. Integrated 2026-12-20 (Pedro order, same CAT 164 tanda, not deployed).

TeamHz-family white-label. Paired live sources identical to TeamHz Plus (Firebase Remote Config): servers Version 396 (42 servers) + users Version 406 (1 user), 647 leaf fields, 98 sealed AEAD values -> partial honest (ENCRYPTED_FIELDS_PENDING, card labelled (Parcial)).

.sks already registered (synthetic verified opening), hexsecure:// already registered; neither duplicated. No cloud, no tokens. Missing: real .sks/hexsecure sample.

Secrets live only in server env (private ZIP for the future deploy); never in git/chat. Result JSON is decrypted data only.
