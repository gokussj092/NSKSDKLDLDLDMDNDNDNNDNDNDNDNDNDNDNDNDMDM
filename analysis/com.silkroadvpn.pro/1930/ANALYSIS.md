# SilkRoad VPN 5.0.0/code 1930 — CAT 164

Package `com.silkroadvpn.pro`. Integrated 2026-12-20 (Pedro order, same CAT 164 tanda, not deployed).

DTunnel framework. Live gRPC getConfigsV2 verified 2026-12-20: 30 profiles, 5 categories, 1152 leaf fields (1122 after stripping url_check_user), 0 sealed -> supplied existingBroker complete. Secret only from SPDECODE_SILKROAD_VPN_REQUEST_ID env (private ZIP).

No file/text route of its own (dt://dtunnel:// stay Dark Tunnel, not duplicated). Missing: real sample.

Secrets live only in server env (private ZIP for the future deploy); never in git/chat. Result JSON is decrypted data only.
