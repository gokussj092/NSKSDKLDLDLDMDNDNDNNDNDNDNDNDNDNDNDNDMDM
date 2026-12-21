# SilkRoad VPN 5.0.0/code 1930 — CAT 164

Package `com.silkroadvpn.pro`. DTunnel-framework live catalog verified complete 2026-12-20: 30 profiles, 5 categories, 1152 leaf fields (1122 after stripping url_check_user), 0 sealed.

Broker downloads over gRPC (downloadDtunnelVpn, secret only from `SPDECODE_SILKROAD_VPN_REQUEST_ID` server env, private ZIP) and the offline worker runs `server_catalog_decoder.py`, which strips `url_check_user`. No file/text route of its own (dt://dtunnel:// stay Dark Tunnel); no real sample. Not deployed.
