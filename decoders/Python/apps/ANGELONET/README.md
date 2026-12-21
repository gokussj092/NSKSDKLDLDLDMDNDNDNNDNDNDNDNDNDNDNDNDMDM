# ANGELONET 5.0.0/code 100 — CAT 164

Package `com.angelonet`. DTunnel-framework live catalog verified complete 2026-12-20: 6 profiles, 1 category, 210 leaf fields (204 after stripping url_check_user), 0 sealed.

Broker downloads over gRPC (downloadDtunnelVpn, secret only from `SPDECODE_ANGELONET_REQUEST_ID` server env, private ZIP) and the offline worker runs `server_catalog_decoder.py`, which strips `url_check_user`. No file/text route of its own (dt://dtunnel:// stay Dark Tunnel); no real sample. Not deployed.
