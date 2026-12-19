# Results — AustroPlus VPN 20.0.0

Verified 2026-12-18. Live catalog downloaded with the app's exact request
(GET update-v16.json, no custom headers/auth):

- HTTP 200, 90,937 B, SHA-256
  281887a0f069bb21f3b56d138552e5baa2cbf251b813b60e3fabcf918fbcb8e0
- Catalog version 0.2, 6 servers (VPN SERVER [01]-[06]), 189 tweaks
  (redes/payloads), 1,371 leaf fields in the result.
- Protected fields present 412, non-empty 393, all decrypted: 0 sealed.
  Includes new ovpn_server/ovpn_user/ovpn_pass on all 6 servers
  (ovpn_cert supported, absent live).
- Result strips download APIs (url_updater, app_update_url,
  card_redirect_link) and ad IDs (banner/interst/reward/reward_interst/
  app_open): no ca-app-pub, no raw.githubusercontent in the output.
- Embedded catalog: 2,304 B, SHA-256
  42342b9e3a4964612788f2d2f323fdbe075fcac9951912e81a6a6035dbe897c7,
  version 0.0, 1 server, 1 tweak, url_updater -> update-v16.json.
- Older sources still live but superseded: AustroTunVPN.json v1.6
  (5/182) -> update-v15.json v1.8 (5/184); build 20 starts at v0.2 (6/189).

File route:
- Two real build-15 .aro exports decode complete with this codec
  (29 CONFIG keys each; Server present 22 inner keys / absent; vless link;
  expiry 0 and positive epoch-ms). Re-verified 2026-12-18.
- Build-20 APVC v2 + fa3: synthetic round-trip verified for both signing
  certs, tamper/version rejection verified. Real build-20 export PENDING:
  that sample would certify the v2 exporter end to end.
- No text route, no cloud route (see ANALYSIS).
- Icon: genuine res/drawable/icon.png 1024x1024, 685,204 B, SHA-256
  34f79fec8ee364905237e71aadc597bd7ac567cb8b5440508fa64124742c0227,
  byte-identical to build 15; repo 192x192 icon preserved unchanged.
