# ARTHUR VPN 1.15.1/code 38 (sent 1.10.1/code 25)

New app, not repeated vs the 216-app CAT 164 catalog (no arthur path
in the remote tree at head da5e9008). SSH tunnel (JSch) + Xray in
1.15.1. No file/text/cloud config route: manifest only MAIN/LAUNCHER.

Routes: free networks `GET /v1/free` + `POST /v1/free/connect {id}`
(no auth/code/Play Integrity/AppCheck) return the full tunnel config
in clear; coded network `POST /v1/activate {code,device,nonce}`
returns signed plan+tunnel and needs the user's own activation code
(device limit server-side) — not catalogued, never brute-forced.
On-device secrets: AES-256-GCM, AndroidKeyStore `arthur_vpn_master_v1`.
Server responses for activate/status/update are EC P-256 signed.
