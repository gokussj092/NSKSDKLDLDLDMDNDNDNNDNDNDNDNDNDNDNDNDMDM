# V2Ray DNS 2.3.0 (code 26) — .vdns file decoder

App `com.v2raydns.app`, FILE_ONLY: file `.vdns` (VDN1/VDN2,
AES-256-GCM + PBKDF2-HMAC-SHA256, see `V2Ray_DNS.py` header for the
exact envelope). No text scheme, no config cloud, no server
catalog (only an app self-update manifest). Real VDN1 sample
verified 2026-12-19: 1 profile, 24 leaf fields, 0 sealed. VDN2
synthetic cross-checked; real VDN2 sample pending. Stdlib only.

    python3 V2Ray_DNS.py archivo.vdns [-o salida.json]
    python3 V2Ray_DNS.py --self-test
