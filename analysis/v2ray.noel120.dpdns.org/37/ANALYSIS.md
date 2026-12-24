# Amber V2Ray 1.8.9-sample (vc37) — CAT169 repeat update

Package `v2ray.noel120.dpdns.org`, minSdk 21, targetSdk 35, same signer as
CAT108 1.8.0. APK SHA-256
`505646e3cf4d7c431238cbbc24b56b3f96e7e759ff24cc98eaebc8aca9549da7`.
Already integrated file-only `.amberv2ray` (CAT108); not a new app, no
supplied entry/card.

- File: format/key unchanged (key material now split in fragments,
  reconstructed value identical); locked AES-256-GCM, synthetic roundtrip
  verified, tampered tag rejected, 0 sealed exported fields (xray 43 /
  ssh 32 / ovpn 28). Export omits dynamic/lease fields, so leased
  credentials do not travel in the file. Real 1.8.9 export pending.
- Text: no own scheme; only standard vless/vmess/trojan links.
- Cloud/live: api.amberss.site config signed with device EC P-256 key;
  fresh identity got HTTP 403 Subscribers only on 2026-12-24, 0 profiles.
  Legacy GitHub config 404. Dynamic credentials leased, sealed without
  subscription.
