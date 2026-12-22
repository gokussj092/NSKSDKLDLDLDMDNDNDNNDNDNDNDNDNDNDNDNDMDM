# Jeph-BF VPN

- Package `com.jptvpn.app`, version `1.2.0`, code `120`.
- File `.jpt` and text `jpt://`: same payload, Base64 JSON, no encryption
  (expiry/HWID/hide/password-hash are client checks only). Complete, 0 sealed.
- Catalog: bundled SERVEUR 1/2 VLESS (XOR in `assets/index.html`), complete
  via `decode_catalog()`, SUPPLIED_STATIC, no live endpoint, no cloud.
- Credits: SP-DECODE, @GhostDeve, https://t.me/+N4CnTYwQQ-w0MjNh, @Gh0stDeveloper
