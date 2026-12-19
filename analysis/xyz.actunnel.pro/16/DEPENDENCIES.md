# DEPENDENCIES — Ac Tunnel Pro 1.6 / code 16

- Operational scripts: Python ≥ 3.10, standard library only
  (pure-Python AES/XXTEA/Threefish-256/HKDF/PBKDF2 included).
- Research only: jadx + JDK 17, LSParanoid deobfuscator
  reimplementation, PyCryptodome cross-check via the existing
  AC TUNNEL VPN codec (whitelist output differed only in `Tags`,
  which the generic scan opens).
