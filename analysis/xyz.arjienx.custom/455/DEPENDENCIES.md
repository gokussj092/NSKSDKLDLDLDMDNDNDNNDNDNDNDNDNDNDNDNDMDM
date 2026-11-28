# DEPENDENCIES — Custom 1.4

## Runtime (decoder)

| Dependency | Version | Use | License |
|---|---|---|---|
| Python | 3.12.3 | Runtime | PSF |
| cryptography | 50.0.2 verified | AES-256-GCM (AESGCM) in `codec.py` (`.cst` files) | Apache-2.0/BSD |
| pycryptodome | 3.23.0 (worker pin, `requirements.txt`); 4.4.0 verified here | AES-256-GCM fallback when `cryptography` is unavailable | BSD |

`hashlib` / `hmac` (SHA-256, HMAC-SHA256, manual HKDF) / `base64` /
`json` / `urllib` / `zlib` are stdlib. No Argon2. No format keys
(the `.cst` master key is static and embedded in the code).

## Analysis-only (not needed at runtime)

| Dependency | Use |
|---|---|
| jadx | DEX decompilation during the original analysis |

## Lockfile

`dependencies.lock.json` pins the versions above (worker pins
where they exist; the verified venv versions otherwise).
