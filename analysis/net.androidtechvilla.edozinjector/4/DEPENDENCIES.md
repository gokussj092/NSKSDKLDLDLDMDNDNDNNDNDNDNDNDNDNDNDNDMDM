# DEPENDENCIES — Edoz Injector v1.71

## Runtime (decoder)

| Dependency | Version | Use | License |
|---|---|---|---|
| Python | 3.12.3 | Runtime | PSF |
| pycryptodome | 3.23.0 (worker pin, `requirements.txt`); 4.6.0 verified here | AES-256-CBC (OpenSSL Salted__ envelope, EVP_BytesToKey/MD5) in `EdozInjector.py` | BSD |

`hashlib` / `base64` / `json` / `re` are stdlib. The `.zoba` decoder
(`EdozInjector_archivos.py`) is pure stdlib — XXTEA is hand-rolled,
no third-party dependency. No Argon2id is used anywhere for Edoz.

## Analysis-only (not needed at runtime)

| Dependency | Use |
|---|---|
| jadx | DEX decompilation during the original analysis |
| androguard | Dex bytecode verification (XXTEA delta -1704280 in `LJ3/l;`, methods m/r) |
| openssl CLI | Independent verification of the OpenSSL Salted__ decrypt |

## Lockfile

`dependencies.lock.json` pins the versions above (worker pins
where they exist; the verified venv versions otherwise).
