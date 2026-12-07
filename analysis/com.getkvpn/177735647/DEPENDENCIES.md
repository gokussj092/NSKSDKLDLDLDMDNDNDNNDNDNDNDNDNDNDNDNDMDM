# DEPENDENCIES — GTK VPN 1.0.1708

## Runtime (decoder)

| Dependency | Version | Use | License |
|---|---|---|---|
| Python | 3.12.3 | Runtime | PSF |
| PyCryptodome | 4.4.0 | GTKX path (ECDH + HKDF + AES-256-GCM) | BSD-2-Clause / Apache-2.0 |

`base64` / `json` / `hashlib` / `hmac` / `urllib` / `argparse` are
stdlib. The plain-list catalog path (`decode()`) needs no crypto
beyond stdlib; PyCryptodome is required only for the GTKX handshake
path. No format keys (the XOR key `GTKPRO2026` is static and
embedded in the code).

## Analysis-only (not needed at runtime)

| Dependency | Use |
|---|---|
| jadx | DEX decompilation during the original analysis |

## Lockfile

`dependencies.lock.json` pins Python 3.12.3 + PyCryptodome 4.4.0.
