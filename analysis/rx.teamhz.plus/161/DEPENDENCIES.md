# DEPENDENCIES — TeamHz Plus 16.1

## Runtime (decoder)

| Dependency | Version | Use | License |
|---|---|---|---|
| Python | 3.12.3 | Runtime | PSF |
| PyCryptodome | 4.4.0 | AES-256-CBC (catalog container) + ChaCha20-Poly1305 (hexsecure) | BSD-2-Clause / Apache-2.0 |

`base64` / `json` / `hashlib` / `argparse` are stdlib. No format
keys beyond the static passphrase `"#HzPRO@WWMTP+apps!!"` and the
static 32-byte hexsecure key blob (both embedded in the code).

## Analysis-only (not needed at runtime)

| Dependency | Use |
|---|---|
| jadx | DEX decompilation during the original analysis |

## Lockfile

`dependencies.lock.json` pins Python 3.12.3 + PyCryptodome 4.4.0.
