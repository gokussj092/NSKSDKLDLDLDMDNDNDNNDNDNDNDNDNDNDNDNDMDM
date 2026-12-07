# DEPENDENCIES — CreebTunnel 2.6

## Runtime (decoder)

| Dependency | Version | Use | License |
|---|---|---|---|
| Python | 3.12.3 | Runtime | PSF |

`base64` / `json` / `hashlib` / `argparse` are stdlib. AES-256-CBC
is implemented in pure Python inside the decoder (verified against
PyCryptodome). No third-party libraries at runtime. No format keys
(the keys `"shan"` / `"mtk"` / `"tknetwork1987"` are static and
embedded in the code).

## Analysis-only (not needed at runtime)

| Dependency | Use |
|---|---|
| jadx | DEX decompilation during the original analysis |
| PyCryptodome 4.4.0 | Test fixtures (Z5 encrypt) + cross-check of the pure-Python AES |

## Lockfile

`dependencies.lock.json` pins Python 3.12.3 (stdlib only at runtime).
