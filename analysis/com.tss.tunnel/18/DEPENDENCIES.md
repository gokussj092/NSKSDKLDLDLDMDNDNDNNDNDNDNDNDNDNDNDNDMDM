# DEPENDENCIES — TSS TUNNEL TS 1.2090

## Runtime (decoder)

| Dependency | Version | Use | License |
|---|---|---|---|
| Python | 3.12.3 | Runtime | PSF |

`base64` / `json` / `re` / `urllib` / `argparse` / `copy` are
stdlib. No third-party libraries. No Argon2. No format keys (the
XXTEA key is static and embedded in the code).

## Analysis-only (not needed at runtime)

| Dependency | Use |
|---|---|
| jadx | DEX decompilation during the original analysis |

## Lockfile

`dependencies.lock.json` pins Python 3.12.3 (stdlib only).
