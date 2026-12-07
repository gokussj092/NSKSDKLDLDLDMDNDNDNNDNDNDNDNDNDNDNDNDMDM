# DEPENDENCIES — LONGX2 VPN 4.1

## Runtime (decoder)

| Dependency | Version | Use | License |
|---|---|---|---|
| Python | 3.12.3 | Runtime | PSF |

`base64` / `json` / `hashlib` / `zlib` / `argparse` are stdlib. No
third-party libraries. No format keys beyond the static compiled-in
secrets (embedded in the code).

## Analysis-only (not needed at runtime)

None (the scripts were supplied by the owner; no DEX work was
needed for this dossier).

## Lockfile

`dependencies.lock.json` pins Python 3.12.3 (stdlib only).
