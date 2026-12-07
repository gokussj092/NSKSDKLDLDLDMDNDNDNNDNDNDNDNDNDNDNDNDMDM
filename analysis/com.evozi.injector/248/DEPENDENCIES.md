# DEPENDENCIES — HTTP Injector 7.0.0 beta

## Runtime (old decoder, untouched)

| Dependency | Version | Use | License |
|---|---|---|---|
| Python | 3.12.3 | Runtime | PSF |
| pycryptodome | 3.23.0 (repo pin; verification env had 4.4.0) | AES / ChaCha20-Poly1305 | BSD-2-Clause / public domain portions |
| argon2-cffi | 25.1.0 | Argon2id (old `.ehi` path) | MIT |

## Analysis-only (v2 reference, NOT needed at runtime — NOT shipped)

| Dependency | Version | Use |
|---|---|---|
| Unicorn | 2.1.4 | ARM64 emulation of `libevozi.so` (reference script only) |
| Capstone | 5.0.7 | ARM64 disassembly of `0x3DB30` / `0x378B8` (this analysis) |
| `libevozi.so` (Evozi, proprietary) | 327,088 bytes, embedded in the reference script | Native v2 crypto (NOT in the repo; redistribution needs Pedro's decision) |

## Lockfile

`dependencies.lock.json` pins Python 3.12.3 + pycryptodome 3.23.0 /
argon2-cffi 25.1.0 (runtime, old decoder) and Unicorn 2.1.4 +
Capstone 5.0.7 (analysis-only).

## Runtime (v2 route, this delivery)

| Dependency | Version | Use | License |
|---|---|---|---|
| Python stdlib only | 3.12.3 | `decoders/Python/httpinjector_v2.py` (outer 0x3DB30 + shell 0x378B8) | PSF |

The v2 route adds NO new runtime dependency: no Unicorn, no
`libevozi.so`, no argon2, no pycryptodome for the v2 path. The old
decoder keeps its pycryptodome/argon2-cffi pins for v1–v6.
