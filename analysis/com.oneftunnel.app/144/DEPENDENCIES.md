# DEPENDENCIES — 1FTunnel 0.7.18

## Runtime (decoder)

| Dependency | Version | Use | License |
|---|---|---|---|
| Python | 3.12.3 | Runtime | PSF |
| pycryptodome | 4.4.0 verified | AES-256-GCM (AES.MODE_GCM) in `codec.py` only | BSD |

`1FTunnel.py` is pure stdlib (own AES-256-GCM implementation;
`hashlib` / `hmac` for HKDF-SHA256 / `base64` / `json` /
`struct` / `argparse`). `codec.py` uses stdlib + pycryptodome
(`Crypto.Cipher.AES`). No Argon2. No format keys (the 1FT1
`ROOT_KEY` and HKDF labels are static and embedded in the code,
unchanged from 0.7.1/0.7.3).

App `decoders/Python/apps/OneFTunnel/requirements.txt` pins
`pycryptodome>=3.20,<4`; the worker pin is 3.23.0. The venv used
for verification has 4.4.0 (above the `<4` pin — a pre-existing
discrepancy, also noted in the CAT 104 template); the AES-GCM
calls used are API-stable across both, but the coordinator should
run the worker suite against 3.23.0.

## Analysis-only (not needed at runtime)

| Dependency | Use |
|---|---|
| jadx | DEX decompilation during the original analysis |
| androguard / capstone / readelf | `classes.dex` + `liboneftunnel-security.so` analysis |

## Lockfile

`dependencies.lock.json` pins the versions above (app pin where
it exists; the verified venv version otherwise).
