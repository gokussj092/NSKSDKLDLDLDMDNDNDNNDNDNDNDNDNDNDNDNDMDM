# DEPENDENCIES — Amber V2Ray 1.8.0-autoupdate

## Runtime (decoder)

| Dependency | Version | Use | License |
|---|---|---|---|
| Python | 3.12.3 | Runtime | PSF |
| pycryptodome | 3.23.0 (repo pin in `requirements.txt`; verification env had 4.4.0) | AES-256-GCM | BSD-2-Clause / public domain portions |

`base64` / `json` / `hashlib` / `argparse` are stdlib. Fallback to
`cryptography` AESGCM if pycryptodome is unavailable (same API as
`decoders/Python/HTTPINJECTOR.py`). No network at runtime. No format
keys beyond the static compiled-in app secret (in the decoder code;
see ANALYSIS §1).

## Analysis-only (not needed at runtime)

| Dependency | Version | Use |
|---|---|---|
| jadx | 1.5.3 | APK decompilation (class `NI` / `C0994mG` / `TJ.java`) |
| aapt2 (Android SDK build-tools 37.0.0) | 37.0.0 | badging + icon resource mapping |
| Unicorn | — | NOT used for Amber (pure Python) |

## Lockfile

`dependencies.lock.json` pins Python 3.12.3 + pycryptodome 3.23.0
(repo pin) / 4.4.0 (verification env).
