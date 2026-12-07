# DEPENDENCIES — FNF VPN Pro v2.0

## Runtime (decoder)

| Dependency | Version | Use | License |
|---|---|---|---|
| Python | 3.12.3 | Runtime | PSF |
| pycryptodome | 3.23.0 (worker pin, `requirements.txt`); 4.6.0 verified here | AES-256-GCM/CBC/XTS + ChaCha20/ChaCha20-Poly1305 (NoobCrypt modes 0/1/3/4/5) in `FNFVPNPro.py` and `FNFVPNPro_archivos.py` | BSD |

`hashlib` / `base64` / `json` / `urllib` / `argparse` are stdlib.
The text-link decoder (`FNFVPNPro_texto.py`) is pure stdlib — no
third-party dependency. No Argon2id is used anywhere for FNF.

## Analysis-only (not needed at runtime)

| Dependency | Use |
|---|---|
| jadx 1.5.3 | DEX decompilation during the original analysis |
| androguard (version UNKNOWN — not recorded by the batch analyst) | Manifest + dex inspection |
| Unicorn engine (version UNKNOWN — not recorded by the batch analyst) | Native oracle: `emu_noob.py` emulating libovpn3.so NoobCrypt (batch-33 `dexwork/`) |

## Lockfile

`dependencies.lock.json` pins the versions above (worker pins
where they exist; the verified venv versions otherwise).
