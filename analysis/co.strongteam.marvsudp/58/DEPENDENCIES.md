# Dependencies

Python >=3.10 standard library for the outer envelope (pure-Python
Argon2id + AES-256-GCM in Marvs_UDP.py / Marvs_UDP_archivos.py;
codec.py uses the fast path directly). Field-envelope decoding
requires argon2-cffi + PyCryptodome (already pinned in the broker
worker). No new runtime dependency.
