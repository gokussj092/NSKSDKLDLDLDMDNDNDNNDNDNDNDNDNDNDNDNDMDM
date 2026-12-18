# Dependencies

Python >=3.10 standard library for the outer envelope (pure-Python
Argon2id + AES-256-GCM in the decoders). Field-envelope decoding
requires argon2-cffi + PyCryptodome (fast path, already pinned in
the broker worker). Icon composition used Pillow locally; not a
runtime dependency.
