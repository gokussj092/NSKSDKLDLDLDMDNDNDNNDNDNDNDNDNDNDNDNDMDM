# Dependencies

Python >= 3.10, standard library only. AES/XXTEA/GHASH are
implemented in `asltunnel.py`; no PyCryptodome (the pre-2026-12-18
decoder required it), no `cryptography`, no network access needed
for file decoding. The catalog CLI fetches with `urllib` only when
explicitly invoked; the broker performs the live fetch itself.
