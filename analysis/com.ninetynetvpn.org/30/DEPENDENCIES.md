# Dependencies

Python >= 3.10, standard library only. AES/XXTEA/GHASH are
implemented in the decoder modules; no PyCryptodome, no
`cryptography`, no network access needed for file decoding. The
catalog CLI `--url` uses `urllib` only when explicitly invoked; the
supplied bridge performs the live fetch itself.
