# Dependencies

Catalog decoder: Python >= 3.10, standard library only, plus the shared
unchanged XXTEA primitive `decoders/Python/ec.py`.
File decoder: Python >= 3.10, pycryptodome (AES-GCM) per requirements.txt.
No network in `run(data)`; download lives in the broker/CLI only.
