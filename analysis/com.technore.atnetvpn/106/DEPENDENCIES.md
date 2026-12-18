# Dependencias

Python 3.10+ solo biblioteca estándar en los scripts (Argon2id y
AES-256-GCM puros). El worker usa argon2-cffi (ya fijado en la
imagen) para la misma primitiva y descifra campos internos en
paralelo (workers=4, precedente Shield/Tx).
