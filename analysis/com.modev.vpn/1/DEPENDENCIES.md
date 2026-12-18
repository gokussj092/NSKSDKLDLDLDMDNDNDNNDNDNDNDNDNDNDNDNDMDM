# Dependencies

Python >= 3.10 and PyCryptodome (`requirements.txt` in the decoder dir,
pinned `pycryptodome==3.23.0`). No APK, native library or Android at
runtime; `run()` never downloads, only the explicit CLI paths fetch the
two fixed catalog sources.
