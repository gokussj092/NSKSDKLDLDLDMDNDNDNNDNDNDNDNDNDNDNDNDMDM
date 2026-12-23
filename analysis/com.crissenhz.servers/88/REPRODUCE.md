# Reproduce — CrissenHz Servers 8.8/code 88

Broker downloads the live catalog (see decoder README/manifest for the
exact transport) and the offline worker runs the decoder entrypoint.
The field layer is static and offline: no env secrets, no tokens, no
device data. Synthetic vectors: tests/test_cat168_crissenhz.py.
