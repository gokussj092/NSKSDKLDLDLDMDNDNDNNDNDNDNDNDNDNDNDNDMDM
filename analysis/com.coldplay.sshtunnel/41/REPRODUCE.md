# Reproduce
Static: jadx on SSH-Tunnel.apk; C1994ue (SSHT envelope + field list),
AbstractC0197Hi (SSHD wrap), C0345Nb (cloud publish/link parsing),
C0553Vb/C0579Wb (complete/cancel), GN (revoke), AbstractC1885sv
(export/import UI, "Send the passphrase separately from the file").
Test: staging-sshtunnel/test_sshtun.py (argon2-cffi + pycryptodome).
