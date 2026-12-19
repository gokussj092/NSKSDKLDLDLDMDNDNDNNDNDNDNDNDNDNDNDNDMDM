# REPRODUCE

`UT_Loop_Lite_VPN.py --self-test` (AES-256 FIPS-197 vector, OTA GCM round-trip/tamper with the real key, clean, RSA key parse + forged-signature rejection) and decoder against a live OTA envelope fetched with the operator env key: Version 77.5, 4/1,031, 0 sealed. Envelope not committed.
