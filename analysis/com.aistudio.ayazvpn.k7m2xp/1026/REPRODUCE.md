# Reproduce

1. Unzip the APK; app code is classes3-6.dex, container in classes5.dex
   (`com.example.data.AyazCryptoContainer`), export dialog in
   classes4.dex (`ExportLockDialogKt`).
2. Parse the sample: magic `AYAZ_CFG_V1\0`, version, flags,
   expiry i64 BE, headerLen i32 BE, header JSON, IV, ciphertext.
3. Key = PBKDF2-HMAC-SHA256(
   "AYAZ-BAGRANI-PRIVATE-VPN-AES256-GCM-V1-PK::",
   Base64(salt from header), 65536, 32);
   AES-256-GCM decrypt with AAD = exact header JSON bytes.
4. Payload is the profile JSON (35 fields). Synthetic round-trip and
   tamper cases: `tests/test_cat164_ayaz.py`.
