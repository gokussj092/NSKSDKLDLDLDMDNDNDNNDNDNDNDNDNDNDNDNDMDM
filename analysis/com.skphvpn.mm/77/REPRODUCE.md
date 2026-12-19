# REPRODUCE — PPH GOOD VPN 1.7.4 / 77

1. Descomprimir el `.apks` (base + arm64_v8a + xhdpi) y verificar
   SHA-256 de `MANIFEST.json`. Manifiesto: `com.skphvpn.mm`, 1.7.4/77.
2. jadx sobre `base.apk`; clases clave `utils/c_01` (decryptMain/
   decrypt, Parser), `utils/c_00` (AES), `utils/XxTea` (DELTA
   `0x2E0BA747`), `activities/OpenVPNClient` (LoadDefaultConfig,
   mUpdate/checkUpdate), `utils/AppSecurityCheck`, PairIP en manifiesto.
   StringFog = XOR de los dos Base64. Alternativa sin jadx: parser dex
   de const-strings por clase (staging `analysis-work/`).
3. Asset: `unzip -p base.apk assets/pphdev.json` → abrir con
   `PPH_GOOD_VPN.py --file pphdev.json` (Version 1.0, 3/3).
4. Vivo: `PPH_GOOD_VPN.py --url` (GET fijo del script, sin cabeceras)
   → Version 7.6, 39/18, 0 sellados. Repetir y comparar SHA-256.
5. Tests sin red: `python3 -m unittest tests.test_pph_good_vpn -v`,
   `PPH_GOOD_VPN.py --self-test`, `PPH_GOOD_VPN_archivos.py --self-test`.
