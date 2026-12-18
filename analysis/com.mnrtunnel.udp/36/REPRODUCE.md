# Reproducir — MNR TUNNEL PRO 3.2

Sin ejecutar el APK; análisis estático del DEX + GET público.

1. Extraer el APKS; `base.apk` contiene `classes.dex`,
   `assets/mtkConfig.zip` (→ `mtk.hs`) y el manifest binario
   (paquete `com.mnrtunnel.udp`, 3.2/code 36).
2. En el DEX: `FileUtils.e/NethWs3Dev/b/d`,
   `Ve.n/p/q` (XXTEA delta 772515655, clave `4669`, rondas
   `6 + 52 // n`), `OpenVPNClient.onResume` (URL viva fija),
   `OpenVPNClientBase.extractZipConfig` (`mtkConfig.zip`).
3. Decoder (stdlib puro):
   - `python MNR_TUNNEL_PRO.py --self-test` (seed 50.57, 48/48)
   - `python MNR_TUNNEL_PRO.py --file mtk.hs`
   - `python MNR_TUNNEL_PRO.py --url` (vivo 62.00, 317/317)
   - `python MNR_TUNNEL_PRO_archivos.py --self-test`
4. Tests: `python -m unittest tests.test_mnr_tunnel_pro`
   sobre el árbol remoto CAT 143 + overlay + shared.
