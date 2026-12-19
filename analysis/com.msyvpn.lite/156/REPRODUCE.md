# REPRODUCE — MSY VPN LITE 11.4.6 (156)

1. Extraer el APKS; verificar paquete/versión en el manifest
   binario (`com.msyvpn.lite`, 11.4.6, código 156) y que solo
   declara MAIN/LAUNCHER (sin esquema de archivo/texto).
2. `python3 decoders/Python/apps/MSY_VPN/msyvpn.py --decrypt
   servers.bin` con el asset `res/raw/servers.bin` del base.apk:
   catálogo v70, 1/21.
3. `python3 decoders/Python/apps/MSY_VPN/msyvpn.py --download`:
   GET plano al endpoint del broker, catálogo vivo v97, 2/19
   (la versión viva puede avanzar; el método es el mismo).
4. `python3 -m unittest tests.test_msy_vpn -v` y
   `msyvpn.py --self-test` (requiere pycryptodome).
