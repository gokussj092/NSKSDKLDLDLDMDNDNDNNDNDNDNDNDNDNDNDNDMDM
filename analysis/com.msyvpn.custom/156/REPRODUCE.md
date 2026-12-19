# Reproducir

1. Extraer el APKS; manifest binario: `com.msyvpn.custom` 11.4.6/156.
2. `python3 msyvpn.py --self-test` (sintético, sin red).
3. `python3 msyvpn.py --download` — vivo v97, 2/19, 0 sellados
   (la URL vive en el script, no en este expediente ni en el JSON).
4. `python3 msyvpn.py --decrypt servers.bin` con el asset extraído:
   v70, 1/21.
5. `python3 -m unittest tests.test_msy_vpn_custom -v`
