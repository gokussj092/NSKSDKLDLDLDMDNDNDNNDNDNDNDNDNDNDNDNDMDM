# REPRODUCE

Run `GTK_VPN.py --live --kx --summary` (Gist base or `--url https://gtkpro.xyz:9443`): expect 70 servers, 53 free. Plain GET without GTKX headers returns the outdated stub. `GTK_VPN_archivos.py --self-test` covers .gtk v0/v1/v2/v4 synthetic round-trips. Live bodies are not committed.
