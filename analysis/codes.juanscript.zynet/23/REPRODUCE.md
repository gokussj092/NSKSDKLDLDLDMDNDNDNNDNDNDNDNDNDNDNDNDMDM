# Reproduce

1. Unzip the .apks; parse AndroidManifest.xml (package/version).
2. jadx --single-class for p91, kn0, ax0, rm, ip, t50, xy0
   (full jadx OOMs; -j 1, JAVA_OPTS=-Xmx1536m).
3. `python3 Zynet_VPN.py --self-test` -> 8/8.
4. Anonymous catalog GET (app headers, no integrity session) ->
   HTTP 403 device_identity_required.
