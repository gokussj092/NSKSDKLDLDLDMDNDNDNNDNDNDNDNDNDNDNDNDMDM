# Reproduce — TECHPLUG VPN 1.0.3 (code 4)

Static analysis only; no credentials are needed or reproduced here.

1. Inspect the APK manifest (package, version, permissions,
   components, `debuggable`, `allowBackup`, `usesCleartextTraffic`)
   with androguard's `APK`/`AXMLPrinter` or `aapt2 dump xmltree`.
2. Decompile the app dex with jadx and read
   `za/co/topprivateplug/`: `Api.java` (account endpoints, HTTPS
   enforcement, challenge/sign flow), `DeviceKey.java` (EC P-256 in
   Android Keystore), `Vault.java` (AES-GCM storage, fixed HTTPS
   origin), `TunnelConfig.java`/`TunnelService.java` (Xray config,
   routes, DNS, heartbeat, sharing proxy), `UpdatePolicy.java` /
   `UpdateController.java` (update host pinning, SHA-256 and signature
   checks), `PurchaseRequest.java` (WhatsApp purchase/support links),
   `TunnelProbe.java` (generate_204 probes).
3. Confirm the absence of tracker/ads SDKs by scanning dex imports and
   strings for known analytics/ads packages and URLs; the only remote
   hosts in app code are the account origin, the two generate_204
   probes, `fast.com` and `wa.me`.
4. Extract `res/drawable/ic_launcher.xml` (binary XML) to recover the
   vector paths used for the 512×512 icon render.
5. Decoder test: build a synthetic `spdecode-techplug-v1` bundle
   (account + one xray profile + one connect with a vless outbound,
   plus lease/token/code keys that must be stripped) and call
   `decode_bundle`/`decode_catalog` from
   `decoders/Python/apps/TechPlug_VPN/techplug_vpn.py`; malformed
   bundles (wrong kind, empty/mismatched profiles/connects, unknown
   keys, config without a tunnel outbound) must raise `DecodeError`.
   See `tests/README.md`.

The live catalog check (activation with an operator code against the
account service) is intentionally not reproducible from this folder:
the code lives only in protected server env and is never committed.
