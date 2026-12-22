# Tools — TECHPLUG VPN 1.0.3 analysis

- **jadx** — decompiled the app dex to
  `za/co/topprivateplug/*.java` for the static review.
- **androguard** (`APK`, `AXMLPrinter`) — parsed the binary
  `AndroidManifest.xml` (permissions, components, flags) and the
  binary `res/drawable/ic_launcher.xml` vector (paths, viewport,
  original colors).
- **strings / grep** over the dex files — remote-host and
  tracker-SDK sweep.
- **Python 3 + Pillow** (authoring only) — rendered the ic_launcher
  vector paths at 512×512 (4× supersampling, black background, gold
  `#F3CE75` shield+plug) to `TechPlug_VPN.png` /
  `techplug-vpn.png`; both files are byte-identical.
- **Python 3 stdlib** — ran the synthetic decoder tests described in
  `../tests/README.md`.

No tool output containing account credentials is committed; the live
probe result stays outside the repo and only counts were recorded.
