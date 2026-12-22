# MavenX Shield 2.0.17 (code 47) — com.mavenx.eaxeg

State: VERIFIED live catalog, complete, 0 sealed. Staging CAT 167,
not pushed, not deployed.

- Supplied as .apks (base + arm64/es/xhdpi splits). Not a repeat:
  no mavenx entry in the CAT 166 head (279b2842) tree/inventory.
- Live catalog (util/ConfigUpdate): fixed GET to the public KDE
  invent snippet `/-/snippets/3542/raw/master/shield`, no auth,
  no custom headers. Body is Base64(AES-256-CBC/PKCS7, key
  SHA-256("border004869AND"), IV zero) of JSON
  {Version, IsTimer, ReleaseNotes, Servers[]}
  (util/ConfigUtil + util/AESCrypt).
- Per-server encrypted fields ServerHost, Username, Password,
  Payload, SNI, ProxyIP, ChaveKey, NameServer, DNS use the same
  AES-256-CBC/PKCS7/IV-zero with key SHA-256(8 spaces)
  (AESCrypt.f26567; util/ServerActivity, adapter/ServerDialog).
  Name/FLAG/Info/TunnelType/ServerPort/ProxyPort are plain.
- TunnelType: 0 proxy+payload (ServerHost is the proxy),
  1 proxy+payload (ProxyIP/ProxyPort; ServerHost present but
  unused by the app, still decrypted), 2 SSL/SNI,
  3 SSL/SNI+payload, 4 DNS (ChaveKey/NameServer/DNS), 5 UDP,
  6 V2Ray (plain Json field; no example live or embedded).
- File: MainActivity requestCode 550 imports a file and writes it
  verbatim to filesDir/Config.json; the app registers no own
  extension/scheme, so no suffix is claimed. The imported content
  is the same encrypted catalog; decode() opens it complete.
  No real imported-file sample was supplied.
- Text: no own scheme. Cloud: no code download; the live catalog
  above is the connected route. No token/env secret exists.
- Icon: manifest mipmap entry 7 = zoeas_round (xxxhdpi webp
  converted to 192px PNG), verified via resources.arsc mapping.
