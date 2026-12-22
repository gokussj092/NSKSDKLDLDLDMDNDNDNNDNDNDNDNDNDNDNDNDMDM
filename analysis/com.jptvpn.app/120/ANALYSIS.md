# Jeph-BF VPN 1.2.0/code 120 (com.jptvpn.app)

WebView app: UI/logic in `assets/index.html` (270 KB), native Xray +
hev-socks5 + DNSTT (SlowDNS). minSdk 24, targetSdk 34, debuggable.
APK 57 MB, SHA-256 3550d2bad3829f2b3afb4788f37cb38e45dfca8e344411806ebcc7af6f14bf76.

## Routes
- File `.jpt`: YES complete. Content is the `jpt://` link itself
  (manifest intent-filter `.*\.jpt`, mime application/x-jpt).
- Text `jpt://`: YES complete, same payload. Also imports standard
  vmess/vless/trojan/ss (already registered).
- Cloud: NO. No download link/account; access via WhatsApp code or .jpt.
- Live catalog: NO endpoint (only ping fetch, IP/speed checks, Telegram/
  WhatsApp links). Bundled catalog: SERVEUR 1/2 VLESS ws+tls :443,
  XOR-encrypted ENC/ENC_S2 in JS, key SE[i]^0x5A (24 B, also HMAC key for
  offline activation codes JPT-XXX-XXX v1-v4 + weekly gift 2h/2GB).
  Decoded complete: 2 servers, 30 leaves, 0 sealed.

## Format
`jpt://` + Base64(UTF-8 JSON) + `#name`; JSON v1
`{v:1,s:{name,type,raw|ssh:{ns,dns,key,host,pssh,pdns,user,pass}},exp,hw,hide,pw,msg,cmsg}`
or direct SSH object `{ns,...}`. No encryption: exp/hw/hide client checks,
pw = H(password) hash only. Decoder expands inner link in `s.decoded`,
supports multi-line, verifies password only if supplied.
