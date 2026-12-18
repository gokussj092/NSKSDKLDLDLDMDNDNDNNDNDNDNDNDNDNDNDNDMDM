# Results — 2026-12-18

- Live catalog VERIFIED_REAL: HTTP 200, 83,752 B body, Version 2.8,
  3 servers, 63 networks (identical version/counts to CAT 100).
  Field counts over every string (no whitelist): 1,140 strings =
  348 envelope strings, 348 decrypted, 0 sealed, 650 literal,
  142 empty; 323 non-string leaves. 53/63 networks carry 6 encrypted
  fields each (318), 3 servers carry 10 each (30); 10 networks are
  plaintext inside the outer envelope. TunnelTypes: SSL Direct 42,
  Http/Ws Proxy 11, UDP Hysteria 7, SSL+Payload+WS 3.
  Decrypted SlowDNSKey is 64-char base64 plaintext, not sealed.
- Bundled `assets/configfile.json` VERIFIED_REAL: outer envelope I,
  Version 1.01, 1 server, 66 networks, 22/22 field envelopes open,
  0 sealed (1,091 strings: 22 decrypted, 823 literal, 246 empty).
- File `.irfan`: VERIFIED_SYNTHETIC. Fix staged: recursive inner-field
  decryption (password I) after the outer envelope (password II);
  previous decoder left inner fields encrypted. Real exported sample
  still missing.
- Text: generic v2rayNG schemes only; vmess/vless/trojan already
  registered generically in SP-DECODE; no app-specific prefix.
- Icon: original 512x512 drawable staged at 192x192 (circular,
  transparent); differs from current repo icon (white background).
- Tests: 4/4 synthetic tests pass; decoder --self-test passes.
- No push, no CAT bump, no deploy. If the .irfan inner-field fix is
  integrated later it needs its own authorization + CAT bump.
