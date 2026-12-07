# GTK VPN 1.0.1708 — live catalog, plain JSON

- **App:** GTK VPN, package `com.getkvpn`, versionCode 177735647,
  versionName `1.0.1708`. XAPK `GTK_VPN_1.0.1708_APKPure.xapk`
  (47,086,346 B, SHA-256
  `110ec15a623e2bc7f3cbd3d76f77cec20ceebeb5cd9a8d95b327c4822d69691d`).
  Suggested by Chinito Sipak. Multi-protocol VPN for Latin America
  on Go cores (sing-box, Xray, Hysteria, SlowDNS, UDP, tun2socks).
- **Catalog (live, verified):**
  `GET https://gtkpro.xyz/api/servers` (header `X-App-Version:
  1.0.1708`) → `{"ok": true, "count": 80, "servers": [...]}`. **80
  servers: 50 free, 30 premium.** No account, no registration, no
  token. Two separate fetches byte-identical. No version field in the
  API; the fetch date (2026-12-03) is the version marker.
- **Fields:** all in clear text. Payloads are legible HTTP templates
  (`[crlf]`, `[rotate=...]`, `[host]`, `[random=...]`); the 18
  `v2rayUuid` values parse as Xray JSON; user/pass are shared
  credentials in clear text; `slowdnsKey` is one shared 64-hex key.
  `GET /api/servers/{id}/connect` is Play-Integrity gated (live 403
  `integrity_required`) and is NOT needed: the plain list already
  carries every field.
- **Base URL:** the Gist config's `apiUrl` is Base64 + XOR with the
  literal key `GTKPRO2026` → `https://gtkpro.xyz`. The broker uses
  the fixed resolved URL, never the Gist.
- **GTKX path (not used by the broker):** with `X-Kx-Pub` /
  `X-Kx-Nonce` (ephemeral EC P-256) + `X-Lazy-Creds: 1`, the server
  answers a `GTKX` envelope (ECDH + HKDF-SHA256 `GTK/servers/v2` +
  AES-256-GCM). Verified live: it returns only the lazy list (id,
  name, description, category, proto, host, port, minPlan, sponsor,
  order) — no credentials, no payloads. `GTK_VPN.py --kx` reproduces it.
- **Files:** none — the app imports standard plain `.ovpn` files
  (paste; `remote` line + CA cert required) and exports nothing.
- **Text:** none — no URI scheme, no App Link, no `ACTION_VIEW`.
- **Decoders:** `GTK_VPN.py` (catalog decoder: Gist → base →
  `/api/servers`, plain and `--kx`; PyCryptodome) holds the verified
  algorithms; `server_catalog_decoder.py` is the bridge adapter
  (`run(data) -> str`, no network I/O; validates with `decode()`).
- **Dossier:** `analysis/com.getkvpn/177735647/`.
