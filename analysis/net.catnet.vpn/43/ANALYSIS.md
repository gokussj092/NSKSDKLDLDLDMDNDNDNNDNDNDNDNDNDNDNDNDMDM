# CATNET VPN 1.3.9 / code 43 — análisis

Actualización de tarjeta existente `catnet-vpn` (1.2.7/29), no app nueva.
Flutter (libapp.so) + núcleo Kotlin `net.xj.vpn`; splits base/arm64/es/xhdpi.
Manifiesto sin deep-link (solo MAIN/LAUNCHER), PairIP
(`com.pairip.application.Application`).

ApiClient: BASE_URL `https://host.pussyvpn.com/xjvpn/`, payloads
`https://xjdev.net/xjvpn/`, APP_KEY `pussy_vpn`, cabeceras estáticas
X-XJ-*/X-App-* + versión 43 + installation UUID. Play Integrity de sesión
diaria: `X-XJ-Integrity-Token/Session/Challenge`, `X-XJ-Request-Hash`,
`play_integrity_daily_session_v1`. Endpoints: app-update, servers,
payloads, xray_payloads, v2ray-configs, accounts, accounts/search,
xray/heartbeat.

ServerDto 43: 41 campos (nuevos gcp_ss_path, ss_method, xray_kind, ss_uri,
shadowsocks_uri, v2ray_ss_uri_2, icmp_host/key/tun_ip/client_cidr; sin
country/country_code). El decoder de catálogo conserva el JSON plano
completo sin whitelist, así que los campos nuevos pasan tal cual.

XjConfigCodec/GcpHostUpdateCodec idénticos a XJ VPN 1.9.7 (formatos
xj-config-v1/xj-link-v1/xj-local-v1/xj-runtime-v1, xjgcp://; PBKDF2
120000 + AES-256-GCM; mismas passphrases fijas de enlace). Sin
OfflineUpdateCodec: no hay xjdev:// ni xjvpn:// en esta build.
