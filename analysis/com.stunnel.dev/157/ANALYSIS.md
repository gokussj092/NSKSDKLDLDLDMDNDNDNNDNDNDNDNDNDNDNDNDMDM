# MSY VPN Tunnel 11.4.7 (build 157) — analysis

Package `com.stunnel.dev`, classes `com.msyvpn.lite.*`, minSdk 32,
targetSdk 36, single dex, no native libraries, pairip license check.
Update of the existing `msy-vpn` card (11.4.1/build 151) and the
supplied `s-tunnel` card (11.1.0/build 147) — same app, same fixed
catalog endpoint, both cards kept, counts unchanged
(184 apps / 329 formats / 108 supplied).

Method (dex strings + disassembly of the transport table and the
config parse/export): plain HTTP GET, no auth; body is one
AES-128-GCM envelope (nonce 12 B, key SHA-256(app salt)[:16]).
Salt and endpoint unrotated. New in 11.4.7: transport `udpx`
(index 16, shares UDP sequential/range options) and fdns fields
`z_fi` (bool) / `z_rr` (int, default 25, 1..3600). The previous
MSY decoder dropped the live `udpx` config (18/19); the supplied
S Tunnel card was broken by the generic utf-8 bridge path on the
binary body. Both fixed here, with generic recursive scan and
`decryptionStatus`; unknown keys/future transports preserved.

File/text/cloud: no file extension or URI scheme (manifest
MAIN/LAUNCHER only, Config/Share not exported); config import/export
is clipboard JSON, synthetic verified. Community `/v1/cfg` sits
behind a device account (Bearer uid.secret); not connected.
