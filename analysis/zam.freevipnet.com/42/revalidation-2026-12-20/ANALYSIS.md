# Zam VIP NET 42.0/code 42 — CAT 164 revalidation (2026-12-20)

Repeat of the already-integrated build (package `zam.freevipnet.com`,
supplied `zam-vip-net` CONNECTED). Received `.apks` splits: base
(3 dex) + `split_config.arm64_v8a` (10 native libs incl.
`libovpn3.so`) + `split_config.es` + `split_config.xhdpi`; icon
512x512 byte-identical to the registered one. No count change
(212/348/135/151, `CATALOG_VERSION` stays 164), not deployed.

Routes: file `.zvn` registered (`.js`/`.rj` generic, not guessed by
extension), text `zamvipnet://` registered, no cloud reference route,
live catalog CONNECTED. No Play Integrity/AppCheck/PairIP evidence in
the APK or the catalog route; no phone catalog ZIP needed. No tokens.

Decoder change: exact sealed stats (`decode_catalog` /
`decode_text_with_stats`) wired into `supplied_bridge` so a field that
stops opening becomes an honest partial instead of a silent null,
plus a generic second scan and optional PyCryptodome AES (stdlib
fallback) so the ~849k-character live envelope fits the worker budget.
