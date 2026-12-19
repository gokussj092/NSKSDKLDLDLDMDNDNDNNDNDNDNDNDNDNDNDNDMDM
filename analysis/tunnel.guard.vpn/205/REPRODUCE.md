# Reproduce
GET https://raw.githubusercontent.com/guruzgh-ed/edd/refs/heads/main/tg.js
(plain, no custom headers), strip CR/LF, decode with
decoders/Python/apps/TunelGuard_VPN/server_catalog_decoder.py run(bytes).
Expect STGCM3 envelope, Servers/Tweaks lists, no url_updater/ad IDs in result.
