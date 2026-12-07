# LONGX2 VPN 4.1 — `.fj` files + `longx2://` (no live catalog)

- **App:** LONGX2 VPN, package `com.long2x.vpn`, versionCode 25,
  versionName `4.1`. Scripts supplied by the owner (canonical copies
  of `fuji_envelope_0_42ah.py`, `file_decoder_2_9ln1.py`,
  `catalog_1_7tfi.py`).
- **Envelope ("Fuji"):** one family, three descriptors, identical
  construction: KDF = SHA-256(secret ∥ keyInfo ∥ salt), iterated
  `iters` times; MAC = SHA-256(key ∥ tagInfo ∥ salt ∥ ciphertext)
  [:tagLen], verified BEFORE decryption; keystream = SHA-256(key ∥
  ksInfo ∥ [salt] ∥ counter) per 32-byte block; envelope = magic(4)
  ∥ version(1) ∥ flags(1) ∥ salt ∥ tag ∥ ct; flags bit0 = raw-zlib
  DEFLATE plaintext.
  - `FJC1` — clipboard / `longx2://` text share (salt 12, tag 12,
    iters 16000). **VERIFIED_REAL** 2026-12-06: a real link supplied
    by the owner decodes, MAC verifies (SSH profile `APPLE-GREEN`,
    host 162.159.140.159:80).
  - `FJF1` — `.fj` file share (salt 24, tag 32, iters 24000).
    **VERIFIED_REAL** 2026-12-06: 3 real `.fj` files from the public
    catalog repo history (trojan/vmess/wireguard SG) decode, MACs
    verify. The other 5 files in that tree were not tested; same
    envelope, same decoder.
  - `FUJI` — app / catalog ("FUJI CONFIG") share (salt 16, tag 16,
    iters 10000). OBSERVED_FROM_CODE only — no real sample.
- **Live catalog — DEAD, not registered:** the public repo
  `hahacrunchyrollls/fujivpn` has been empty since 2026-09-04
  (series of `Delete ...fj` commits; jsDelivr confirms 0 files on
  main). `catalog.py` documents the observed endpoints (raw /
  jsDelivr / contents / trees, branches main/master, `User-Agent:
  LONG2X-VPN-Android`, no auth) and decodes a FUJI-enveloped catalog
  blob supplied OUT OF BAND, without ever fetching. No broker entry,
  no bridge entry, no catalog card.
- **Security note:** the embedded `secret` strings are STATIC,
  compiled-in keys. The MAC provides integrity / tamper-evidence of
  the share only. It is NOT connection authentication and NOT a
  per-user or per-device secret; anyone with the app can forge a valid
  envelope. See the HMAC audit in the dossier.
- **Icon: MISSING.** No PNG was delivered with the scripts, and no
  usable icon was found on Google Play for `com.long2x.vpn` (search
  2026-12-06: no Play listing surfaced). No icon is shipped; the
  provider has no catalog card, so no server icon is required. Do not
  invent one.
- **Relation to Fuji VPN (`com.fujivpn.hahaha`):** same family /
  backend — same catalog repo, same `natsukawa.fujivpn.site` domain,
  same Fuji format. Fuji VPN work was blocked 2026-11-17 for lack of
  the 8.6 APK; it can resume with these same decoders once the APK
  arrives (only the constants need confirming).
- **Decoders:** `fuji_envelope.py` (envelope core; stdlib only),
  `file_decoder.py` (`.fj` + `longx2://` worker adapter: `decode()`,
  `run(data) -> str`, `decode_text()`), `catalog.py` (offline
  endpoint docs + out-of-band FUJI decode).
- **Dossier:** `analysis/com.long2x.vpn/25/`.
