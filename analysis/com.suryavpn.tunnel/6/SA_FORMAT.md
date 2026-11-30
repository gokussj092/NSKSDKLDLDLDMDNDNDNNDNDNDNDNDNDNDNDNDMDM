# SA_FORMAT — Surya Tunnel 1.6 `.sa` files (`com.suryavpn.tunnel`, code 6)

Date: 2026-11-30. Delivery: CAT 106 (file-suffix registration only;
no new crypto, no new decoder, no catalog).

## Verdict

**`.sa` is byte-identical in format to `.st` V3.** The existing
Surya decoder (`decoders/Python/apps/Surya_Tunnel/file_decoder.py`)
opens the real `.sa` sample unmodified. Status: **VERIFIED_REAL**
(format + decode).

## 1. Real sample (kept out of the repo)

- File as received: `sample.sa` (original export filename not recorded)
- Size: 3,817 bytes
- SHA-256: `8b65a5d8b404cd631a2dfcfa5533d559bea0cbff52a02e153f2af13cb93345bd`
- First bytes: `SPN1 0x03` (magic `SPN1`, version byte 3)
- Layout: `SPN1` + version `0x03` + 16-byte salt + 12-byte nonce +
  AES-256-GCM ciphertext; key = PBKDF2-HmacSHA256(config label, salt,
  150,000 iterations, 32 B) — the same V3 construction documented for
  `.st` in ANALYSIS.md §1. No password was needed for this sample
  (no `SPW1` header); the SPW1 password-protected variant of the same
  family is covered by the engine password flow (see §3).
- No credentials, hosts, IPs or user content from the sample are
  stored in this dossier.

## 2. Decoded-field summary (sanitized — field names and counts only)

Decoded with the existing decoder, exit 0, output identical to the
batch verification result:

- Document: `format` = `suryavpn-config`, `version` = 1
- Profiles: **1**
- Profile: `lockMode` = `LOCK_ALL`, `modeIndex` = 0 (SSH),
  `slowDnsEnabled` = true, `useWebSocket` = true, `port` = 22,
  `tlsEnabled` = false
- Profile field inventory (names only, no values): `accountName`,
  `customHeaders`, `dns1`, `dns2`, `enhancedEnabled`, `host`,
  `ignoreCertErrors`, `lockMode`, `modeIndex`, `password`, `payload`,
  `payloadEnabled`, `port`, `proxyEnabled`, `proxyHost`, `proxyPort`,
  `proxyRawMode`, `slowDnsEnabled`, `slowDnsNs`, `slowDnsPubKey`,
  `slowDnsResolver`, `slowDnsType`, `sni`, `tlsEnabled`, `tlsVersion`,
  `useWebSocket`, `username`, `wsPath`, `xrayLink`

## 3. Registration (CAT 106)

- Cloud worker C8: `"sa"` →
  `decoders/Python/apps/Surya_Tunnel/file_decoder.py`
  ("Surya Tunnel 1.6") in `cloud/workers/python/engine.py`.
  No C0 collision (`.sa` has no C0 route), no other app claims the
  suffix, so no content dispatch is needed — unlike `.st`, which
  stays Sentinel-routed with a Surya content dispatch.
- Password flow: `"sa"` added to the engine password-allowed set
  and to `credential_input` (SPW1 files), mirroring `"st"`;
  `scripts/cloud_formats_catalog.py` gains `"sa": ["password"]`.
- Public catalog: `cloud/web/content/file-formats.json` gains one
  entry (`suffix` `sa`, `name` "Surya Tunnel 1.6",
  `offlineSupported` false, `cloudSupported` true,
  `credentialFields` `["password"]`) — regenerated, all other
  entries untouched.
- Bot: `spdecode/registry.py` gains the `"sa"` route to the same
  `file_decoder.py`.
- No catalog card, no supplied-integrations entry, no icon: Surya
  has no vendor catalog (see ANALYSIS.md §3) and file formats
  carry no icon. SVPN1–SVPN4 text shares are unchanged.
- `CATALOG_VERSION` 105 → 106 (one bump for the whole delivery).

## 4. Tests (synthetic, in the repo suite)

- `tests/test_surya_sa.py` (new, 3 tests): V3 `.sa` decodes via
  `engine.decode_file("sa", …)`; SPW1 password flow
  (`PASSWORD_REQUIRED` without password, `AUTH_FAILED` on a wrong
  password, success with the right one); garbage input rejected.
  Fixtures are synthetic (TEST-NET host, test-only values).
- `tests/test_cloud_c8_vpn_registry.py`: inventory 303 → 305 plus
  `.sa` source/phase/name assertions.
- `tests/test_cat100_providers.py`: inventory 303 → 305.
- `cloud/web/tests/text-format-catalog.test.mjs`: published file
  formats 304 → 305.

## 5. Reproduce

```bash
# Real sample (out of band, never stored in the repo):
python3 decoders/Python/apps/Surya_Tunnel/file_decoder.py sample.sa
# Expected: exit 0, 1 profile, LOCK_ALL, modeIndex 0, SlowDNS on.

# Engine route (merged tree):
python3 -c "import sys; sys.path.insert(0,'cloud/workers/python'); \
  from engine import decode_file; \
  print(decode_file('sa', open('sample.sa','rb').read())['structuredJson']['profiles'][0]['lockMode'])"
# Expected: LOCK_ALL
```

## 6. Limits

- One real `.sa` sample (V3, no password). A real SPW1 `.sa`
  sample has not been seen; the password flow is verified
  synthetic-only (same construction as the `.st` SPW1 flow).
- The original export filename of the sample was not recorded.
