# RESULTS — ASL TUNNEL VPN 3.0 (`com.asltunnel.vpn`, vc 3)

Date: 2026-12-18 (revalidation of the 2026-11-27 integration; same
build, repetition). Environment: Python 3.12, standard library only.

## Live catalog — VERIFIED_REAL

- Plain GET, HTTP 200 twice, 464,408 B, identical SHA-256
  `8c4ed65a…a449f`.
- Version 20.14; 35 servers (all NoobLevel 0); 293 tweaks
  (125 with Payload).
- Generic recursive scan: **3,929/3,929 field envelopes open,
  0 sealed** (707 unique). `Message` opens once Unicode Cf is
  accepted as text (contains U+200B); with a strict printable check
  it was the single false "sealed" field.
- Result JSON contains no `DefUpdateURL`/`updater`/`cardLink` and
  no ad-unit IDs; no `decryptionStatus` (complete).
- Seed `noobdev.js`: Version 1.0.1, 1/1, 27/27 open, 0 sealed.

## Files — VERIFIED_SYNTHETIC

- Synthetic `.asl` (outer CBC mode 1 with hex-decoded native key +
  inner GCM mode 0 + embedded Server CFB): round-trip complete, no
  `decryptionStatus`.
- Regression: a file sealed with the old ASCII-form key is rejected;
  the real key opens.
- Password gate: missing → `PASSWORD_REQUIRED`, wrong →
  `AUTH_FAILED`, correct → opens. Engine adapter: stdin credentials
  JSON, exit 3 with `workerError`.
- Wrong prefix / invalid Base64: rejected.
- Fixtures `test_plain.asl` / `test_server.asl` regenerated with the
  correct key (old ones used the wrong ASCII key).
- **No real user-exported `.asl` yet.**

## Texts / cloud

- `vmess/vless/trojan/ss`: generic handling, verified in code.
- `asl://<20 chars>`: exists in code, resolution NOT verified —
  not implemented, not registered, not connected.

## Limits (not failures)

- Synthetic round-trips prove the implemented logic, not
  compatibility with a real user-exported file; that confirmation
  is still pending.
- `asl://` resolution pending a real link sample.
- NoobCrypt modes 2/3 layouts unmapped (`.asl` uses modes 0/1).
