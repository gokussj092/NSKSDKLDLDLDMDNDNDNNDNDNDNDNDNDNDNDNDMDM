# Reproduce

- Decoder self-test (synthetic catalog XXTEA+CFB/CBC, synthetic
  .opdr GCM envelope + inner fields, tamper rejection):
  `python3 decoders/Python/apps/Omega_Tunnel/omega_tunnel.py --self-test`
- Live catalog (result JSON carries only decrypted data; download
  APIs and ad IDs excluded):
  `python3 decoders/Python/apps/Omega_Tunnel/omega_tunnel.py --url -o catalogo.json`
- Saved live body: `python3 decoders/Python/apps/Omega_Tunnel/omega_tunnel.py respuesta.bin`
- File: `python3 decoders/Python/apps/Omega_Tunnel/omega_tunnel.py --omega perfil.opdr`
  (same for `.arewrssdfsd`).
- Tests: `python3 -m unittest tests.test_cat167_omega_tunnel` and
  `node --test cloud/web/tests/cat167-omega-tunnel.test.mjs`.
- Cloud seres://: resolved server-side by the c35 broker
  (parseOmegaReference/importOmegaReference); no client-side fetch.
