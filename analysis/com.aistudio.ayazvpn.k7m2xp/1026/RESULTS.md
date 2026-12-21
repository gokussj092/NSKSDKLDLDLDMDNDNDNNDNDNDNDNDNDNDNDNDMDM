# Results

- New app (not previously in SP-DECODE), FILE_ONLY supplied, no card.
- File `.ayaz` + `.bagrani`: complete decoder, 0 sealed, no credentials.
  `.vpn` export alias intentionally not registered (generic suffix).
- Text: no own scheme (standard vless/trojan/ss already registered).
- Cloud: none. Live catalog: none (nothing for Pedro to send by channel).
- Real sample `telecel_unlimited_1.ayaz` (1,219 bytes): flags 5
  (locked + expiry, no device lock), header 8 clear fields, payload
  1 profile TROJAN_TCP_TLS / operator ALL / proxy enabled,
  35 leaf fields, 0 sealed. File expiry 2026-12-14T18:59:00Z
  (created 2026-12-12T21:25:22Z), already past at analysis
  (2026-12-21); decoder still returns the full profile.
- Counts (same CAT 164 tanda, CATALOG_VERSION stays 164): against the
  final cuenta base 216 apps / 349 formats / 139 supplied / 152 text,
  Ayaz gives 216 / 351 / 140 / 152. This staging overlay is based on
  scratch-cat164c-merge (214/348/138/151) and shows 139 supplied /
  350 formats; rebase onto the current head before pushing and bump
  the supplied-integrations.mjs inventory guard to the rebased count.
