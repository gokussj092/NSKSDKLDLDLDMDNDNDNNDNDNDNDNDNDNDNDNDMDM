# NUR TUNNEL VPN v1.0.8.8/code 138 — CAT 164 revalidation

Same build already integrated (card `nur-tunnel`, remote `nur`,
special broker route, not supplied): REPETITION, not a new app and
not an update. Package `nur.nurtunnelvpn.tunnelnur`, splits base +
arm64_v8a (12 native libs, incl. libgojni/libuz/libovpncli) + es +
xhdpi. PairIP licence wrapper; no Play Integrity/AppCheck in the
catalog route, so no phone catalog ZIP is needed.

Routes: file `.nur` (manifest VIEW `application/x-nur`, content
`.*.nur`; export in NetworkAdapter) plus already-registered
`.nurtunnel`/`.solid`, same authenticated envelope, profile schema
Name/TunnelType; real exported sample still missing. Text: no own
scheme (`v2rayng://install-config|install-sub` generic only).
Cloud: none (voucher auth is account state). Live: native
`Libv2ray.cu/gfc` downloads from the fixed strongteam.co endpoint
already allowlisted in the broker (exact request: GET, User-Agent
`NUR TUNNEL VPN`, Accept-Encoding identity, no auth/token; the URL
itself stays in the private server env, never in git).

Finding: the catalog bridge opened 4,862 Argon2id field envelopes
sequentially and failed the whole catalog on any sealed field.
Fields now open with decode_fields(workers=4, strict=False), the
same pattern as the supplied StrongTeam-family catalogs, and a
future sealed field is reported via decryptionStatus (honest
partial). Live and bundled catalogs are complete today, so the
card carries no "(Parcial)" label.
