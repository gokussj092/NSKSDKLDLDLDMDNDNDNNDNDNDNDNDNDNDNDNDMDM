# Results — AboWaged VPN 1.0 (code 1), revalidated 2026-12-18

| Route | State | Evidence |
|---|---|---|
| Catalog live (paired) | CONNECTED, complete | Both GETs 200 twice, identical SHA-256; main Version 4.8.7, 12 servers / 254 networks, 736/736 data fields open, 0 sealed; UDP picker 2 servers, 4/4 |
| Catalog seed | complete | `res/raw/noobdev.js` Version 1.0, 1/1, 27/27 data fields, 0 sealed |
| File `.awg` | synthetic verified | Golden normal + custom-lock profiles decode exactly; real exported sample missing |
| Text scheme | none | No own offline-decodable text format |
| Cloud scheme | none | No own scheme in manifest/DEX |

Identity: repetition of the integrated build (base.apk byte-identical).
Counts unchanged: 183 apps / 329 formats / 107 supplied / 120 text.
`CATALOG_VERSION` and the undeployed-count file are the coordinator's;
this staging does not touch them. No push, no deploy.
