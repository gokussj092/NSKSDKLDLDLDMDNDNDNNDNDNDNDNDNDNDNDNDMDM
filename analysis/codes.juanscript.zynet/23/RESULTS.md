# Results

- File `.zynet`: synthetic verified, 0 sealed; real sample missing.
- Text `zynet-server://` + `zynet-payload://` v1/v2: synthetic
  round-trips 8/8, nested opened, tamper rejected; real link missing.
- Cloud 8-char code: exists, device-identity sealed, not connected;
  real code missing.
- Live catalog: 0 servers obtained, sealed Play Integrity + device
  identity (403). Pedro sends catalog from phone via channel.
- Status: PARTIAL honest.
