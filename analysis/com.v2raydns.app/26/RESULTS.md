# RESULTS

- Real sample Slow_DNS_-_Public_1_tvre.vdns (755 B, VDN1,
  SHA-256 0154490f...d518): decodes complete, 1 profile,
  24 leaf fields, 0 sealed. Byte-identical document vs an
  independent AES-GCM implementation. Credentials not recorded.
- Synthetic VDN1+VDN2 round-trips and tamper/short/bad-magic
  rejection: self-test 7/7. VDN2 blob produced by an independent
  implementation opens complete.
- Catalog/text/cloud: none exist (see ANALYSIS.md). Pedro does
  not send any catalog via channel.
