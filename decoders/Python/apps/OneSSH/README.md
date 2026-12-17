# OneSSH (.onessh)

File/text-only decoder, no live catalog, no catalog card. `worker_bridge.py <archivo.onessh>` prints the complete decrypted JSON; exporter password arrives as credentials JSON on stdin. Text schemes `onessh://`, `onex://` and `onessh-lock://` decode via text_bridge.py. Cloud codes are not fetched (may be one-import-only). Verified 2026-12-17 with synthetic vectors; no real sample yet.
