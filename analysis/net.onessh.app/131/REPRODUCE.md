# Reproduce

`python3 decoders/Python/apps/OneSSH/onessh_decoder.py <file.onessh>`
prints the complete JSON for OSX1/open files and the honest partial
JSON for OSX2 files. Synthetic OSX2 vectors are built in
`tests/test_onessh_osx2.py` (signed envelope, no real credentials).
