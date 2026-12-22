# Dependencies

Python >= 3.10, stdlib only. The decoder uses the cryptography
package's AES when available (already in the worker) and falls
back to a bundled pure-Python AES-256-CBC decryptor. No network
in the decoder; the broker performs the fixed GET.
