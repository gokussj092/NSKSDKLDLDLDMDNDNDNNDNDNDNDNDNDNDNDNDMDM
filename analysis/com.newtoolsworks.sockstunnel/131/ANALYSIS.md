# Net Spark × Smoker (NetSpark-SocksIP) 15.14.11/131 — CAT 176

Package `com.newtoolsworks.sockstunnel`. Distinct from Net Spark
1.0.28/34 (`com.muslimtunnel.app`, CAT 173, `.smok`/`muslimtunnel://`).
Supplied CONNECTED, free catalog complete.

## File route (.spark / .sip, VER8 complete)

`Base64( AES-128-ECB/PKCS5( "VER8" || nonce12 ||
AES-256-GCM(serialized SerSocksIP) ) )`. Outer ECB key is the 16-byte
JNI-shim constant; the exported `xyz` symbol is a decoy and
`nativo.iniciar` RegisterNatives-replaces it with the real Go transform
around the same ECB layer. GCM key is the XOR of two 32-byte globals in
`libgojni.so`. The plaintext is a Java-serialized
`newtoolsworks.com.socksip.utils.SerSocksIP` with 61 fields.

Verified against the real sample: complete, 0 sealed, re-encryption
with the sample nonce reproduces the file exactly (round-trip).
`Fpassword` is stored aes256-encrypted inside the profile; only its
decrypted value is exposed, never the raw envelope. Legacy `VER7`
payloads route to `decryptV7_Original` in the app; with no VER7 sample
they are reported honestly as `UNSUPPORTED_VERSION`.

`.sip` was already registered for SocksIP Tunnel (frozen C0 route).
The supplied VER8 reader runs first and the frozen C0 reader retries
only on a plain decode failure, so historic `.sip` files keep their
exact route; a VER7 file never falls through to the C0 reader.

## Live catalog (complete, 8 free servers)

All three calls run on ONE keep-alive connection: `proxy8`/`rec4` are
bound to the client IP `ref8` embedded, and a changed egress IP gets
403 `BAD IP ADDRESS<epoch>`.

- `GET https://servers.newtoolsworks.com/ref8.php`
  (`User-Agent: Go-http-client/2.0`) -> JSON `[[9 strings] x N]`
- `GET /proxy8.php?i=QueryEscape(arr[1])` -> expiration epoch text
- `POST /rec4.php` form `i=aes256(parts[1])`,
  `lk=aes256(parts[0]+"-"+parts[2])` where
  `parts = aes256-Decrypt(arr[3]).split("-")`
  -> aes256 JSON `[server, password]`

`aes256` is OpenSSL `Salted__` AES-256-CBC, EVP_BytesToKey(MD5).
Verified live 2026-12-26: 8 free servers, server/password opened 8/8,
0 sealed. The dedicated Node broker
(`netspark-smoker-protocol.mjs` + `downloadNetSparkSmoker`) performs
the three calls over one keep-alive pinned connection and packs a
bundle; the offline worker opens every field. Result JSON carries
decrypted data only: no `catalog_url`, no flag image URL, no raw
encrypted `arr` fields (`arr[5]` ships decrypted as `CDNHost`).

No text scheme, no cloud-by-ID.

SSH Tunnel 4.7/41 in the same tanda is an exact repeat of CAT 157 and
was not touched; its `.SSHTUN` was a single-use cloud link and was not
redeemed.

## Forensic verdict: DOUBTFUL

- `QUERY_ALL_PACKAGES` requested: the app can inventory every
  installed app, unnecessary for a tunnel client.
- Broad storage access beyond what importing a config needs.
- Cleartext traffic allowed and `allowBackup` enabled, so config and
  credentials can leave through backup/cleartext paths.
- Heavy ad/tracker stack: AdMob, Firebase, IronSource, Unity,
  AdColony and ACRA crash reporting, plus the advertising ID
  (`AD_ID`).
- File protection rests on embedded constants (ECB key and a GCM key
  recoverable from the native library), so exported configs are
  obfuscated, not secret from anyone holding the APK.
- Nobody pays for this verdict and no other app is recommended; the
  user chooses.

Signed: Ghost Developer (@GhostDeve) / SP-DECODE.
