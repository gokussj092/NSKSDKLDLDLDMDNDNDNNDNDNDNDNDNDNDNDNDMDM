# OpenTunnel 1.1.1 / build 61 — revalidation 2026-12-18

Package `com.opentunnel.app`, versionCode 61, versionName `1.1.1`,
label "OpenTunnel". Bundle `.apks`: base + split_config.arm64_v8a +
split_config.xhdpi. `base.apk` sha256 `b4351ea4…d36` is byte-identical
to the build in the repo's prior expediente
(`analysis/com.opentunnel.app/61/generated/identity.json`), so the APK
flow did not change; only server behavior was re-checked live. Card
`opentunnel-ssh` ("OpenTunnel · Servidores SSH", SSH accounts tab)
and `.tnl` file route were already integrated before CAT 141.

## SSH account creation (DEX: ba0.a, MainActivity u/y/w/B, kz0)

- Pair invented by the client, never issued by the provider.
  `u()`: if `gen_ssh_exp` passed, user = `ot`+6 alnum lowercased,
  password = 12 alnum (`J(n)`, SecureRandom, A-Za-z0-9), local expiry
  now+604,800,000 ms (7 days). `y()`: prepends `tnl-` if missing, so
  the wire username is `tnl-otXXXXXX`.
- Pre-check (only when a stored pair exists and is unexpired):
  `GET https://api.roosterkid.com/api/opentunnel/servers/?username=…`
  -> `{status:200,user:{username,unlimitedEnd,bandwidth}}` or
  `{status:404,msg:"User not found"}` (HTTP 200 both). `B(user)`
  decides active/expired from active/expired/expiry/unlimitedEnd.
- Catalog: `GET …/api/opentunnel/servers/` plain JSON
  `{status,count,servers[{serverName,premium,hostname,dnstt,country,
  countryCode,city,status}]}` — no credentials, 0 sealed fields.
- Generate: `POST` same URL, JSON `{action:"generate",username,
  password,client:"OpenTunnel_1.1.1",device_id}` where device_id =
  UUIDv3 (`nameUUIDFromBytes`) of ANDROID_ID (fallback 15 zeros).
  Response `{status,servers,count,requests[{hostname,username,
  result:{status:"created"}}]}`; no password/expiry echoed (the app
  parser tolerates username/password/expiry if present, else keeps
  the stored pair). SP-DECODE variant B (`opentunnel-credentials.mjs`)
  invents `spdecode-`+6 / `spdecode-`+6-different per user device and
  merges sshUser/sshPass before the worker; warning in engine.py
  depends on merged credentials.
- **Change (live 2026-12-18)**: repeating generate for an existing
  username (same or different password) answers HTTP 200 with
  `requests[].result={error:"internal_error"}`, username still echoed.
  The integrated merge ignored `result`; staging adds the guard.

## File / text / cloud

- `.tnl` import/export (manifest pathPattern `.*.tnl`, ConfigImport/
  ExportFileActivity, pf.j/pf.a/wd1): OPL2 wrapper + dotted
  salt[32].nonce[12].AES-256-GCM, PBKDF2-HMAC-SHA256 100k, password
  ClientSecrets.getSecret(10) from libopentunnel.so; Java Properties
  XML, all properties preserved; legacy XOR framing (pf.n) and
  historical C0 GCM framing also read. Inbuilt-server export redacts
  sshUser/sshPass. Real phone-exported sample still missing.
- Text: no own scheme; generic vmess/vless/trojan/ss/ssr/wireguard.
- Public servers (PublicServersActivity): `GET
  https://apps.roosterkid.com/opentunnel/servers/public`, legacy XOR
  framing (pf.n), v2nodes list — kept unmixed with the SSH card.
- Cloud config files (cloud.roosterkid.com/api/files, /download/,
  access_key) and get-account-info were not called: private/user
  routes, out of catalog scope, as in the prior expediente.

## HMAC audit

No HMAC in catalog/file integrity (AES-GCM tag + PBKDF2 for .tnl;
legacy framing unauthenticated), none evidenced for transport/auth
in the analyzed functions; generate is unauthenticated beyond the
invented pair + device_id.
