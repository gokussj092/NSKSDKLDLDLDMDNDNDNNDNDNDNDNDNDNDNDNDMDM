# OpenTunnel 1.1.1 (code 61) — revalidation 2026-12-18

Package `com.opentunnel.app`, versionCode 61, versionName `1.1.1`.
**Not a new app**: `base.apk` is byte-identical to the build already
integrated before CAT 141 (sha256 `b4351ea4…d36`, same as
`analysis/com.opentunnel.app/61/generated/identity.json` in the repo).
Card `opentunnel-ssh` already exists in the SSH accounts tab; `.tnl`
already registered in file-formats (offline+cloud). This staging
revalidates the SSH account-creation flow live and fixes one merge bug.

## Files

| File | Description |
|---|---|
| `server_catalog_decoder.py` | Public SSH host list decoder (plain JSON, no credentials). |
| `file_decoder.py` / `file_codec.py` | `.tnl` profile files (OPL2 + PBKDF2/AES-256-GCM, legacy + historical framings). |
| `manifest.json` | Integration manifest. |
| `test_opentunnel.py` | Synthetic tests (catalog shape, legacy framing, merge-guard contract). |
| `OpenTunnel.png` | Original 192x192 icon. |

The broker-side account generation lives in
`cloud/web/lib/opentunnel-credentials.mjs` (staging copy with the
2026-12-18 merge guard); see `../../INTEGRATION.md` at staging root.

## SSH account creation (verified live 2026-12-18)

The provider does **not** issue credentials. The client invents the
pair and the provider registers it:

```
POST https://api.roosterkid.com/api/opentunnel/servers/
{"action":"generate","username":…,"password":…,
 "client":"OpenTunnel_1.1.1","device_id":UUIDv3(ANDROID_ID)}
-> {status:200, servers:[…], count:6,
    requests:[{hostname, username, result:{status:"created"}} ×6]}
```

Official app pair: `tnl-ot` + 6 lowercase (stored `ot…`, `tnl-`
prepended on use), password 12 alnum, local expiry 7 days
(`gen_ssh_exp`); it pre-checks `GET …/servers/?username=` and skips
generate when the user exists (`{status:200,user:{username,
unlimitedEnd,bandwidth:10}}`; unknown user: `{status:404,msg:"User
not found"}`, HTTP 200 either way). SP-DECODE variant B invents
`spdecode-`+6 / `spdecode-`+6 (different suffixes) per user device.
Both shapes were live-tested 2026-12-18: 6/6 `created`.

**Change found**: repeating generate for an existing username now
answers HTTP 200 with `requests[].result={error:"internal_error"}`
(username still echoed). The integrated merge ignored `result` and
would have served a password the provider never registered. The
staging `opentunnel-credentials.mjs` marks errored entries
`credentialsMissing`, so the existing warning ("Algunos servidores…
no trajeron usuario y contraseña") fires instead of lying. The
all-credentials warning stays empty and the no-credentials warning
("…se generan por cuenta en la aplicación oficial") stays as is.

Live counts 2026-12-18: public list 6 servers / 0 networks,
0 sealed fields (plain JSON, every key preserved); generate
6/6 created both shapes; public v2nodes list 25 servers
(11 vmess / 10 ss / 4 vless), legacy framing, all fields plain,
kept unmixed with the SSH card as before.

Pending: a real `.tnl` exported on a phone (synthetic only), and
Pedro's decision on lifting the card's maintenance state server-side
(no code change needed for that).
