# 1FTunnel 0.7.26 (build 152) — CAT169 update

Repeat/update of the integrated app (0.7.25/151), not a new app. Package
`com.oneftunnel.app`, versionCode 152, minSdk 24, targetSdk 36. Real VPN
(TunnelVpnService, Xray + SlowDNS). APK SHA-256
`518d5ff51d47542d7cb7f44f6ba9426aafcddcfb858ebb7954eec5c227214819`.

## Changes vs 151
- keySlot 2 (new root key) in fresh exports; native KDF verified by
  emulation for envelope v1-v5 x slot 2 x with/without password (10/10).
  Old decoder rejected slot 2 as INVALID_FORMAT before asking a password.
- Envelope versions 4 and 5 accepted; AAD layout unchanged for v2-v5.
  Decoder accepts envelope 1-5, keySlot 0-2, CFG1 payload v1-v8 unchanged.
- Compact `1ftunnel://c/` (base62/varint), QR `1FTC:`/`1FTNL:` (base45
  variant) and seal detection from 151 revalidated with slot 2.
- Backup extension `.1ftnb` (same JSON backup v1, entries are `1FTnl.`
  texts, max 2000, protected/locked excluded).
- Seal v2: real Xray/Inject host/path/SNI/payload hidden, visible values
  fake; decoder flags hiddenFieldsSealed + visibleFieldsMayBeFake and
  reports honest partial. Credentials stay server+device sealed offline
  (register/unlock API, Keystore RSA attestation, maxDevices/expiry).
- No live catalog/cloud. Only api.ipify.org, t.me/OneFTunnel, author store.

## Routes / fields / sealed
File `.1ftnl`/`.1ftnb`, text `1FTnl.`/`1FT1.`/`1ftunnel://...` incl.
compact/QR/LB/locked-v2/JSON complete synthetic; locked v1 device-key
sealed. All CFG1 fields: id,name,createdAt,message,fieldLockMask,
ssh{host,port,username,password}, inject{mode,payload,proxyHost,
proxyPort,sni,wildcardHost}, dns{primary,secondary}, xray{protocol,host,
port,uuid,password,security,network,path,serviceName,sni,hostHeader,
wildcardHost,allowInsecure,alpn,flow,fingerprint,realityPublicKey,
shortId,spiderX,mode}, slowDns{resolver,nameserver,publicKey,recordType}.
Real sample (.1ftnl, envelope v3, slot 2, lockMode 2) needs its export
password: PASSWORD_REQUIRED now, full-field real verification pending.
Real sealed sample and real compact link still missing.
