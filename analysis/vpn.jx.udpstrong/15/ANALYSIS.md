# Mehaf VPN v1.0.9.20 (vpn.jx.udpstrong, code 15) — 2026-12-18

Same package/version/code as already registered (FILE_ONLY, CAT<=134).
CORRECTION: live catalog exists. libgojni.so CU() 0x1014670 (updater.go)
POST https://strongteam.co/api/mehaf/ form hash=xsandokUpdateMehafx,
Content-Type application/x-www-form-urlencoded, Go-http-client/1.1.
decrypt() 0x1011210 deletes marker letter at base64 index 3, then
Argon2id(t=3,m=8192KiB,p=1)+AES-256-GCM(AAD=salt) with KEY_TRANSPORT
(.rodata 0x365914); KEY_DO (.rodata 0x365924) opens asset + all fields.
No SHA scheme. HMAC audit: no HMAC in file/catalog/transport/auth;
integrity is AES-GCM tag per envelope; transport TLS; no account auth.
File .mehaf: ConfigFileParser parseConfig (Form A transport) then
Hometab.Companion.a DO JSON fallback (Form B). Text: no own scheme,
v2rayng:// install-config/install-sub only.
