/** Public catalog presentation only: no provider credentials or vendor endpoints. */
import {join} from "node:path";
import {readCatalogIcon} from "./catalog-icons.mjs";
import {publicFormats,FORMAT_DETECTION} from "./file-format-catalog.mjs";
import {publicTextFormats,publicOnlineReferenceFormats} from "./text-format-catalog.mjs";
import {providerEnabled} from "./server-vpn-provider.mjs";
import {SUPPLIED_CATALOG_ITEMS,suppliedProviderConfigured} from "./supplied-integrations.mjs";
import {catalogDefaultEnabled} from "./catalog-provider-policy.mjs";

export const CATALOG_VERSION = 176; // CAT 176 same tanda (2026-12-26, pending, not deployed): SSH Tunnel cloud connected app+bot (https://vpn.playsmarty.uk/c/<token43>#<key43> and sshtunnel-cloud:// text 167->168; claim reserve -> .sshtun worker with fragment key -> complete only on success, cancel on failure, device-bound UNSUPPORTED_VARIANT; verified live with self-published synthetic config complete 0 sealed; counts apps/cards 237, formats 364, supplied 168, CATALOG_VERSION stays 176). CAT 176 (2026-12-26, pending, not deployed): counts apps/cards 236->237, formats 363->364 (.spark new; .sip already registered, shared with SocksIP Tunnel, supplied reader first with frozen C0 retry on plain failure), supplied 167->168, text 167 (no text scheme), CATALOG_VERSION 175->176 once. Net Spark x Smoker (NetSpark-SocksIP) 15.14.11/131 NEW supplied CONNECTED complete, distinct from Net Spark CAT 173 (com.newtoolsworks.sockstunnel; .spark/.sip VER8 = Base64 AES-128-ECB + VER8 + AES-256-GCM Java-serialized SerSocksIP 61 fields, real sample verified complete 0 sealed with exact round-trip, Fpassword exposed decrypted only, legacy VER7 without sample honest UNSUPPORTED_VERSION; live catalog complete 8 free servers via dedicated broker on ONE keep-alive pinned connection, ref8+proxy8+rec4 IP-bound, server/password opened 8/8, 0 sealed, no catalog_url/raw encrypted fields in result; no text scheme, no cloud-by-ID; forensic DOUBTFUL). SSH Tunnel 4.7/41 exact repeat CAT 157, untouched (its .SSHTUN was a single-use cloud link, not redeemed). CAT 175 (2026-12-25, pending, not deployed): counts apps/cards 235->236, formats 363 (no file format), supplied 166->167, text 167 (no text scheme), CATALOG_VERSION 174->175 once. CHIDO TUNNEL VIP 18/18 NEW supplied CONNECTED free/guest complete (com.chido.tunnel; live GET chidito1-gc.com:81/chidotunel/api.php?hwid=spdecode plain JSON, no secret, 41 servidores, payload cipher Base64 ((plain[i]^90)+i)&0xFF opened 41/41, 31 clean ASCII + 10 garbled upstream flagged exactly as the app decodes, 0 sealed; decoded payload/SNI/Host/port + hardcoded VPS MX1 neogamez.myftp.biz / MX2 chipmex.ddns.net + raw extra fields as-is, admin/update/evento/saldo noise dropped; VIP catalog unverified, free/guest labeled honestly; no file/text/cloud-by-ID; forensic DOUBTFUL). Real sample/VIP HWID missing. CAT 174 (2026-12-25, pending, not deployed): counts apps/cards 233->235, formats 362->363 (.h4x new, shared by both), supplied 164->166, text 167 (no text scheme), CATALOG_VERSION 173->174 once. VENOM VPN 1.1/2 NEW supplied CONNECTED complete (com.danaelh444.vpn, H4X Injector template; live catalog 10 regions/32 servers, credentials 32/32 opened, 0 sealed; .h4x v1/legacy complete synthetic, v2 dynamic date key honest partial, server denied fresh keys 403; no text/cloud by ID; forensic DOUBTFUL). VMX VPN PLUS 1.1/2 NEW supplied CONNECTED complete (com.vmxplus.vpn, same H4X template; live 6 regions/43 servers, credentials 43/43 opened, 0 sealed; .h4x v1/legacy complete synthetic, v2 dynamic honest partial 403; no text/cloud by ID; forensic DOUBTFUL). Real .h4x samples missing for both. CAT 173 (2026-12-25, pending, not deployed): counts apps/cards 233 (no new cards), formats 360->362 (.smok/.ml new), supplied 161->164, text 164->167 (muslimtunnel://, falcon://, MRVPN://), CATALOG_VERSION 172->173 once. Net Spark 1.0.28/34 NEW supplied FILE_ONLY (com.muslimtunnel.app, DarkTunnel fork with different native keys; .smok/muslimtunnel:// unlocked complete, locked complete with native constants recovered statically, real locked sample verified complete 0 sealed, no cloud/live catalog; forensic DOUBTFUL). FalconDNS 1.0/1 NEW supplied FILE_ONLY text-only (com.example.falcondns; falcon:// Base64 JSON d/i/s/k complete, real sample verified complete in analysis, no file/cloud/live catalog; forensic DOUBTFUL). MR VPN TUNNEL 1.0.597/597 NEW supplied FILE_ONLY (com.sshproxy.vpn, armv7+arm64 one entry; .ml MVCP v3 no-password complete fixed key, password PBKDF2-600k/210k with credentialFields password, real samples password-protected+expired PASSWORD_REQUIRED verified; MRVPN://V2. ChaCha20-Poly1305 complete offline synthetic, legacy v1 Firestore key not connected honest partial, no cloud/live catalog; forensic DOUBTFUL). CAT 172 (2026-12-25, pending, not deployed): counts apps/cards 232->233, formats 360 (shared .rj/.js update file, no new suffix), supplied 160->161, text 163->164 (hometunnel://), CATALOG_VERSION 171->172 once. Home Tunnel VPN 1.7/3 NEW supplied CONNECTED complete (com.aunglay.hometunnelvpn; signed config.php catalog, block-glyph+Base64+AES-256-CBC envelope, XXTEA fields; live Version 1.74, 138 servers/38 networks, 467 fields opened/0 sealed; .rj/.js offline update same envelope synthetic, hometunnel:// XXTEA export plain complete and HWID-bound with user HWID, real samples missing; no cloud-by-ID, premium login is account only; forensic DOUBTFUL). CAT 171 (2026-12-24, pending, not deployed): counts apps/cards 232, formats 360 (.n4 already registered, credentialFields now password), supplied 159->160, text 162->163 (n4://), CATALOG_VERSION 170->171 once. N4 VPN 1.0.11/13 NEW supplied FILE_ONLY (com.n4vpn.app): live catalog GitHub raw-s-x/core config.json/version.json HTTP 404 today and VIP is an account login service (snot.nandavip.tech/n4vip), so no card/live catalog; .n4 file + n4:// text container alg none plain profile and AES-256-GCM/PBKDF2-HmacSHA256 120000 user-password complete synthetic 0 sealed, password-required honest without it, expiry/HWID surfaced not enforced, real sample missing; forensic DOUBTFUL. CAT 170 same tanda (2026-12-24, pending, not deployed): KSH VPN 1.3.2 -> 1.3.6 repeat update, counts unchanged apps/cards 232, formats 360, supplied 159, text 162. Live moved GitHub enc catalog -> https://vpn.kshadmin.com/api/servers plain JSON v104, 11 servers, 3 free complete with accessUrl, 8 premium locked server-denied (premium code device-bound, no code in catalog) honest partial (Parcial); legacy enc AES-256-GCM decoder kept; no file/text/cloud-by-ID route; forensic DOUBTFUL.  CAT 170 same tanda (2026-12-24, pending, not deployed): counts apps/cards 232, formats 359->360 (.shn), supplied 158->159, text 162, CATALOG_VERSION stays 170. SombraHN VPN 1.0.0/1 NEW supplied FILE_ONLY (com.sombrahn.vpn, debuggable build): custom-config client, no live server catalog and no cloud config service (only public-IP/speed-test utility endpoints); .shn SNX2 invisible AES-256-GCM with optional file-password/device-HWID gates plus legacy invisible AES-CBC (SSH/SSL/UDP/HTTP/DNSTT/V2RAY/CUSTOM), both complete synthetic 0 sealed, real .shn sample missing; clipboard text is the same invisible payload with no scheme, so no text prefix registered; forensic DOUBTFUL. CAT 170 (2026-12-24, pending, not deployed): counts apps/cards 232, formats 359, supplied 158, text 162, CATALOG_VERSION 169->170 once. NPV Tunnel 124.0.37/577 -> 124.0.38/578 repeat update: file/text/cloud decoder unchanged (no live/supplied/card change); real app changes are themes/icons, Hysteria2 pin/port hopping, SSH rotation, subscription diagnostics and the Topics permission removed; forensic DOUBTFUL. CAT 169 same tanda (2026-12-24, not deployed): counts apps/cards 232, formats 359, supplied 158, text 162, CATALOG_VERSION stays 169. HTTP Conexión 1.2.9/129 -> 1.4.6/146 repeat update: live catalog now HXC3 signed/sealed file (catalog_v3.hxc3, Firebase ockla_url points at it; legacy glyph route kept), native material recovered statically from libcrissec.so and kept only in server env SPDECODE_HTTP_CONEXION_HXC3_SECRET fail-closed (private ZIP, never git); live catalog v157, 308 servers, 14178 leaves, 3223 GCM fields opened + 2 plaintext ServerIP, 0 sealed, complete; no file/text/cloud-by-ID route (HXC3B64 internal only); icon unchanged; forensic DOUBTFUL. CAT 169 same tanda (2026-12-24, not deployed): counts apps/cards 232, formats 358->359 (.npvtsub), supplied 158, text 161, CATALOG_VERSION stays 169. NPV Tunnel 124.0.37/577 exact repeat update: .npvtsub (NPVTSUB1 legacy whitebox, same APK parser as NPVT1) registered complete (version + Config list + LockConfig, every payload/field, synthetic-verified, real sample missing; no live/supplied/card change); npvtunnel://join NOT registered (creator service retired, app itself rejects it asking for an .npvs export) and sealed: NOT registered (internal config identity marker, not a user format); NPV manifest corrected (v5 app-key/passphrase + v5/v6 recipient with recipientKey implemented, publicKey-only diagnostic, .npvs/.npvt/.npvtsub extensions); forensic DOUBTFUL. CAT 169 same tanda (2026-12-24, not deployed): counts apps/cards 232, formats 357->358 (.1ftnb), supplied 158, text 160->161 (vipsnipherpro://), CATALOG_VERSION stays 169. 1FTunnel 0.7.25/151 -> 0.7.26/152 repeat update: keySlot 2 root, envelope 4-5, compact 1ftunnel://c/ + QR 1FTC:/1FTNL: revalidated with slot 2, .1ftnb backup, seal v2 hidden-fields honest partial (fake visible host/SNI/payload flagged, credentials server+device sealed; real sample lockMode 2 password pending, no live catalog/cloud; forensic DOUBTFUL for seal design). VIP Snipher Pro 2.9/29 exact repeat: file/text RENZ zero-fill fix opens the 2 previously sealed SNIHost/Payload envelopes, vipsnipherpro:// text registered (decoder-verified synthetic, real export missing; catalog 0 sealed; forensic DOUBTFUL). VertexSnipher 0.1.46/46 exact repeat, live now HTTP 426 app_update_required (min vc51, current vc52) behind device identity + Play Integrity, card stays disabled; snipher:// cloud payload flattening (uuid/user/pass) synthetic; forensic DOUBTFUL. Amber V2Ray 1.8.9-sample/37 repeat update (file-only, no supplied/card): .amberv2ray format/key unchanged, live catalog subscription-sealed 403, 0 profiles; forensic DOUBTFUL. DocNet VPN exact repeat, untouched. NEVER VPN 60/60 analysis/forensic only (KovSec+Pairip sealed, 0 fields opened, no card/format; forensic DOUBTFUL). CAT 169 (2026-12-24, Pedro order, not deployed): +FastCrypt VPN 1.0.7/7 CONNECTED complete (live Version 1.1.3, 112 servers, 1057 leaves, 508 fields/0 sealed; forensic DOUBTFUL), +Singapore Plus VPN 65.8/4000112 CONNECTED honest partial (signed broker, secret only env SPDECODE_SINGAPORE_PLUS_HMAC_SECRET fail-closed; live 322 servers, 18 free opened complete, 304 premium access_denied sealed; forensic DOUBTFUL), +VPN 1.1.31/62 SUPPLIED_STATIC complete (1 embedded Shadowsocks, 0 sealed, no endpoint; forensic UNSAFE), +Bolt Shield 6.0/6 CONNECTED complete (live Version 1.6.3, 15 servers, 57 fields/0 sealed; forensic DOUBTFUL), +TAMJ Connect 5.0.18 FILE_ONLY formats complete (.noc + tamjconnect:// + opencfg:// plain and locked v3/v4 complete synthetic, native KEK recovered statically from libopencfg_lock.so, legacy password-locked v2 honest partial, real sample missing, no card/live/cloud; forensic DOUBTFUL), +Nitro Vpn 7.0.0/7 CONNECTED complete (live Version 1.3.1, 6 servers, 57 leaves, 24 fields/0 sealed; forensic DOUBTFUL). Repeats: LITRON VPN 3.6.4/32 LTZ3 pure-Python complete (live litron365 Version 345, 8/86, 1977 leaves, 0 sealed; old latestv2ray decommission source replaced), Shield VPN 20.0/20 LTZ3 complete (live shield21 Version 32.5, 8/63, 1494 leaves, 0 sealed), XtraVPN 1.0.51/78 version only (asset 1.0.2 1 server, CUSTOM_CODE_URL_REQUIRED unchanged, real xtravpn:// sample missing). VPN - 2027 removed same tanda by Pedro order (single ephemeral session config, no server list; analysis only, not catalogued). Counts apps/cards 227->232 (TAMJ file/text only, no card), formats 356->357, supplied 152->158, text 158->160, CATALOG_VERSION 168->169 once. CAT 168 same tanda (2026-12-22, CrissenHz Servers 8.8/88 field layer deobfuscated from GenCompat: live v396/v406, 42 servers + 1 user, 98/98 fields open, 0 sealed, complete, leaves PARTIAL_CATALOG_IDS; TeamHz Plus entry unchanged; counts unchanged apps 227, formats 356, supplied 152, text 158; not deployed). CAT 168 same tanda (2026-12-22, Pedro order, not deployed): +ATR TUNNEL 1.3/13 supplied CONNECTED (dev.speedx.vip.vip RENZ modo 0/1/2; live Version 2.1.79, 31 Servers/1035 Networks, 17187 leaves, 6343 fields opened/0 sealed complete; catalog token only secretQuery env SPDECODE_ATR_TUNNEL_CATALOG_TOKEN, never git, fail-closed without env like exotic-tunnel-plus; .atrtunnel carrier + .js/.rj update file, atrtunnel:// text complete synthetic, real sample missing; zam:// cloud NOT connected, embedded GitHub token not used/published, no real link; forensic UNSAFE). Counts apps 226->227, formats 355->356, supplied 151->152, text 157->158, CATALOG_VERSION stays 168. CAT 168 (2026-12-22, Pedro order, not deployed): +MobiVPN 0.0.157/157 supplied PLAY_INTEGRITY_REQUIRED (codes.juanscript.vpn; mobi:// text v1/v2/v3 complete synthetic via juanscript decoder extended CAT 168, real sample missing; live catalog sealed by Play Integrity session + RSA sealed_connection, no bypass, card pending like zynet-vpn; forensic DOUBTFUL). Guruz Tunnel 21.4/214 repeat (live source revalidated HTTP 200, supplied version updated, not double-counted). CrissenHz Servers 8.8/88 repeat (paired TeamHz sources, 98 sealed honest partial unchanged, fields remain encrypted). B SHIELD NET 2.9/29 exact repeat, untouched. Counts apps 225->226, formats 355, supplied 150->151, text 157 (mobi:// already registered). CAT 167 same tanda (2026-12-22, Pedro order, not deployed): +LAGOS VPN 4.0/4 supplied CONNECTED (GitHub raw logosvpn XXTEA+CFB/CBC, live v2.2.2, 3 servers/17 tweaks, 248 fields/0 sealed; .sup AES-256-GCM synthetic complete, real sample missing, suffix shared with Click Tunnel, bridge tries Lagos then Click; sup:// Firebase Storage cloud via c35 broker, real key missing, forensic UNSAFE). Click Tunnel 1.0/1 already supplied CONNECTED, revalidated live v5.2.2 7/21 579 leaves/0 sealed, not redone or double-counted; only its xfsd:// Firebase cloud connected now (forensic DOUBTFUL). VIBE TUNNEL VPN 3.0/13 analysis/forensic only (no file/text/cloud route, live native-sealed, UNSAFE), not catalogued. Counts apps 224->225, formats 355 (shared .sup/.wsuiou), supplied 149->150, text 155->157, CATALOG_VERSION stays 167. CAT 167 same tanda (2026-12-22, Pedro order, not deployed): +TECHPLUG VPN 1.0.3/4 supplied CONNECTED (activation-code account, deterministic device key, live 1 assigned profile complete 0 sealed; operator code only in env SPDECODE_TECHPLUG_CODE, card decodeEnabled only when configured; techplug:// cloud for the user own TPP- code, .tpp carrier, no file export). Counts apps 223->224, formats 355 (shared .tpp), supplied 148->149, text 154->155, CATALOG_VERSION stays 167. CAT 167 (2026-12-22, Pedro order, not deployed): +Good Tunnel VPN 1.0/1 supplied CONNECTED (live Version 5.1.4, 8 Servers/25 Tweaks, 400/400 fields, 0 sealed; .arewrssdfsd export + .opdr import intent AES-256-GCM synthetic complete, real sample missing, password gate), +Omega Tunnel 1.0/1 supplied CONNECTED (GitHub raw catalog XXTEA+CFB/CBC, live v2.1.1 3/16, 410 leaves/235 fields opened/0 sealed; same shared .opdr/.arewrssdfsd suffixes with its own GCM key, bridge tries Omega then Good; seres:// Firebase cloud registered once, c35 broker tries Omega bucket then Good Tunnel bucket, real link missing), +Kumasi VPN 205.0.0/205 supplied CONNECTED (live v1.7, 12 servers/152 tweaks, 775 XOR fields opened/0 sealed; .kmv synthetic, real sample missing; Firebase cloud key not connected), +MavenX Shield 2.0.17/47 supplied CONNECTED (KDE invent snippet AES-256-CBC, live Version 1.0.99, 124 servers, 567 fields opened/0 sealed; import file has no own suffix, no text/cloud). One Shield Tunnel v1.11.27.1/82 exact repeat revalidated (live 8.83, 45/700, 5 sealed, partial honest), no overlay. Counts apps 219->223, formats 352->355, supplied 144->148, text 153->154. CAT 166 same tanda (2026-12-21, Pedro order, not deployed): Free Acess 1.0/1157 supplied FILE_ONLY -> CONNECTED live card (secure-main AES-256-GCM, 4 groups/14 profiles, 448 settings fields/282 non-empty/0 sealed live; panel origin + online access key only in server env/private token ZIP, never git; invalid key HTTP 404 degrades honest REMOTE_PROVIDER_UNAVAILABLE, card decodeEnabled only when configured; SRV3 file route still honest partial without real exported sample; no text/cloud). Counts apps 218->219, formats 352, supplied 144, text 153, CATALOG_VERSION stays 166. CAT 166 (2026-12-21, Pedro order, not deployed): +Free Acess 1.0/1157 supplied FILE_ONLY (.skvoid/.sksrv already registered; legacy generic AES complete, SRV3 wrapper reversed/oracle-verified, identity pair+inner layer unverified without real exported sample so SRV3 files report honest partial sealed; no text scheme). Counts apps 218, formats 352, supplied 143->144, text 153. CAT 165 (2026-12-21, Pedro order, not deployed): +Jeph-BF VPN 1.2.0/120 supplied SUPPLIED_STATIC (.jpt file + jpt:// text complete synthetic, real sample missing; embedded catalog 2 VLESS complete 0 sealed, no live endpoint/cloud, manual refresh with new APK) and +ARTHUR VPN 1.15.1/38 supplied existingBroker (sent 1.10.1/25; signed in-app update verified; free networks GET /v1/free + POST /v1/free/connect complete, 1 network/10 tunnel fields/0 sealed; coded Orange route needs the user's own activation code, not in catalog; no file/text/cloud). Counts apps 216->218, formats 351->352, supplied 141->143, text 152->153. CAT 164 same tanda (2026-12-21, Pedro order, not deployed): +CREEB VPN 50.6/56 supplied CONNECTED (card already counted remote:null, now live v3.6 7/280, 2154 leaves, 0 sealed while bypassActive; empty integrity token, Play Integrity seals it if bypass off; .crev synthetic complete, real sample missing; Firestore cloud ID connectable, no real ID yet) and +Ayaz Private VPN 1.0.1026/1026 supplied FILE_ONLY (.ayaz/.bagrani new, real sample 35 leaves 0 sealed, no live/text/cloud); ANY VPN 16kb-page-size/40 exact repeat revalidated (live v7.19 14/95, 2315 leaves, 0 sealed; .dtk synthetic, real sample missing); LinkLayer VPN 3.11.2/93 -> 3.12.3/96 update (.lnk VER6 + PROTECTED user-password layer, credentialFields password, sealed honest without it; live free 3 locations complete). Counts apps 216 (CREEB card already counted, Ayaz file-only), formats 349->351, supplied 139->141, text 152. CAT 164 same tanda (2026-12-20, Pedro order, not deployed): +Solid Tunnel VPN v1.0.8.8/9 (supplied CONNECTED live Version 5.54, 40/900, 20294 leaves, 0 sealed; .solid shared with NUR) and +BOOST 3.7.11/100112 (existingBroker guest/AES-RSA main+game+stream complete, 185 nodes, 3773 leaves, 0 sealed) as new cards, +Stark VPN Reloaded 8.4-rc/54 (supplied .stk already registered; same tanda static supplied card with the extracted phone copy only, tweaks v25.0 207/1980/0 sealed, live VMP-sealed, partial-honest "(Parcial)", manual copy updates only, apps 215->216, supplied stays 139); updates/revalidations: DeepTune-VPN v8/8 repeat partial 12 sealed, 24clan VPN Lite 7.5/71 repeat partial (.green file route, live updater emptied), STLRAY 1.1.47/47 update partial (old live 410, new sealed native identity), ProNeet VPN 27.11/96 update partial (usuario live complete, token blank), TeamHz Plus 16.2/162 update partial 98 sealed, Zam VIP NET 42.0/42 repeat complete, NUR TUNNEL VPN v1.0.8.8/138 repeat complete (parallel fields), MD PROXY VPN v1.0.8.8/29 repeat complete (.mdproxy file route); Exotic Tunnel Plus 1.8/18 recovered same tanda (supplied CONNECTED RENZ modo 0/1, live Version 17.7, 7/8, 93/93, 0 sealed; token only secretQuery env; .exotictunnelplus carrier + .rj fallback, exotictunnelplus:// text). Counts apps 212->215, formats 348->349, supplied 135->139, text 151->152. Earlier same tanda: +CrissenHz Servers 8.5/85 (paired TeamHz sources, partial 98 sealed), STM TUNNEL 5.0/5 (supplied, .stm + stm:// new, live 302 YouTube partial-honest), ANGELONET 5.0.0/100 + SilkRoad VPN 5.0.0/1930 (DTunnel gRPC complete); XUI Tunnel 6.0/6 exact repeat, untouched. Counts apps 208->212, formats 347->348, supplied 132->135, text 150->151. Earlier in CAT 164: five new complete live apps: VPN LURZAVIC 5.0.0/1935, TRY MOS 5.0.0/3 (card like conecta-http, not supplied), THE KING VPN 5.0.0/100 (DTunnel gRPC getConfigsV2), SSH T PROJECT 1.1.5/6018 + ZR CONECTA VPN 1.1.6/456 (VTunnel; shared vt://vtunnel:// text registered once), counts apps 203->208, formats 347, supplied 128->132, text 148->150. CAT 163 (2026-12-20): honest partials delivered labelled "(Parcial)" instead of blocked/mislabelled complete (Pedro order): shared strict partial validator for live/file/text/cloud, partial live catalogs cached, partial:true card metadata below; OneSSH 3.1.31/code131 OSX2 honest partial offline included, counts unchanged apps 203, formats 347, supplied 128, text 148. CAT 162: GTK VPN card visible but DISABLED (remote:null, Play Integrity sealed credentials, no bypass).

/** Cards whose live catalog is deterministically partial today, so
 * the app labels them "(Parcial)" before decoding. Conditional
 * partials (maya-tun-pro, edoz-tunnel-pro: complete live today,
 * sealed only if a field/source fails) and MKK (partial only when a
 * source fails) carry no static flag; their result isPartial labels
 * them. Disabled cards (docnet-vpn, gtk-vpn) carry none either.
 * mk-tunnel-vpn: live document always lacks local preset_configs.
 * kays-vpn: live catalog keeps requestable/metadata-only entries
 * unopened. 24clan-vpn-lite: live updater file emptied (HTTP 200,
 * 2 bytes, revalidated 2026-12-20); embedded v1.2 complete.
 * proneet-vpn: usuario source live complete, token source still
 * publishes only a blank line (build 96, CAT 164 same tanda).
 * stlray-vpn: old live source HTTP 410, new catalog sealed by
 * native device identity (1.1.47/code 47, CAT 164 same tanda).
 * stark-vpn-reloaded: static supplied card serving only the
 * extracted phone copy (v25.0, 2026-12-21), not a live download;
 * updates only when a new copy is installed manually. */
export const PARTIAL_CATALOG_IDS = Object.freeze([
  "mm-tunnel","katiba-vpn","teamhz-plus","shield-tunnel",
  "bee-vpn","deeptune-vpn","at-net-vpn","reg-tunnel",
  "mk-tunnel-vpn","kays-vpn","stm-tunnel","24clan-vpn-lite","stlray-vpn","proneet-vpn","stark-vpn-reloaded",
  "singapore-plus-vpn","ksh-vpn",
]);
const partialCatalogIds=new Set(PARTIAL_CATALOG_IDS);
export const RECHECK_SECONDS = 15 * 60; // Version-only recovery; full download occurs on version change.

/** Monotonic deployment version. Bump this override for ANY metadata, icon
 * or provider enablement change, before the server rollout. */
export function activeCatalogVersion(env=process.env) {
  const configured=env.CLOUD_SERVER_VPN_CATALOG_VERSION;
  if(configured===undefined || configured==="")return CATALOG_VERSION;
  if(!/^[1-9][0-9]{0,8}$/.test(configured))throw Error("INVALID_CATALOG_VERSION");
  const number=Number(configured);
  if(!Number.isSafeInteger(number) || number<11)
    throw Error("CATALOG_VERSION_ROLLBACK");
  // Existing VPS installations may still pin version 11 or 12 in cloud.env.
  // Keep the effective version monotonic for new icon and roster metadata.
  return Math.max(number,CATALOG_VERSION);
}

const BASE_ITEMS = [
  // Original updater currently returns HTML "Site Unavailable", not a catalog.
  {id:"ar-pro-vpn",name:"AR PRO VPN",icon:"ar-pro-vpn.png",remote:null},
  {id:"thailand-vpn",name:"Thailand VPN",icon:"thailand-vpn.png",remote:"thailand-vpn"},
  {id:"kham-vpn",name:"KHAM VPN",icon:"kham-vpn.png",remote:"kham-vpn"},
  {id:"opentunnel-ssh",name:"OpenTunnel · Servidores SSH",icon:"opentunnel.png",remote:"opentunnel-ssh"},
  {id:"md-proxy-vpn",name:"MD PROXY VPN",icon:"md-proxy-vpn.png",remote:"md-proxy-vpn"},
  {id:"xxpicore-tunnel",name:"XXPICore Tunnel",icon:"xxpicore-tunnel.png",remote:"xxpicore-tunnel"},
  {id:"catnet-vpn",name:"CATNET VPN",icon:"catnet-vpn.png",remote:"catnet-vpn"},
  {id:"litron-vpn",name:"LITRON VPN",icon:"litron-vpn.png",remote:"litron-vpn"},
  {id:"litron-pro-vpn",name:"Litron Pro VPN",icon:"litron-pro-vpn.png",remote:"litron-pro-vpn"},
  {id:"speigo-vpn-configs",name:"SpeiGo VPN · Configuraciones",icon:"speigo-vpn.png",remote:"speigo-vpn-configs"},
  {id:"speigo-vpn-ssh",name:"SpeiGo VPN · Usuarios SSH",icon:"speigo-vpn.png",remote:"speigo-vpn-ssh"},
  {id:"genis-vpn",name:"Genis VPN",icon:"genis-vpn.png",remote:"genis-vpn"},
  {id:"speicers-turbo-vpn",name:"Speicers`Turbo VPN",icon:"speicers-turbo-vpn.png",remote:"speicers-turbo-vpn"},
  {id:"http-conexion",name:"HTTP Conexión",icon:"http-conexion.png",remote:"http-conexion"},
  {id:"namo-vpn",name:"NAMO VPN",icon:"namo-vpn.png",remote:"namo-vpn"},
  {id:"fnf-tunnel-bd",name:"FNF TUNNEL BD",icon:"fnf-tunnel-bd.png",remote:"fnf-tunnel-bd"},
  {id:"alsaher-vip",name:"ALSAHER VIP",icon:"alsaher-vip.png",remote:"alsaher-vip"},
  {id:"halcon-r-net",name:"HALCON RAMOS Conectividad",icon:"halcon-r-net.png",remote:"halcon-r-net"},
  {id:"ultra-tunnel",name:"Ultra Tunnel",icon:"ultra-tunnel.png",remote:"ultra-tunnel"},
  {id:"zig-tunnel",name:"ZiG Tunnel",icon:"zig-tunnel.png",remote:"zig-tunnel"},
  {id:"enaa-tunnel",name:"Enaa Tunnel",icon:"enaa-tunnel.png",remote:"enaa-tunnel"},
  {id:"alfaisal-tunnel-plus",name:"ALFAISAL Tunnel+",icon:"alfaisal-tunnel-plus.png",remote:"alfaisal-tunnel-plus"},
  {id:"izph-vpn-pro", name:"IZPH VPN PRO", icon:"izph-vpn-pro.png", remote:"izph-vpn-pro"},
  // Build 29 authenticated updater and complete 8.0.61 catalog verified; revalidated 2026-12-18 (same build 29, asset 3.0.22 14/280, generic recursive scan 1750/1750 fields, 0 sealed; anonymous updater probe 404, authenticated live not rechecked without operator secret).
  {id:"vip-snipher-pro", name:"VIP Snipher Pro", icon:"vip-snipher-pro.png", remote:"vip-snipher-pro"},
  {id:"netcol-vpn", name:"Netcol VPN", icon:"netcol-vpn.png", remote:"netcol-vpn"},
  {id:"wolf-custom-vpn", name:"Wolf Custom VPN", icon:"wolf-custom-vpn.png", remote:"wolf-custom-vpn"},
  {id:"jyfast-vpn-ultra", name:"JyFast VPN Ultra", icon:"jyfast-vpn-ultra.png", remote:"jyfast-vpn-ultra"},
  // Build 436 (4.3.6) revalidated 2026-12-18: same free.tunneldoom.space source/keys, live Version 560, 398 servers, 5174/5174 fields, 0 sealed, generic scan.
  {id:"tunneldoom-vpn", name:"TunnelDOOM VPN", icon:"tunneldoom-vpn.png", remote:"tunneldoom-vpn"},
  // Unpacked build 76 updater: real response and complete methods catalog verified.
  {id:"ha-tunnel-plus", name:"HA Tunnel Plus", icon:"ha-tunnel-plus.png", remote:"ha-tunnel-plus"},
  {id:"mtm-tunnel-lite", name:"MTM Tunnel Lite", icon:"mtm-tunnel-lite.png", remote:"mtm-tunnel-lite"},
  {id:"mnr-tunnel-plus", name:"MNR TUNNEL PLUS", icon:"mnr-tunnel-plus.png", remote:"mnr-tunnel-plus"},
  {id:"bd-net-vpn", name:"BD NET VPN", icon:"bd-net-vpn.png", remote:"bd-net-vpn"},
  // Live catalog revalidated 2026-12-18 (build 24 v1.11.06.4, POST /api/auranetv2/, Version 2.31, 12 servers, 693 networks; 510/510 fields, 0 sealed).
  {id:"aura-net-vpn", name:"Aura Net VPN", icon:"aura-net-vpn.png", remote:"aura-net-vpn"},
  {id:"apna-vpn", name:"APNA VPN", icon:"apna-vpn.png", remote:"apna-vpn"},
  // CAT 164 same tanda: exact repeat of registered 16kb-page-size/40;
  // live revalidated v7.19, 14 servers/95 networks, 2315 leaves, 0 sealed.
  {id:"any-vpn", name:"ANY VPN", icon:"any-vpn.png", remote:"any-vpn"},
  {id:"speicers-pro-vpn", name:"Speicers Pro VPN", icon:"speicers-pro-vpn.png", remote:"speicers-pro-vpn"},
  {id:"tx-tunnel", name:"Tx Tunnel", icon:"tx-tunnel.png", remote:"tx-tunnel"},
  // Live catalog revalidated 2026-12-18 (build 58, Version 4.11, 34 servers, 866 networks; 471/509 fields open, 38 sealed, partial honest).
  {id:"mm-tunnel", name:"MM Tunnel", icon:"mm-tunnel.png", remote:"mm-tunnel"},
  // CAT 164 same tanda (50.6/56): supplied CONNECTED, live v3.6 7/280,
  // 2154 leaves, 0 sealed while server bypassActive (empty integrity
  // token); Play Integrity seals the live route if bypass is turned off.
  {id:"creeb-vpn", name:"CREEB VPN", icon:"creeb-vpn.png", remote:null},
  // Live catalog revalidated 2026-12-18 (repetition of build 1, Version 4.8.7, 12 servers, 254 networks; 736/736 data fields open, 0 sealed; UDP picker 2 servers).
  {id:"abowaged-vpn", name:"AboWaged VPN", icon:"abowaged-vpn.png", remote:"abowaged-vpn"},
  {id:"7net-vpn", name:"7NET VPN", icon:"7net-vpn.png", remote:"7net-vpn"},
  // Live catalog validated 2026-11-19 (Version 3304, 90 servers, 334 networks).
  {id:"gcp-vpn", name:"GCP VPN", icon:"gcp-vpn.png", remote:"gcp-vpn"},
  // Live catalog validated 2026-11-20 (Version 3304, 90 servers, 334 networks; blob byte-identical to gcpvpn2026).
  {id:"netflux-vpn", name:"NetFlux VPN", icon:"netflux-vpn.png", remote:"netflux-vpn"},
  // Live catalog validated 2026-11-22 (Version 1.3.41, 27 servers, 376 tweaks).
  {id:"maya-tun-pro", name:"MAYA TUN PRO", icon:"maya-tun-pro.png", remote:"maya-tun-pro"},
  // Live catalog validated 2026-11-22 (Version 159, 10 servers, 151 networks).
  {id:"pm-tunnel-lite", name:"PM Tunnel Lite", icon:"pm-tunnel-lite.png", remote:"pm-tunnel-lite"},
  // Live catalog validated 2026-11-22 (Version 4.6, 172 free servers, 137 payloads).
  {id:"am-tunnel-lite", name:"AM Tunnel Lite", icon:"am-tunnel-lite.png", remote:"am-tunnel-lite"},
  // Live catalog validated 2026-11-23 (config_version 1, 19 countries, 177 servers, 0 VIP).
  {id:"winzap-vpn", name:"HTTP WinzapVPN", icon:"winzap-vpn.png", remote:"winzap-vpn"},
  // Live catalog validated 2026-11-24 (Version 1.0.49, 5 servers, 78 networks).
  {id:"ways-tunnel", name:"Ways Tunnel", icon:"ways-tunnel.png", remote:"ways-tunnel"},
  // Live catalog validated 2026-11-24 (Version 7.34, 90 servers, 792 networks).
  {id:"bshield-net", name:"B SHIELD NET", icon:"bshield-net.png", remote:"bshield-net"},
  // Live catalog validated 2026-11-25 (catalog_version 64, 3 servers, 18 configs; plain HTTP, dedicated downloader).
  {id:"msy-vpn", name:"MSY VPN Tunnel", icon:"msy-vpn.png", remote:"msy-vpn"},
  // Live catalog validated 2026-11-25 (Version 9.9.72, 4 servers).
  {id:"alsaherfree", name:"AlsaherFree", icon:"alsaherfree.png", remote:"alsaherfree"},
  // Live catalog validated 2026-11-25 (Version 1.0.102, 9 servers all premium, 1077 networks, 201 payloads).
  {id:"pulse-tunnel", name:"PULSE TUNNEL VPN", icon:"pulse-tunnel.png", remote:"pulse-tunnel"},
  // Live catalog revalidated 2026-12-18 (Version 2.8, 3 servers, 63 networks, 348/348 fields, 0 sealed).
  {id:"irfan-vpn", name:"IRFAN VPN V3", icon:"irfan-vpn.png", remote:"irfan-vpn"},
  // Live catalog revalidated 2026-12-18 (Version 1.13, 95 servers, 236 networks; same 21 values stay sealed, partial honest).
  {id:"katiba-vpn", name:"Katiba VPN", icon:"katiba-vpn.png", remote:"katiba-vpn"},
  // Live catalog validated 2026-11-25 (Version 436, 16 profiles; gRPC + server secret).
  {id:"dtunnel-vpn", name:"DTunnel VPN", icon:"dtunnel-vpn.png", remote:"dtunnel-vpn"},
  {id:"conecta-http", name:"Conecta HTTP", icon:"conecta-http.png", remote:"conecta-http"},
  // CAT 164: TRY MOS 5.0.0/code 3, DTunnel gRPC like conecta-http
  // (catalog v1341, 9 profiles, 0 sealed); card only, not supplied.
  {id:"trymos", name:"TRY MOS", icon:"trymos.png", remote:"trymos"},
  // CAT 164 update 1.1.47/code47: old live source HTTP 410, new
  // catalog sealed by native device identity; honest partial
  // (Parcial), live NOT verified. Was 1.1.36 rev 150086, 76 servers.
  {id:"stlray-vpn", name:"STLRAY", icon:"stlray-vpn.png", remote:"stlray-vpn"},
  // Live catalog validated 2026-11-27 (Version 17.9, 1 server,
  // 24 networks).
  {id:"thaivpn-connect", name:"ThaiVPN Connect", icon:"thaivpn-connect.png", remote:"thaivpn-connect"},
  // Live catalog validated 2026-11-27 (Version 5.8, 6 servers all PREMIUM, 13 networks).
  {id:"exoticfast-vpn", name:"ExoticFast VIP", icon:"exoticfast-vip.png", remote:"exoticfast-vpn"},
  // Live catalog revalidated 2026-12-18 (Version 20.14, 35 servers all free, 293 tweaks, 3929/3929 fields open).
  {id:"asl-tunnel", name:"ASL TUNNEL", icon:"asl-tunnel.png", remote:"asl-tunnel"},
  // Live catalog validated 2026-11-27 (VPNGate public feed — the app's own
  // free-server browser; 98 servers, 95 on same-day re-run). The app's own
  // VPS catalog is blocked (HTTP 401, Firebase App Check token required);
  // this card serves the VPNGate feed only.
  {id:"sentinel-tunnel", name:"Sentinel Tunnel", icon:"sentinel-tunnel.png", remote:"sentinel-tunnel"},
  // Live catalog validated 2026-11-28 (Version 1.0.0, 1,233 servers, 63 configs
  // at 08:28; 1,216 servers on re-run at 11:10 - the live feed churns daily).
  {id:"v2ray-injector", name:"V2Ray Injector", icon:"v2ray-injector.png", remote:"v2ray-injector"},
  // Live snapshot validated 2026-11-28 (rotating public feed, no catalog
  // version, no snapshot timestamp; 40 profiles, all Shadowsocks,
  // parsed 500 / rejected 57; identical 40 on re-run 11:12). A later re-fetch
  // returns a different 40 - the app's own behaviour, not an error.
  {id:"dgm-tunnel", name:"DGM Tunnel", icon:"dgm-tunnel.png", remote:"dgm-tunnel"},
  // Live catalog validated 2026-11-28 (plain-text feed, no catalog
  // version, no snapshot timestamp; HTTP 200, 1,639 B, 7 arjienx:// links,
  // all 7 decoded: 1 real profile [JP] TNT No Load + 6 backend templates
  // custom/dnstt/slipstream x gtm/pisowifi; 0 servers with user/password,
  // so the complete and redacted copies are the same document).
  // Revalidated 2026-12-07 (CAT 110, feed migrated to CST1): 12 lines,
  // 11 arjienx://C1 links decode (6 templates + 5 real profiles), 1 sealed
  // (line 8, excluded); the feed rotates.
  {id:"custom", name:"Custom", icon:"custom.png", remote:"custom"},
  // Live catalog validated 2026-11-30 (Version 11.142, 32 free servers,
  // 1712 payloads; 0 encoded values remain. Per-server credentials are
  // empty in the catalog and are auto-filled from the top-level shared
  // Username/Password by the server decoder - Pedro's decision
  // 2026-11-29; per-server credentials already set are preserved).
  {id:"tss-tunnel", name:"TSS TUNNEL", icon:"tss-tunnel.png", remote:"tss-tunnel"},
  // Live catalog validated 2026-12-03 (bundled MtkNEw 1.0.2: 12 servers,
  // 10 networks; live MTK URL verified by construction - live download not
  // yet confirmed from a normal network; 10 shanz fields stay sealed).
  {id:"creeb-tunnel", name:"CreebTunnel", icon:"creeb-tunnel.png", remote:"creeb-tunnel"},
  // Live catalog revalidated 2026-12-20 for 16.2/code 162 (v396, 42 servers + users v406, 1 user;
  // PARTIAL: 98 sealed AEAD field values - ENCRYPTED_FIELDS_PENDING).
  {id:"teamhz-plus", name:"TeamHz Plus", icon:"teamhz-plus.png", remote:"teamhz-plus"},
  // CAT 164: CrissenHz Servers 8.5/code 85, TeamHz white-label on the
  // same paired sources (Version 396, 42 servers + 1 user, 647 fields,
  // 98 sealed -> partial honest, "(Parcial)" label). .sks/hexsecure://
  // already registered, not duplicated. CAT 168: 8.8/code 88 field
  // layer deobfuscated (GenCompat static keys, AES-128-CBC + Caesar +
  // xorshift crypt), live 98/98 open, 0 sealed, complete; card leaves
  // PARTIAL_CATALOG_IDS in this tanda (not deployed).
  {id:"crissenhz-servers", name:"CrissenHz Servers", icon:"crissenhz-servers.png", remote:"crissenhz-servers"},
  // Disabled 2026-12-20 (CAT 162, Pedro order): visible card, no live
  // decode. The GTKX list has no credentials; per-server credentials are
  // sealed by Play Integrity on /connect. .gtk file route stays active.
  {id:"gtk-vpn", name:"GTK VPN", icon:"gtk-vpn.png", remote:null},
  {id:"xhypher-tunnel-pro", name:"Xhypher Tunnel Pro", icon:"xhypher-tunnel-pro.png", remote:"xhypher-tunnel-pro"},
  // Official endpoint returns HTML; a valid signed OTA response is still required.
  {id:"ut-loop-pro-vpn", name:"UT Loop Pro VPN", icon:"ut-loop-pro-vpn.png", remote:null},
  {id:"turbomx-vpn", name:"TurboMX VPN", icon:"turbomx-vpn.png", remote:"turbomx-vpn"},
  {id:"superflash-vpn", name:"SuperFlash VPN", icon:"superflash-vpn.png", remote:"superflash-vpn"},
  {id:"rmp-tunnel-pro", name:"RMP TUNNEL PRO", icon:"rmp-tunnel-pro.png", remote:"rmp-tunnel-pro"},
  // Live catalog validated 2026-11-22 (Version 10.4, 40 free servers, 1255 payloads; blob byte-identical to live RMPPRO).
  {id:"rmp-tunnel-lite", name:"RMP TUNNEL LITE", icon:"rmp-tunnel-lite.png", remote:"rmp-tunnel-lite"},
  {id:"rjc-tunnel-pro", name:"RJC TUNNEL PRO", icon:"rjc-tunnel-pro.png", remote:"rjc-tunnel-pro"},
  // CAT 164 same tanda, build 96 (27.11): usuario updater live
  // complete (Version 1.0.1, 26 servers, 0 sealed), token updater
  // still only a blank line -> paired fetch, partial honest
  // "(Parcial)" until token publishes; counts unchanged.
  {id:"proneet-vpn", name:"ProNeet VPN", icon:"proneet-vpn.png", remote:"proneet-vpn"},
  {id:"onspace-vpn", name:"OnSpace VPN", icon:"onspace-vpn.png", remote:"onspace-vpn"},
  {id:"mx-tunnel-pro", name:"Mx Tunnel PRO", icon:"mx-tunnel-pro.png", remote:"mx-tunnel-pro"},
  {id:"megatunnel", name:"MegaTunnel", icon:"megatunnel.png", remote:"megatunnel"},
  {id:"http-internet-infinito", name:"HTTP Internet Infinito", icon:"http-internet-infinito.png", remote:"http-internet-infinito"},
  {id:"freedom-vpn", name:"FreedomVPN", icon:"freedom-vpn.png", remote:"freedom-vpn"},
  {id:"focus-vpn-cloud", name:"Focus VPN Cloud", icon:"focus-vpn-cloud.png", remote:"focus-vpn-cloud"},
  // Build 370 resources require an official session; API rejects this environment.
  {id:"eut-vpn", name:"EUT VPN", icon:"eut-vpn.png", remote:null},
  {id:"v2ray-tunnel-plus", name:"V2ray Tunnel Plus", icon:"v2ray-tunnel-plus.png", remote:"v2ray-tunnel-plus"},
  // Build 205 (20.5) live catalog CONNECTED via supplied (Version 7.3
  // rev73, 54 servers + 1065 tweaks, 12706/12706 fields, 0 sealed);
  // the build 128 updater 404 is history.
  {id:"tunelguard-vpn", name:"TunelGuard VPN", icon:"tunelguard-vpn.png", remote:"tunelguard-vpn"},
  {id:"http-wakko", name:"HTTP Wakko", icon:"http-wakko.png", remote:"http-wakko"},
  {id:"http-socketclay", name:"HTTP SocketClay", icon:"http-socketclay.png", remote:"http-socketclay"},
  {id:"tunneltweak", name:"Tunneltweak", icon:"tunneltweak.png", remote:"tunneltweak"},
  {id:"http-jireh", name:"HTTP Jireh", icon:"http-jireh.png", remote:"http-jireh"},
  {id:"http-fenixvpn", name:"HTTP FenixVPN", icon:"http-fenixvpn.png", remote:"http-fenixvpn"},
  {id:"austroplus-vpn", name:"AustroPlus VPN", icon:"austroplus-vpn.png", remote:"austroplus-vpn"},
  {id:"ac-tunnel-vpn", name:"AC TUNNEL VPN", icon:"ac-tunnel-vpn.png", remote:"ac-tunnel-vpn"},
  // CAT 164 revalidation 2026-12-20 (v1.0.8.8/code 138, same build):
  // live Version 5.54, 40 servers / 900 networks, 4,862/4,862 fields
  // open, 0 sealed (bundled 3.95, 56/859, 4,513/4,513); fields now
  // open in parallel (workers=4) inside the 120 s catalog budget.
  {id:"nur-tunnel", name:"NUR TUNNEL VPN", icon:"nur-tunnel.png", remote:"nur"},
  {id:"24clan-green", name:"24clan VPN Green", icon:"24clan-green.png", remote:"24clan-green"},
  {id:"hx-tunnel", name:"HX Tunnel VPN", icon:"hx-tunnel.png", remote:"hx-tunnel"},
  {id:"mkk-hyper", name:"MKK Hyper VPN", icon:"mkk-hyper.png", remote:"mkk-hyper"},
  {id:"ksh-vpn", name:"KSH VPN", icon:"ksh-vpn.png", remote:"ksh-vpn"},
  {id:"my-tunnel-proxy", name:"My Tunnel Proxy", icon:"my-tunnel-proxy.png", remote:"my-tunnel-proxy"},
  {id:"robust-tunnel", name:"Robust Tunnel VPN", icon:"robust-tunnel.png", remote:"robust-tunnel"},
  {id:"trv-tunnel", name:"TRV TUNNEL", icon:"trv-tunnel.png", remote:"trv-tunnel"},
  {id:"4u-tunnel-lite", name:"4U TUNNEL LITE", icon:"4u-tunnel-lite.png", remote:"4u-tunnel-lite"},
  // The supplied inventory connects this card to its authenticated updater.
  {id:"dtunnel-mod", name:"DTunnel Mod", icon:"dtunnel-mod.png", remote:null},
  // Live catalog validated 2026-11-14 (v5.43, 29 servers, 105 tweaks).
  {id:"royal-tunnel", name:"Royal Tunnel VPN", icon:"royal-tunnel.png", remote:"royal-tunnel"},
];
const suppliedById=new Map(SUPPLIED_CATALOG_ITEMS.map(item=>[item.id,item]));
const ITEMS=Object.freeze([
  ...BASE_ITEMS.map(item=>suppliedById.has(item.id)?{...item,remote:suppliedById.get(item.id).remote}:item),
  ...SUPPLIED_CATALOG_ITEMS.filter(item=>!BASE_ITEMS.some(old=>old.id===item.id)),
]);

/** Public, ordered method identifiers used by the operator method-status controls. */
export const SERVER_VPN_METHODS = Object.freeze(ITEMS.map(({id,name}) => Object.freeze({id,name})));

const base = () => join(process.cwd(),"public","server-vpn-icons");
export function iconFor(id) {
  const item = ITEMS.find(x => x.id === id);
  if (!item) return null;
  return {id:item.id,...readCatalogIcon(base(),item.icon)};
}
export function catalog({availability=null,methodStates=null,version=activeCatalogVersion()}={}) {
  return {
    apiVersion:"v1",
    catalogVersion:version,
    recheckAfterSeconds:RECHECK_SECONDS,
    // Additive: old APKs only consume apps and ignore these optional fields.
    formatsSchemaVersion:1,
    formatDetection:FORMAT_DETECTION,
    formatCount:publicFormats().length,
    formats:publicFormats(),
    textSchemaVersion:1,
    textCount:publicTextFormats().length,
    textFormats:publicTextFormats(),
    onlineReferencesSchemaVersion:1,
    onlineReferenceCount:publicOnlineReferenceFormats().length,
    onlineReferenceFormats:publicOnlineReferenceFormats(),
    apps: ITEMS.map(x=>({
      id:x.id,
      name:x.name,
      methodRevision:Number.isSafeInteger(methodStates?.[x.id]?.methodRevision) && methodStates[x.id].methodRevision>=0 ? methodStates[x.id].methodRevision : 0,
      maintenance:methodStates?.[x.id]?.maintenance===true,
      ...(partialCatalogIds.has(x.id)?{partial:true}:{}),
      iconSha256:iconFor(x.id).sha256,
      iconMimeType:iconFor(x.id).mimeType,
      // No decode button for a provider until its remote broker is enabled.
      decodeEnabled:methodStates?.[x.id]?.maintenance===true ? false :
        ["halcon-r-net","vip-snipher-pro","alfaisal-tunnel-plus","kays-vpn","free-acess","techplug-vpn","singapore-plus-vpn","http-conexion"].includes(x.remote) ?
        providerEnabled(x.remote) && (availability?.[x.id] ?? true) :
        x.remote==="nur" ? (availability?.["nur-tunnel"] ?? process.env.CLOUD_NUR_FETCH_ENABLED==="true") :
        Boolean(x.remote) && (x.id!=="dtunnel-mod"||suppliedProviderConfigured(x.id)) &&
        (availability?.[x.id] ?? (catalogDefaultEnabled(x.id)&&process.env.CLOUD_SERVER_VPN_ENABLED==="true")),
    })),
  };
}
