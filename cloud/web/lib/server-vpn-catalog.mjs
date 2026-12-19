/** Public catalog presentation only: no provider credentials or vendor endpoints. */
import {join} from "node:path";
import {readCatalogIcon} from "./catalog-icons.mjs";
import {publicFormats,FORMAT_DETECTION} from "./file-format-catalog.mjs";
import {publicTextFormats,publicOnlineReferenceFormats} from "./text-format-catalog.mjs";
import {providerEnabled} from "./server-vpn-provider.mjs";
import {SUPPLIED_CATALOG_ITEMS,suppliedProviderConfigured} from "./supplied-integrations.mjs";
import {catalogDefaultEnabled} from "./catalog-provider-policy.mjs";

export const CATALOG_VERSION = 147; // CAT 147 (2026-12-18): Tour VPN 1.4/code 4 (com.najdev.tourvpn) NEW complete CONNECTED - live Version 1.0.167, 8 servers/211 networks, 533/533 fields, 0 sealed, Play Integrity disabled server-side, no catalog download needed; .tour + tourtweak:// registered synthetic, real sample/link pending, no cloud. NOYPI VPN 1.8/code 18 (org.noypivpn.xyz) NEW complete CONNECTED - live private GitHub update.js, 1 server/1 network, 18/18 fields, 0 sealed; .noypivpn C8 override + noypivpn:// registered synthetic, real sample/link pending, no cloud, operator env SPDECODE_NOYPI_GITHUB_TOKEN required at deploy. AC TUNNEL VPN 1.5/code 15 manifest/expediente updated, still NOT connected (live 404; Pedro sent com.mxdev.tunnel data which is a different app Mx-Build36 with no catalog, seed 1/1 35/35 in channel ZIP, need com.boss.actunnelvpn data). Flex Net V phone data: live catalog present but Android Keystore sealed, channel ZIP with bundled 7/184 complete, export configs in-app for live cleartext, no card. Counts 186->188 apps, 332->334 formats, 110->112 supplied, 122->124 text. CAT 146 (2026-12-18): Lets VPN Go 1.7/code 17 (smith.vpn.ko.ni.pro) REPEAT revalidated complete - live Version 655, 43 servers/196 networks, 1490/1490 fields, 0 sealed; generic recursive scan, .letsvpngo C8 override + honest partial, .js/.rj + letsvpngo:// synthetic, real sample/link pending, no cloud. Safe Tunnel Vpn 1.5/code 15 (com.safetunnelvpn.app) NEW app complete CONNECTED - live Version 1.3.54, 40/377, 2326/2326, 0 sealed via historical full token (app 1.5 token truncates body at 20000 chars server-side); .rlb/.mhr registered + safetunnelvpn:// text, synthetic, real sample/link pending, no cloud. Cloud Custom 2.0.0/code 2 (org.cloudcustom.com) NEW app complete CONNECTED - live two private GitHub listings, 11 public configs + 10 servers, 16/16 entries, 840 leaf fields, 0 sealed; .cld + cld. text registered, synthetic, real sample/code pending; gh-/dp-/jsonblob cloud not connected (no real ID); operator env SPDECODE_CLOUD_CUSTOM_GITHUB_TOKEN required at deploy. Flex Net V 2.5/build 55 (com.flexnetmrx.tunnel) existing decoder updated, PARTIAL honest - bundled FBS1 complete 7 servers, 184/184, 0 sealed; live catalog device-attestation/local only, no card, Pedro to send catalog via channel; .flex/flex:// synthetic, real sample/link + cloud ID pending. MSY VPN CUSTOM 11.4.6/156 (com.msyvpn.custom) + MSY VPN LITE 11.4.6/156 (com.msyvpn.lite) + MSY VPN TUNNEL 11.4.7/157 (com.stunnel.dev) same msy-vpn card updated complete (decoder from Tunnel 157, Custom/Lite expedientes/tests kept, no duplicate card) - live v97, 2/19, 191/191, 0 sealed, udpx + z_fi/z_rr preserved, generic scan + honest partial on msy-vpn/s-tunnel, s-tunnel supplied 147->157 and raw-bytes bridge fix; no registrable file/text, community cloud not connected. AC TUNNEL VPN received PARTIAL, NOT integrated (live 404, no overlay; Pedro to send catalog via channel). Counts 184->186 apps, 329->332 formats, 108->110 supplied, 120->122 text. CAT 145 (2026-12-18): OSP TUNNEL 3.7/code 37 (xyz.osptunnel.org) REPEAT revalidated complete - live Version 41.51, 74 servers/615 networks, 4704/4704 fields, 0 sealed; generic recursive scan, honest partial, .osp/osptunnel:// synthetic, real sample pending, no cloud. VIP SNIPHER PRO 2.9/code 29 (dev.renz.soft.vipsnipherpro) REPEAT revalidated - asset Version 3.0.22, 14/280, 1750/1750, 0 sealed; generic recursive scan, honest partial; authenticated live not rechecked without operator secret (anonymous 404 expected), .vipsnipherpro/vipsnipherpro:// synthetic, real sample pending, no cloud. TCx Tunnel Plus 1.0.15/code 115 (org.tcx.tunnel.plus) REPEAT partial honest FILE_ONLY - live catalog dead HTTP 404 twice, no card; .tcx/tcxtunnelplus:// synthetic, real sample pending, no cloud; generic recursive scan data-only. B SHIELD NET 2.9/code 29 (xyz.bshieldnet.org) REPEAT revalidated complete - live Version 7.34, 90/792, 4891/4891 fields, 0 sealed; generic recursive scan, .bshield C8 override + bshieldnet:// dispatch, synthetic, real sample pending, no cloud. Counts unchanged 184 apps/329 formats/108 supplied. CAT 144 (2026-12-18): MNR TUNNEL PRO 3.2 (com.mnrtunnel.udp code 36) NEW app complete - live GET raw.githubusercontent mnrprojson, Version 62.00, 17 servers/30 HTTP+83 SSL networks, 317/317 fields, 0 sealed; supplied 107->108, apps 183->184, formats 329 unchanged (no registrable file suffix, synthetic file verified, real sample pending; no own text/cloud). ASL TUNNEL VPN 3.0/code 3 REPEAT revalidated with corrections - live Version 20.14, 35/293, 3929/3929, 0 sealed, generic scan + data-only; .asl native key fixed to hex-decoded bytes and password gate wired (credentialFields password), real .asl sample pending, asl:// cloud not registered; icon corrected to ASL art. AboWaged VPN 1.0/code 1 REPEAT complete - live Version 4.8.7, 12/254, 736/736 data fields, 0 sealed, UDP picker 2 servers; generic scan + data-only + honest partial reporting; .awg synthetic, real sample pending. MNR TUNNEL PLUS 3.7/code 37 existing card updated complete - live Version 19.2, 31/101, 737/737, 0 sealed; asset 13.9 13/94 507/507; generic scan + sealed reporting, .stp label/agent 3.7, PLUS icon; .stp real sample and mnrtunneludp:// real reference pending. REG Tunnel VPN v1.11.27.1/code 102 existing card updated, template-partial honest - rotated endpoint/keys confirmed in binary, live Version 3.96, 22/573, 172/175 fields, 3 Networks[0] template sealed reported; asset 3.62 24/566 now in repo; generic scan in catalog and .reg, real .reg sample pending. MO TUNNEL 1.0.25/code 25 received partial, NOT integrated (live 404, no file/text route). CAT 143 (2026-12-18): 90NET VPN 3.0 (com.ninetynetvpn.org code 30) NEW app complete - live GET raw.githubusercontent 90netold.js, Version 4.0.64, 37 servers/115 networks, 1820/1820 fields, 0 sealed; .90net registered (formats 328->329, supplied 106->107, apps 182->183), synthetic verified, real sample pending, 90net:// cloud not registered. RNV Tunnel VPN v1.11.27.1/code 103 existing card updated complete - rotated endpoint/keys confirmed in binary, live Version 4.33, 27/503, 220/220, 0 sealed; asset 3.62 24/566 with 3 template fields in decryptionStatus; .rnv synthetic, real sample pending. AT NET VPN v1.11.27.1/code 106 REPEAT revalidated - live Version 6.23, 40/577, 274/277, 3 Networks[0] template fields sealed reported; asset 3.62 24/566 now in repo; .atnet synthetic, real sample pending. TunnelDOOM VPN 4.3.6/code 436 existing card updated complete - live Version 560, 398 servers, 5174/5174 fields, 0 sealed, generic recursive scan with partial reporting; .sks label 4.2.4-4.3.6, real sample pending. CAT 142 (2026-12-18): OpenTunnel 1.1.1/code 61 REPEAT revalidated (base.apk byte-identical, no new card; .tnl file, no text scheme, live SSH 6 servers/0 networks 0 sealed, real .tnl sample pending). SSH account creation re-verified live: provider registers client-invented pair, official and broker spdecode- forms 6/6 created; repeat generate for existing username returns result error internal_error with echoed username, merge now marks credentialsMissing instead of serving an unregistered password. Formats/supplied/apps unchanged. CAT 141 (2026-12-18): Big Boss VPN BigBoss_3 (co.strongteam.jimztah code 32) NEW app FILE_ONLY complete - live GET /api/bigboss/?appcode= HTTP 404 verified, asset Version 1.26, 1 server/9 networks, 72/72 fields, 0 sealed; .big registered, no live card. Bottle Tunnel VIP v1.7 (co.strongteam.sshempire code 19) NEW app FILE_ONLY partial honest - live GET /api/bottletunnel/btv1.txt HTTP 404 verified, asset Version 1.01, 1/659, 10/10, 0 sealed; .bottle registered, no live card until endpoint answers 200. TSM King PRO v1.10.11.1 (co.strongteam.gwapovpn code 36) NEW live card complete - GET anuambiav2ray.xyz/api/app, live Version 1.28, 62/748, 1832/1832, 0 sealed; .tsm already registered C0. Aura Net VPN v1.11.06.4 (civ.snipher.v2ray code 24) existing card updated complete - endpoint rotated to POST /api/auranetv2/, keys unrotated, live Version 2.31, 12/693, 510/510, 0 sealed, generic scan. Formats 326->328, supplied 103->106, apps 181->182, synthetic verified, real samples pending. CAT 140 (2026-12-18): MT V2ray PRO v1.6 (dev.vpnempire.vpn code 16) NEW live card complete - GET /api/mtv2raypro/mtconfig.txt, live Version 2.15, 74 servers/742 networks, 1838/1838 fields, 0 sealed; .mtv2ray/.mtv2raypro already registered C0, no key rotation. StrongHold VPN Dark v1.11.23.1 (co.strongteam.dark code 50) NEW live card complete - POST /api/strongholdvpndark/, live Version 10.43, 23/420, 240/240, 0 sealed; .strong registered. Hassi Tunnel VPN Hassi v4 (co.strongteam.jimztahudp code 34) NEW live card complete - GET /api/hassi/hassi2.txt, live Version 11.4, 2/65, 302/302, 0 sealed; .htv registered. Formats 324->326, supplied 100->103, apps 178->181, synthetic verified, real samples pending. CAT 139 (2026-12-18): PTI PROXY VPN v18 (co.strongteam.pokzudp code 18) NEW live card complete - no prior card/supplied/icon/suffix; GET /api/pti/v1/ User-Agent PTI PROXY VPN, plain Base64 no marker, Argon2id m=8192, live Version 1.72, 19 servers/242 networks, 1749/1749 fields open, 0 sealed; .pti registered (formats 323->324), synthetic verified, real sample pending. Supplied 99->100, apps 177->178. CAT 138 (2026-12-18): SNY Tunnel v1.11.27.1 (civ.snipher.ssh code 44) NEW live card complete - no prior card/supplied/icon/suffix; POST /api/snytunnelnew/ hash=xsandokUpdatex, live Version 3.69, 5 servers/715 networks, 41/41 fields open, 0 sealed; .sny registered (formats 322->323), synthetic verified, real sample pending. Fix Tunnel VPN v3.01 (co.strongteam.miksocks2 code 39) NEW live card complete - GET /api/fixtunnel/v1/fixv2.txt, live Version 2.50, 17 servers/248 networks, 909/909 fields open, 0 sealed; .fix already registered, synthetic verified, real sample pending. Supplied 97->99, apps 175->177. CAT 137 (2026-12-18): RY Tunnel Lite v1.11.27.1 (co.strongteam.pokz code 25) NEW live card complete - no prior card/supplied/icon/suffix; new StrongTeam core method (Argon2id m=1024), POST /api/rytunnelnew/ hash=xsandokUpdatex, live Version 1.26, 15 servers/500 networks, 130/130 fields open, 0 sealed; real export suffix .rylite registered (formats 321->322, supplied 96->97), synthetic .rylite verified, real sample pending. One Shield Tunnel v1.11.27.1 (one.shield.tunnel code 82) rotated-key update of shield-tunnel, PARTIAL honest - new endpoint POST /api/oneshieldtunnelnew/ hash=xsandokUpdatexx, both format keys rotated, Argon2id m=1024 with build-79 pre-rotation fallback (old catalogs/assets/.ost still open), live Version 8.64, 33 servers/634 networks, 1,827/1,829 field envelopes open, 2 sealed reported in decryptionStatus; new icon/asset; real .ost sample pending. CAT 136 (2026-12-18): RH Tunnel Secure RHV1 (vpn.marvs.v2ray code 22) REPEAT complete - same build already integrated as marvs-v2ray/.bbtun, asset byte-identical; decoder refreshed to generic recursive field scan + stats (short V2rayUUID envelopes are real, no length exclusion; only the plain hex-64 SlowDNSKey lookalike excluded), live Version 3.34, 17 servers/232 networks, 1,562/1,562 field envelopes open, 0 sealed; real .bbtun sample pending. MM Tunnel v1.12.14.1 (co.strongteam.marvsudp code 58) rotated-key update, PARTIAL honest - new endpoint POST /api/mmtunnelnew/, Argon2id m=1024, new field key with pre-rotation fallback (old catalogs/assets/.mmt still open), live Version 4.11, 34 servers/866 networks, 471/509 field envelopes open, 38 sealed (Egypt subset + 3 fields, key not in the APK) reported in decryptionStatus; new icon/asset; real .mmt sample pending. T20-VPN v1.10.5.3 (vpn.marvs.ssh code 47) REPEAT complete - same build as marvs-ssh/.t20, asset byte-identical; generic recursive field scan + stats, .t20 inner fields opened, live Version 5.99, 31 servers/280 networks, 2,003 unique envelopes/2,009 locations, 0 sealed; real .t20 sample pending. FLY NET VPN FlynetV4 (co.strongteam.civ3udp code 112) NEW live card complete - was only the frozen C0 ultra.py .flynet/.flynetvpn route; real export suffix .fly registered (formats 320->321, supplied 95->96), GET /api/flynet/v1/ with User-Agent FLY NET VPN, live Version 2.19, 15 servers/232 networks, 699/699 fields open, 0 sealed; real .fly sample pending. CAT 135 (2026-12-18): BC Net Lite v1.11.27.1 (JetRoi build 15, co.strongteam.jetroi) - new .bcnet file extension alongside .bccnet (formats 319->320), generic recursive field scan (live Version 1.26, 15 servers/500 networks, 130/130 field envelopes open, 0 sealed), new icon/asset; real .bcnet sample still pending. Velmora VPN v1.12.14.1 (com.jx.sockshttp code 10) NEW live card - was only the frozen C0 ultra.py .vel route (pre-rotation keys, old /api/velmora/ now 403); rotated keys, POST /api/velmoravpnnew/, live Version 1.06, 8 servers/712 networks, 74/74 fields open, 0 sealed, .vel file route with pre-rotation fallback; real .vel sample pending. Mehaf VPN v1.0.9.20/code 15 FILE_ONLY->CONNECTED correction - live POST /api/mehaf/ hash=xsandokUpdateMehafx, live v6.56, 38 servers/758 networks, 1,462/1,462 fields open, 0 sealed; .mehaf Form A/B decoder, legacy mehafvpn.py kept. Fat Tunnel Lite Fat V1.12/code 12 REPEAT (base.apk byte-identical, catalog unchanged v2.881, 16/217, 702/702 fields open) - decoder refreshed to generic recursive field scan + stats, no registry change. Katiba VPN v1.11.06.1/code 14 REPEAT, still PARTIAL honest - live catalog grew server-side to Version 1.13, 95 servers/236 networks, 1,240/1,261 blob fields open, same 21 sealed values in 15 networks (15 CustomProxy + 3 Payload + 3 SNI, key not in APK) kept verbatim in decryptionStatus; field scan is now generic recursive (no whitelist). IRFAN VPN V3/code 7 REPEAT - .irfan file decoder now also decrypts inner fields recursively (was outer envelope only); live v2.8, 3/63, 348/348 fields, 0 sealed; real .irfan sample pending. CAT 134 (2026-12-18): Bee VPN v1.11.27.1 (co.strongteam.beevpn code 67) rotated-key update - new endpoint POST /api/beevpnnew/ with hash=xsandokUpdatexx (old hash gets 403 Invalid hash), rotated K1/K2 Argon2id memory=1024 KiB with pre-rotation fallback (build 65 files/catalogs still open); live catalog Version 1.59, 42 servers/674 networks, 348 envelope locations (328 unique), 316 unique open, 12 unique sealed at 32 locations (Networks[14] + Kazakhstan Networks[616-626]) reported in decryptionStatus, all other fields complete, nothing dropped (generic field scan, no whitelist); .bee file route unchanged (marker discriminator), no text scheme. VLX Tunnel VPN revalidated 2026-12-18 (same v1.11.24.2 build, APKS base/arm64 byte-identical): live v1.68, 30 servers/736 networks, 1,488 field envelopes scanned over every string (recursive scan, no field-name whitelist), 1,488/1,488 open, 0 sealed; bundled hex SlowDNSKey no longer misreported sealed; .vlx field decode recursive; real .vlx sample still pending. CAT 133 (2026-12-18): DRX TUNNEL inner hideJson layer fix - Servers/Networks fields (ServerCloudFront vless link, ServerIP/ServerHTTP/ProxyHost/Username/Password/ovpnCertificate, SNI/NetworkPayload/SquidProxy/NetworkFrontQuery/NetworkBackQuery/SSLSNI/SSLPayload) were returned still Base64/XXTEA-hidden inside the decrypted JSON; decoder now opens them in clear (FileUtils.showJson mirror: UTF-16 shift 4669 x2 + XXTEA DELTA 772515655, embedded key), non-blob values left as-is; real DRX4 sample verified complete with exporter passphrase (2 VLESS ServerCloudFront links clear, SquidProxy [Default], 0 sealed/blobs), tests 9. CAT 132 (2026-12-18): DRX TUNNEL 1.1 (com.drxtunnel.app code 2) new .drx file/text decoder, no live catalog, no card - DRX4 exporter-passphrase envelope (PBKDF2-HMAC-SHA256 600k + AES-256-GCM AAD=header33 + gzip JSON, complete Option 1 profile), DRX2/SKYVPN1 legacy passphrase (PBKDF2-HMAC-SHA1 200k), plain-JSON profiles; DRX1 installation-KeyStore and DRX3 paired-phone RSA wrap reported sealed-honest (0 fields); credentialFields password, stdin worker_bridge, cloud text DRX4:/DRX2:/SKYVPN1:; real DRX4 sample envelope verified, its exporter passphrase was not supplied so the sample remains sealed pending it; formats 318->319. CAT 131 (2026-12-18): Custom 1.4 build 525 CST1 rotation - flags byte after magic + rotated master-secret second table (seeds/first table/cert material unchanged), locked links append "." + base64url plain-JSON metadata preserved as linkMetadata; real .cst sample decodes complete (profile v6, 0 sealed), live feed 14/14 lines decode (146 fields, was 0/14 in CAT 111); build 475 fallback via HMAC, 455 format unchanged. CAT 130 (2026-12-18): AMBER CUSTOM 1.2.7 new build .rr generations - RR02 exporter-password (PBKDF2-HMAC-SHA256 150k, credentialFields password, stdin worker_bridge) + RR03 per-file key fetched from the app key server (ECDH P-256 + device ECDSA signature + HKDF wrap; server hands the key to any fresh identity, verified with a real RR03 sample: 42 profile fields + 6 envelope, 0 sealed); RR01 unchanged; no live catalog, no text scheme. CAT 129 (2026-12-17): clave rotada StrongTeam/Marvs - AT NET VPN v1.11.27.1 (catalog 6.22, 40 servers/577 networks, fields 274/277, 3 Networks[0] template fields in decryptionStatus), RNV Tunnel (4.32, 27/503, fields 220/220), REG Tunnel (3.95, 22/573, fields 172/175, same 3 template fields reported), JetRoi/BC Net Lite (1.24, 15/500, fields 130/130), Marvs SSH/T20 (5.96, 31/279, fields 2003/2003). Marker letter at Base64 index 3 + rotated keys (Argon2id memory=1024 KiB) with pre-rotation fallback; new *new endpoints for AT/RNV/REG/JetRoi; jetroi/marvs-ssh/reg-tunnel/rnv-tunnel-vpn leave PENDING_CATALOGS (enabled by default). CAT 128 (2026-12-17): HTTP WinzapVPN whitelist discarded session/ads/ad_ip_*/change_token and every other non-whitelisted bootstrap field; decoder now returns the complete bootstrap document (verified live: config_version 1, 14 countries, 125 servers). CAT 127 (2026-12-17): audit field-drop fixes - Ways Tunnel whitelist discarded every credential field (ServerIP/ServerUser/ServerPass/ProxyIP/SlowChave/TokenAuth/OpenVPNConfig/v2rayJson) from an already-decrypted catalog; now returns the complete document. DocNet configs preserve every original key. Custom sealed lines counted visibly in decryptionStatus instead of silently excluded. CAT 126 (2026-12-17): full-catalog audit fixes - Shield Tunnel catalog fields (Payload/SNI/V2rayConfig/...) were returned still K2-encrypted (3098 values); decoder now bulk-decrypts every unique envelope with argon2-cffi in parallel (Tx precedent), unresolved counted in decryptionStatus. Edoz Tunnel Pro: undecryptable VIP source no longer kills the whole catalog (prod catalog-worker-failure DECODE_FAILED); servers decode complete, VIP explicit VIP_DECRYPT_FAILED, result partial. CAT 125 (2026-12-17): prevention so FORMATS_ORDER_INVALID can never take the catalog down again - validatePublicFormats now sorts formats into canonical order (length desc, alphabetical) instead of throwing on file order (self-heal at runtime), new tests/file-formats-order.test.mjs asserts the shipped file-formats.json is canonically ordered and that shuffled input still validates sorted, and new catalog-integrity CI workflow runs that test on pushes to ci/unity-ads-online-qa (the deployed branch, which catalog-download-health/validate never covered). CAT 124 (2026-12-17): ROOT CAUSE of catalog download failing for all users since the CAT 115-119 deploy - CAT 117 inserted the "onessh" suffix out of order in content/file-formats.json (after "wsuiou"; order is length-desc then alphabetical), so validatePublicFormats threw FORMATS_ORDER_INVALID inside catalog() and BOTH routes (legacy op=10, chunk manifest op=19) returned 503. Reordered onessh before purple; verified catalog() generates 171 apps/318 formats and publishSnapshot succeeds. Chunked download re-enabled literal true in compose: APKs <=1.1.40 have no chunks->legacy fallback, so CAT 122/123 hard-off was terminal for chunk/background users. CAT 123 (2026-12-17): catalog still stalled at 0.00 MiB after CAT 122 deploy - chunked download now hard-off in compose (literal false, a stale VPS env CLOUD_CATALOG_CHUNKS_ENABLED=true could override the CAT 122 default and keep the broken chunk route live), provider-control lock contention no longer fails the legacy catalog route, and catalog ops 10/19/20 get sanitized status diagnostics. CAT 122 (2026-12-17): urgent catalog-download unstick for shipped APKs - chunked download disabled by default in compose, manifest returns CATALOG_CHUNKS_UNSUPPORTED and current APKs fall back to the legacy envelope with normalized <=192px icons; OneSSH https cloud recognition stays Android 1.1.41 built-in (catalog online references cannot carry it without breaking <=1.1.40 validators). CAT 121 (2026-12-17): fix catalog download stuck at 0.00 MiB after CAT 120 - recover stale provider-control lock left by a restarted writer, retire oldest snapshots instead of hard-failing manifest publication on disk quota, and surface chunk server failures as retryable 503 instead of terminal 400. CAT 120 (2026-12-17): fix catalog download rejection - remove the OneSSH https online reference added in CAT 118, which every shipped APK validator rejects (max 2 entries, HTTP Custom prefixes only, suffix hc), discarding the whole catalog; OneSSH cloud remains via explicit text forms and Android 1.1.41 built-in https recognition. CAT 119 (2026-12-17): version bump only, no new apps - forces catalog refresh after the catalog download fix (icons normalized to <=192px palette PNG, chunked resumable download by default) and the robots.txt app-ads.txt fix. CAT 118 (2026-12-17): OneSSH cloud links (explicit https://cloud.onessh.net/c/<code>, onessh-cloud:// app form and onessh://cloud/<code> shortened form; bare codes never claimed, ambiguous with HTTP Injector Cloud; HWID collected before the fixed-host broker fetch, fetched lock cached 10 min for password retries; real cloud sample verified). CAT 117 (2026-12-17): OneSSH 3.0 .onessh file/text decoder (no live catalog, no card; onessh:// + onex:// open links and onessh-lock:// OSX1 AES-256-GCM, optional exporter password; cloud codes not fetched; synthetic vectors only, no real sample yet). CAT 116 (2026-12-16): Ultra Tunnel 1.0.8.8 complete (existing live catalog card/provider reverified: remote v5.53, 42 servers, 900 networks, 4,882 fields, 0 sealed; embedded v3.95, 56 servers, 859 networks, 4,513 fields; .ultra/.ut/.ultratunnel file decoder now opens EVERY inner field via the app-dir decoder over the frozen C0 ultra.py route, which stays as fallback; exported framing = remote password + marker letter at index 3, internal + plain JSON also accepted; NO real exported .ultra sample yet, synthetic round-trip only). CAT 115 (2026-12-16): RequestLab X 14.84 .labx + HeXRay 1.0.0 .hexray file-only decoders (no live catalog, no cards; .hexray optional exporter password). CAT 114 (2026-12-13): Looktow VPN 1.0.9 (new supplied catalog; POST update.php with app params, ConfigVersion 339, 11 servers, 17 networks, 0 sealed) + Vex Tunnel 0.0.24 (vextunnel:// text variants 2/3 verified real, 4 share-password; cloud 8-char code via vextunnel://cloud/<code> broker; NO live catalog card - Play Integrity device-bound) + Tx Tunnel .txtunnel inner-field fix (real sample: 6 P17 fields now decrypted, audit 0, three routes). CAT 113 (2026-12-12): HANA PRO VPN 5.0 (new supplied catalog; live v7.6.3, 34 servers, 426 tweaks, 0 sealed; .hana file decoder verified against a real exported sample, 35 fields, inner mode-0 Payload decrypted; hana:// cloud link identified but not registered - the link alone does not contain the config and the vendor download is unverified). CAT 112 (2026-12-11): Batch 39 - AMBER CUSTOM 1.2.7 (new .rr file decoder; real .rr verified, 1 VLESS profile, 0 sealed; no live catalog) + HERODNSTT 7.95 (new .hdt file decoder; real .hdt sealed by exporter password, synthetic round-trip 15/15; live catalog exists but not reproduced from this VM, no broker/card) + Neutro VPN 2.6 (REPEAT: same package/format/keys as 1.5 build 6, existing decoder verified, no changes). CAT 111 (2026-12-09): Batch 37 decoders + icons only in the push commit; registry/engine wiring in a follow-up commit of the same CAT 111 - Geny 1.4.0 (new decoders; local WireGuard sharing + Dramenia video catalogue, 60 series; no VPN servers) + CONTINENT VPN 1.1.6 (new decoders; live catalog 7 servers, 6 usable, 2 payloads) + ACE Injector 20261203 (new decoders; live catalog 4 free SSH, .acei sample sealed by user password) + MTunnel (new decoders; .MX MTX2 sealed, no APK, no live catalog) + SN VPN 5.4.5 (new SNX1 file decoder + icon update; live catalog v2.0.28, 31 servers, real .sn sample verified) + Custom 1.4/525 (no file changes: CST1 decoder already in repo from CAT 110; 525 keys rotated, 0/14 live lines open). CAT 110 (2026-12-07): FNF VPN Pro 2.0 (new supplied catalog; live v1.1.57, 23 servers, 118 tweaks, 0 sealed; .fnf file decoder round-trip only, real .fnf sample pending; .fnf supplied FILE_ROUTE over the frozen C0 xor_family route, which stays as a fallback retry) + Custom 1.4 CST1 (update; build 475 format AES-256-CTR + HMAC-SHA256, Go native; live feed migrated to arjienx://C1 links, 12 lines, 11 decode, 1 sealed line 8 excluded; old .cst format still decodes) + Ultra Custom 15.18 (file-decoder update only; UAF3 + UAX1, real 15.18 sample verified, UAF2/XML backward compat kept; live catalog entry untouched, still v38) + VLX README one-liner (install-sub now works after the CAT 109 Tx fix). CAT 109 (2026-12-07): Edoz Injector (new supplied catalog; live v1.71, 15 servers, 30 tweaks, 0 sealed; .zoba file decoder round-trip only, real .zoba sample pending) + VLX Tunnel VPN v1.11.24.2 (update; live v1.54 via POST api/vlxnew/, 31 servers, 715 networks, 1,315 fields, 0 sealed; .vlx file decoder round-trip only, real .vlx sample pending; v2rayng:// install-sub hostname form fixed in Tx parser). CAT 108 (2026-12-07): Amber V2Ray 1.8.0 (file .amberv2ray only, no live catalog - repo noelrubio143/ambernew returned 404/403; 2 real files verified, AES-256-GCM; no amberv2ray:// scheme) + HTTP Injector 7.0.0 .ehi v2 decoder landed in 801aa39a (pure-Python native RE; 3/3 real .ehi verified, 132/132 fields; old decoder untouched, .ehi v1-v6 still decode). CAT 107 (2026-12-06): CreebTunnel 2.6 (new catalog; live MTK URL verified by construction, bundled MtkNEw 1.0.2, 12 servers + 10 networks; live download not yet confirmed from a normal network; 10 shanz fields stay sealed) + TeamHz Plus 16.1 (new catalog, partial fields; live v393, 42 servers + users v406, 1 user; hexsecure:// codec verified 6/6; 98 sealed AEAD field values) + GTK VPN 1.0.1708 (new catalog; live, 80 servers, 50 free + 30 premium, all fields plaintext) + LONGX2 VPN 4.1 (file .fj + text longx2:// only, no live catalog - repo empty since 2026-09-04; 3 real .fj + 1 real longx2:// verified; no icon found on Play) + Fx Tunnel 4.8 fix (Username/Password XXTEA blob now decrypted to tanginaka/tanginaka) + BeeVPN 1.10.11.2 live catalog v6.23 (59 servers, 671 networks; 9 values stay sealed; .bee collision already resolved by the engine.py _is_beevpn_bee discriminator). CAT 106 (2026-11-30): Surya Tunnel 1.6 .sa file support (new suffix; same SPN1 V3 format as .st, same decoder, file-only, no catalog). CAT 105 (2026-11-30): 1F Tunnel 0.7.18 build 144 (update; CFG1 v7/v8 added, v1-v6 untouched) + TSS Tunnel TS 1.2090 (new catalog; live Version 11.142, 32 free servers, 1712 payloads; server auto-fills shared catalog credentials into empty per-server username/password). CAT 104 (2026-11-28): Custom 1.4 (new catalog; plain-text jsDelivr feed, no catalog version, no snapshot timestamp; 7 arjienx:// links, 1 real profile + 6 backend templates). CAT 110 (2026-12-07): the feed migrated to arjienx://C1 links (CST1, build 475): 12 lines, 11 decode (6 templates + 5 real profiles), 1 sealed (line 8, excluded); the feed rotates. CAT 103 (2026-11-28): V2Ray Injector 1.4.2 + DGM Tunnel 15.11.2026 (new catalogs; DGM is a rotating public feed, no catalog version, no snapshot timestamp), Peru VPN 4.1.2 (catalog host web.tunneldoom.space -> free.tunneldoom.space, Version 532, 390 servers) + VLX Tunnel VPN v1.11.24.2 (update from v14, Version 23.794, 16 servers, 731 networks, 4,549/4,549 fields; new configfile.json / api/vlx/ / api/vlxnew/ NOT decrypted).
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
  {id:"any-vpn", name:"ANY VPN", icon:"any-vpn.png", remote:"any-vpn"},
  {id:"speicers-pro-vpn", name:"Speicers Pro VPN", icon:"speicers-pro-vpn.png", remote:"speicers-pro-vpn"},
  {id:"tx-tunnel", name:"Tx Tunnel", icon:"tx-tunnel.png", remote:"tx-tunnel"},
  // Live catalog revalidated 2026-12-18 (build 58, Version 4.11, 34 servers, 866 networks; 471/509 fields open, 38 sealed, partial honest).
  {id:"mm-tunnel", name:"MM Tunnel", icon:"mm-tunnel.png", remote:"mm-tunnel"},
  // Embedded catalog works; remote Play Integrity response remains unvalidated.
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
  // Live catalog validated 2026-11-27 (config rev 150086 / 15.86,
  // 76 servers, 38 payloads; 3 paired sources config/modes/policy).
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
  // Live catalog validated 2026-12-03 (v393, 42 servers + users v406, 1 user;
  // PARTIAL: 98 sealed AEAD field values - ENCRYPTED_FIELDS_PENDING).
  {id:"teamhz-plus", name:"TeamHz Plus", icon:"teamhz-plus.png", remote:"teamhz-plus"},
  // Live catalog validated 2026-12-03 (80 servers, 50 free + 30 premium;
  // all fields plaintext; no catalog version field, fetch date is the marker).
  {id:"gtk-vpn", name:"GTK VPN", icon:"gtk-vpn.png", remote:"gtk-vpn"},
  {id:"xhypher-tunnel-pro", name:"Xhypher Tunnel Pro", icon:"xhypher-tunnel-pro.png", remote:"xhypher-tunnel-pro"},
  // Official endpoint returns HTML; a valid signed OTA response is still required.
  {id:"ut-loop-pro-vpn", name:"UT Loop Pro VPN", icon:"ut-loop-pro-vpn.png", remote:null},
  {id:"turbomx-vpn", name:"TurboMX VPN", icon:"turbomx-vpn.png", remote:"turbomx-vpn"},
  {id:"superflash-vpn", name:"SuperFlash VPN", icon:"superflash-vpn.png", remote:"superflash-vpn"},
  {id:"rmp-tunnel-pro", name:"RMP TUNNEL PRO", icon:"rmp-tunnel-pro.png", remote:"rmp-tunnel-pro"},
  // Live catalog validated 2026-11-22 (Version 10.4, 40 free servers, 1255 payloads; blob byte-identical to live RMPPRO).
  {id:"rmp-tunnel-lite", name:"RMP TUNNEL LITE", icon:"rmp-tunnel-lite.png", remote:"rmp-tunnel-lite"},
  {id:"rjc-tunnel-pro", name:"RJC TUNNEL PRO", icon:"rjc-tunnel-pro.png", remote:"rjc-tunnel-pro"},
  // Build 88 updater files currently contain only a newline; offline catalogs work.
  {id:"proneet-vpn", name:"ProNeet VPN", icon:"proneet-vpn.png", remote:null},
  {id:"onspace-vpn", name:"OnSpace VPN", icon:"onspace-vpn.png", remote:"onspace-vpn"},
  {id:"mx-tunnel-pro", name:"Mx Tunnel PRO", icon:"mx-tunnel-pro.png", remote:"mx-tunnel-pro"},
  {id:"megatunnel", name:"MegaTunnel", icon:"megatunnel.png", remote:"megatunnel"},
  {id:"http-internet-infinito", name:"HTTP Internet Infinito", icon:"http-internet-infinito.png", remote:"http-internet-infinito"},
  {id:"freedom-vpn", name:"FreedomVPN", icon:"freedom-vpn.png", remote:"freedom-vpn"},
  {id:"focus-vpn-cloud", name:"Focus VPN Cloud", icon:"focus-vpn-cloud.png", remote:"focus-vpn-cloud"},
  // Build 370 resources require an official session; API rejects this environment.
  {id:"eut-vpn", name:"EUT VPN", icon:"eut-vpn.png", remote:null},
  {id:"v2ray-tunnel-plus", name:"V2ray Tunnel Plus", icon:"v2ray-tunnel-plus.png", remote:"v2ray-tunnel-plus"},
  // Build 128 updater returns HTTP 404; offline reader is validated.
  {id:"tunelguard-vpn", name:"TunelGuard VPN", icon:"tunelguard-vpn.png", remote:null},
  {id:"http-wakko", name:"HTTP Wakko", icon:"http-wakko.png", remote:"http-wakko"},
  {id:"http-socketclay", name:"HTTP SocketClay", icon:"http-socketclay.png", remote:"http-socketclay"},
  {id:"tunneltweak", name:"Tunneltweak", icon:"tunneltweak.png", remote:"tunneltweak"},
  {id:"http-jireh", name:"HTTP Jireh", icon:"http-jireh.png", remote:"http-jireh"},
  {id:"http-fenixvpn", name:"HTTP FenixVPN", icon:"http-fenixvpn.png", remote:"http-fenixvpn"},
  {id:"austroplus-vpn", name:"AustroPlus VPN", icon:"austroplus-vpn.png", remote:"austroplus-vpn"},
  {id:"ac-tunnel-vpn", name:"AC TUNNEL VPN", icon:"ac-tunnel-vpn.png", remote:"ac-tunnel-vpn"},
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
      iconSha256:iconFor(x.id).sha256,
      iconMimeType:iconFor(x.id).mimeType,
      // No decode button for a provider until its remote broker is enabled.
      decodeEnabled:methodStates?.[x.id]?.maintenance===true ? false :
        ["halcon-r-net","vip-snipher-pro","alfaisal-tunnel-plus"].includes(x.remote) ?
        providerEnabled(x.remote) && (availability?.[x.id] ?? true) :
        x.remote==="nur" ? (availability?.["nur-tunnel"] ?? process.env.CLOUD_NUR_FETCH_ENABLED==="true") :
        Boolean(x.remote) && (x.id!=="dtunnel-mod"||suppliedProviderConfigured(x.id)) &&
        (availability?.[x.id] ?? (catalogDefaultEnabled(x.id)&&process.env.CLOUD_SERVER_VPN_ENABLED==="true")),
    })),
  };
}
