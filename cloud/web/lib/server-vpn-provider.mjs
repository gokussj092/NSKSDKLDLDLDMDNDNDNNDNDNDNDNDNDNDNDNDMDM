import {HTTP_CONEXION_AGENT,HTTP_CONEXION_HEADERS,httpConexionRequestUrl} from "./http-conexion-protocol.mjs";
import {HTTP_CONEXION_FIREBASE_OPTIONS,httpConexionResolver,packHttpConexionCatalog} from "./http-conexion-firebase.mjs";
import {HTTP_CONEXION_HXC3_SOURCE,httpConexionHxc3Configured,isHttpConexionHxc3,decryptHttpConexionHxc3,packHttpConexionHxc3Catalog} from "./http-conexion-hxc3.mjs";
import {CATNET_SOURCE,CATNET_PREFLIGHT,CATNET_AGENT,catnetHeaders,catnetPreflight} from "./catnet-protocol.mjs";
import {resolveTunneltweakCatalog,TUNNELTWEAK_INITIAL_BUILD} from "./tunneltweak-builds.mjs";
import {THAILAND_FIREBASE_OPTIONS,thailandResolver} from "./thailand-firebase.mjs";
/**
 * C8 public VPN catalog broker. Fixed approved providers ONLY.
 * DNS is revalidated and every connection is bound to one vetted IPv4.
 * HTTPS is required except the fixed JyFast APK URLs on HTTP port 85.
 * Redirects stay on the original origin (paired sources refuse all redirects);
 * only temporary socket errors may retry on a vetted IP (NUR C3.5 policy).
 */
import dns from "node:dns/promises";
import {createECDH,createCipheriv,createDecipheriv,createHmac,publicEncrypt,constants,randomBytes,randomUUID} from "node:crypto";
import https from "node:https";
import http from "node:http";
import http2 from "node:http2";
import {ALFAISAL_SOURCE,ALFAISAL_METADATA,alfaisalConfigured,alfaisalRequest} from "./alfaisal-protocol.mjs";
import {HALCON_SOURCE,halconConfigured,halconRequest} from "./halcon-protocol.mjs";
import {publicIpv4} from "./c35-provider.mjs";
import {suppliedProviderIds,suppliedProviderConfigured,suppliedRequests,packSuppliedCatalog,suppliedStaticCatalog,suppliedStaticMarker} from "./supplied-integrations.mjs";
import {guruzNextUrl} from "./guruz-updater.mjs";
import {SPEICERS_MANIFEST_URL,SPEICERS_AGENT,SPEICERS_MANIFEST_MAX,SPEICERS_FILE_MAX,speicersParseManifest,speicersVerifyFile,speicersPackBundle} from "./speicers-protocol.mjs";
import {KAYS_CATALOG_URL,KAYS_BOOT_URL,KAYS_PAYLOAD_URL,kaysCatalogRequest,kaysBootRequest,kaysPayloadRequest,kaysDecryptPayload,kaysParseCatalog,kaysParseBoot,kaysPackBundle} from "./kays-protocol.mjs";
import {parseTechplugCode,techplugChallengeRequest,techplugProof,techplugRequest,techplugPackBundle} from "./techplug-protocol.mjs";
import {singaporePlusAppListRequest,singaporePlusSessionRequest,singaporePlusDecryptBundle,singaporePlusDeviceId,singaporePlusPackBundle} from "./singapore-plus-protocol.mjs";
import {NETSPARK_SMOKER_HOST,netsparkSmokerRef8Request,netsparkSmokerProxy8Request,netsparkSmokerRec4Request,netsparkSmokerParseRef8,netsparkSmokerPackBundle} from "./netspark-smoker-protocol.mjs";
import {OPENTUNNEL_GENERATE_URL,buildGenerateBody,inventOpentunnelCredentials,
  isValidOpentunnelDeviceId,markOpentunnelCredentialsMissing,
  mergeOpentunnelGenerateResult,packOpentunnelCatalog} from "./opentunnel-credentials.mjs";
const SUPPLIED_IDS=new Set(suppliedProviderIds());

const ABOWAGED_SOURCES=Object.freeze({
  servers:"https://raw.githubusercontent.com/th3fre/Testing/refs/heads/main/Elk.txt",
  udp:"https://raw.githubusercontent.com/janatshaban/REMOTEUPDATER/refs/heads/main/pickerver",
});
const SPEICERS_TURBO_SOURCES=Object.freeze({
  servers:"https://raw.githubusercontent.com/apksdemons/apks2/refs/heads/main/speicers/spei_servrs",
  users:"https://raw.githubusercontent.com/apksdemons/apks2/refs/heads/main/speicers/spei_users",
});
const TURBOMX_SOURCES=Object.freeze({
  servers:"https://raw.githubusercontent.com/apksdemons/apks2/refs/heads/main/turbomx/servr_turbomx_sv5c",
  users:"https://raw.githubusercontent.com/apksdemons/apks2/refs/heads/main/turbomx/user_turbomx_sv5c",
});
const SUPERFLASH_SOURCES=Object.freeze({
  servers:"https://gen.spei.click/updates/superflash/servr_superflash_sv5c",
  users:"https://raw.githubusercontent.com/apksdemons/apks2/refs/heads/main/supervpn/user_superflash_sv5c",
});
const ONSPACE_SOURCES=Object.freeze({
  servers:"https://raw.githubusercontent.com/El-Patron-Oficial2003/Metodos/refs/heads/main/OnSpace%20VPN",
  users:"https://raw.githubusercontent.com/El-Patron-Oficial2003/User-Pass-New/refs/heads/main/OnSpace%20VPN",
});
const SOCKETCLAY_SOURCES=Object.freeze({
  servers:"https://dl.dropboxusercontent.com/scl/fi/vh319xyu0ck84ks0wdqw8/ServersSC?rlkey=b9g57byy0igz2jitqix31t4i4&st=evmzpf11&dl=1",
  users:"https://dl.dropboxusercontent.com/scl/fi/yas4u26xnhdpz4f8qxkp0/UsersSC?rlkey=jtdh2g84uj6y5j9zp4ca929xk&st=hp49nv1g&dl=1",
});
const WAKKO_SOURCES=Object.freeze({
  "servers": "https://dl.dropboxusercontent.com/scl/fi/a6grfye2vx80gxxydc6aw/ServersWK2?rlkey=ulmj9oxy1xx3fedhrtnzdwrxm&st=93x7687n&dl=1",
  "users": "https://dl.dropboxusercontent.com/scl/fi/2sc3ud954k0ai07trkdhj/UsersWK?rlkey=k4wqqaawxcddx0kc1sfanof9r&st=dwrzwrmv&dl=1"
});
const V2PLUS_SOURCES=Object.freeze({
  base64:"https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY_BASE64.txt",
  raw:"https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY_RAW.txt",
});
// Original APK 9 source uses HTTP on port 85; this exception is restricted
// to these two fixed vendor paths and is never selected by a client URL.
const JYFAST_SOURCES=Object.freeze({
  free:"http://dev.jenrri.shop:85/ignix_update.php?cfg=free",
  premium:"http://dev.jenrri.shop:85/ignix_update.php?cfg=premium",
});
const STLRAY_SOURCES=Object.freeze({
  config:"https://stallionray.my.id/sray_v2x6w9c4/config.json",
  modes:"https://stallionray.my.id/sray_v2x6w9c4/modes.json",
  policy:"https://stallionray.my.id/sray_v2x6w9c4/policy.json",
});
const TEAMHZ_SOURCES=Object.freeze({
  servers:"https://raw.githubusercontent.com/alisa-gits/All-in-One/refs/heads/main/alisaww.json",
  users:"https://raw.githubusercontent.com/alisa-gits/All-in-One/refs/heads/main/archivo.json",
});
// CAT 164 same tanda: ProNeet VPN 27.11/code 96. ConfigUpdate always
// downloads BOTH fixed files with a plain HttpURLConnection GET (no
// custom UA/headers/auth). Usuario is live complete (Version 1.0.1,
// 26 servers, 0 sealed); token still publishes only a blank line, so
// the paired bundle is delivered partial-honest. No redirects.
const PRONEET_SOURCES=Object.freeze({
  usuario:"https://raw.githubusercontent.com/ProNeet-27/ProNet/refs/heads/main/MODO%20USUARIO",
  token:"https://raw.githubusercontent.com/ProNeet-27/ProNet/refs/heads/main/MODO%20TOKEN",
});
const PAIRED_SOURCES=Object.freeze({"speicers-turbo-vpn":SPEICERS_TURBO_SOURCES,"jyfast-vpn-ultra":JYFAST_SOURCES,"abowaged-vpn":ABOWAGED_SOURCES,"turbomx-vpn":TURBOMX_SOURCES,"superflash-vpn":SUPERFLASH_SOURCES,"onspace-vpn":ONSPACE_SOURCES,"http-socketclay":SOCKETCLAY_SOURCES,"http-wakko":WAKKO_SOURCES,"v2ray-tunnel-plus":V2PLUS_SOURCES,"stlray-vpn":STLRAY_SOURCES,"teamhz-plus":TEAMHZ_SOURCES,"crissenhz-servers":TEAMHZ_SOURCES,"proneet-vpn":PRONEET_SOURCES});
const PROVIDERS = Object.freeze({
  "thailand-vpn": {agent:"okhttp/4.12.0"},
  "kham-vpn": {url:"https://pukangvpn.xyz/khamvpn/Config.json",agent:"okhttp/4.12.0"},
  // Build118 Volley updater has no custom UA; Android runtime profile.
  "xxpicore-tunnel": {url:"https://raw.githubusercontent.com/XyrussProject/infinite88/refs/heads/main/xxpicoretunnel888.hs",agent:"Dalvik/2.1.0 (Linux; U; Android 14)"},
  "catnet-vpn": {url:CATNET_SOURCE,agent:CATNET_AGENT},
  "litron-vpn": {url:"https://godtechprime.github.io/latestv2ray.txt",agent:"okhttp/5.0.0-alpha.3"},
  // Pro build11 public HttpURLConnection source; self-identified server UA.
  "opentunnel-ssh": {url:"https://api.roosterkid.com/api/opentunnel/servers/",agent:"SP-DECODE/1.0"},
  "md-proxy-vpn": {url:"https://strongteam.co/api/ultrasystem/ultrav3.txt",agent:"MD PROXY VPN"},
  "litron-pro-vpn": {url:"https://godtechprime.github.io/litroproadfix.txt",agent:"SP-DECODE/1.0"},
  "speigo-vpn-configs": {url:"https://gen.spei.click/updates/speigo/servr_speigosx_sv5c",agent:"SP-DECODE/1.0",headers:{Accept:"application/octet-stream"}},
  "speigo-vpn-ssh": {url:"https://raw.githubusercontent.com/apksdemons/apks2/refs/heads/main/speigo/user_speigo_sv5c",agent:"SP-DECODE/1.0",headers:{Accept:"application/octet-stream"}},
  // Build76 updater sets no UA; analytical Android runtime profile.
  "genis-vpn": {url:"https://raw.githubusercontent.com/nemygoku/genisvpn/refs/heads/main/genis",agent:"Dalvik/2.1.0 (Linux; U; Android 14)"},
  // No app-specific UA; analytical Android runtime profile.
  "speicers-turbo-vpn": {url:SPEICERS_TURBO_SOURCES.servers,agent:"Dalvik/2.1.0 (Linux; U; Android 14)"},
  "http-conexion": {agent:HTTP_CONEXION_AGENT,headers:HTTP_CONEXION_HEADERS},
  "namo-vpn": {url:"https://raw.githubusercontent.com/Anurak2534/ohmvpn/refs/heads/main/newnamo.json",agent:"okhttp/5.3.2"},
  "fnf-tunnel-bd": {url:"https://raw.githubusercontent.com/pipoyrichards/FNFTUNNELBD/refs/heads/main/FEB52025",agent:"FNF TUNNEL BD/PrinceBuild35"},
  "alsaher-vip": {url:"https://raw.githubusercontent.com/Skytells0/Alsaher/main/jihadvip.json",agent:"okhttp/4.12.0"},
  "halcon-r-net": {url:HALCON_SOURCE,agent:"Dalvik/2.1.0"},
  // ResourceUpdater GET; Volley uses Android's default Dalvik agent family.
  "ha-tunnel-plus": {url:"https://www.hatunnel.me/resources/main.txt",agent:"Dalvik/2.1.0"},
  "ultra-tunnel": {url:"https://strongteam.co/api/ultrasystem/ultrav3.txt",agent:"Ultra Tunnel"},
  "mm-tunnel": {url:"https://strongteam.co/api/mmtunnel/",agent:"Go-http-client/1.1",
    headers:{"Content-Type":"application/x-www-form-urlencoded"},
    method:"POST",body:Buffer.from("hash=xsandokUpdatex")},
  "zig-tunnel": {url:"https://zimbotunnel.co.zw/default_config.hs",agent:"okhttp/5.3.2"},
  "enaa-tunnel": {url:"https://strongteam.co/api/wolftunnellite/enaav1.txt",agent:"Enaa Tunnel"},
  "alfaisal-tunnel-plus": {url:ALFAISAL_SOURCE,agent:"ALFAISAL Tunnel+/39"},
  "izph-vpn-pro": {url:"https://raw.githubusercontent.com/kiranoble/config/refs/heads/main/izph49",agent:"IZPH VPN PRO/6.2"},
  "vip-snipher-pro": {
    url:"https://raw.githubusercontent.com/Civ3snipher/NEW-VIP-SNIPHER-PRO-3/refs/heads/main/update.json?ref=main",
    agent:"VIP Snipher Pro/2.9",
    headers:{"Accept":"application/json","X-GitHub-Api-Version":"2022-11-28"},
  },
  "netcol-vpn": {url:"https://raw.githubusercontent.com/jdavidag/setting/main/tO6oD1drTvL2.json",agent:"Netcol VPN/14.2"},
  "wolf-custom-vpn": {url:"https://strongteam.co/api/wolfcustomv2/",agent:"Go-http-client/1.1",
    headers:{"Content-Type":"application/x-www-form-urlencoded"},
    method:"POST",body:Buffer.from("hash=xsandokUpdatex")},
  "jyfast-vpn-ultra": {url:JYFAST_SOURCES.free,agent:"JyFast VPN Ultra/9",headers:{"X-IGNIX-SIG":"10c7440b8feac5cee6a54959e7599ff26bd27153"}},
  "tunneldoom-vpn": {url:"https://free.tunneldoom.space/config.json",agent:"Dalvik/2.1.0"},
  "mtm-tunnel-lite": {url:"https://xtmtunnel.xyz/updater/527543543860c45bf4238f2a1b56c3",agent:"Dalvik/2.1.0"},
  "mnr-tunnel-plus": {url:"https://raw.githubusercontent.com/buttacuore2025/up/refs/heads/main/plusfast",agent:"MNR TUNNEL PLUS/3.7"},
  "bd-net-vpn": {url:"https://raw.githubusercontent.com/panigbatanc/BDNET2023/main/JSONDEC2025",agent:"BD NET VPN/PrinceBuild111"},
  "aura-net-vpn": {url:"https://strongteam.co/api/auranetv2/",agent:"Go-http-client/1.1",
    headers:{"Content-Type":"application/x-www-form-urlencoded"},
    method:"POST",body:Buffer.from("hash=xsandokUpdatex")},
  "apna-vpn": {url:"https://paperonboard.com/updater/3c3c4c58d864ca394da16656b4d0c4",agent:"Dalvik/2.1.0"},
  "any-vpn": {url:"https://free-panel.myprotectionservices.com/uploads/json/1e760370dff563b8fa00.json",agent:"okhttp/5.0.0-alpha.12"},
  // CAT 161 (104.1.29/code132): signed SPCF1 feed, dedicated broker below;
  // the legacy GitHub catalog (build120) is no longer what the app reads.
  "speicers-pro-vpn": {url:SPEICERS_MANIFEST_URL,agent:SPEICERS_AGENT},
  "tx-tunnel": {url:"https://strongteam.co/api/txtunnelnew/",agent:"Go-http-client/1.1",
    headers:{"Content-Type":"application/x-www-form-urlencoded"},
    method:"POST",body:Buffer.from("hash=xsandokUpdatex")},
  "abowaged-vpn": {url:ABOWAGED_SOURCES.servers,agent:"AboWaged VPN/1.0"},
  "7net-vpn": {url:"https://raw.githubusercontent.com/MAKE-MONEY-MILLION-DOLLAR-PER-DAY/7net-Team/refs/heads/main/7net%2BAll_Team.js",agent:"7NET VPN/5.6"},
  // Live catalog validated 2026-11-19 (Version 3304, 90 servers, 334 networks).
  // UA "GCP VPN" follows the RENZ-family pattern; a curl control fetch with
  // no app UA returned the identical bytes, so the result does not depend on it.
  "gcp-vpn": {url:"https://raw.githubusercontent.com/kiranoble/config/refs/heads/main/gcpvpn2026",agent:"GCP VPN"},
  // Live catalog validated 2026-11-20 (Version 3304, 90 servers, 334 networks;
  // blob byte-identical to gcpvpn2026). UA "NetFlux VPN" follows the RENZ-family
  // pattern; the result does not depend on it (see the GCP note above).
  "netflux-vpn": {url:"https://raw.githubusercontent.com/kiranoble/config/refs/heads/main/netflux",agent:"NetFlux VPN"},
  // Live catalog validated 2026-11-22 (Version 1.3.41, 27 servers, 376 tweaks).
  // Plain GET, no headers, no auth — exactly like the app; UA "MAYA TUN PRO"
  // follows the GCP/NetFlux app-name pattern. Live control fetches with a
  // default urllib UA and with no headers returned byte-identical blobs,
  // so the result does not depend on it.
  "maya-tun-pro": {url:"https://jezvpn.xyz/api/app?json=38FD5AC7020E09D8203F",agent:"MAYA TUN PRO"},
  // Live catalog validated 2026-11-22 (Version 159, 10 servers, 151 networks).
  // UA "PM Tunnel Lite" follows the RENZ-family pattern; the app itself
  // fetches with a plain Volley GET (no headers) and plain curl/urllib
  // return the identical bytes, so the result does not depend on it.
  "pm-tunnel-lite": {url:"https://raw.githubusercontent.com/rajon-apps-2026/PM-Tunnel-Lite-Updater/refs/heads/main/update.js",agent:"PM Tunnel Lite"},
  // Live catalog validated 2026-11-22 (Version 4.6, 172 free servers, 137 payloads).
  // UA is the app's exact Android Chrome UA (without it the server answers 403).
  // The server cuts every response to multiples of 16 KiB, so the download
  // below (downloadAmTunnelLite) fetches by 16 KiB ranges with resumption;
  // a plain GET aborts after 98-115 KiB (verified live).
  "am-tunnel-lite": {url:"https://freedomnavigate.com/updater/8112011e98856d3ca814d0f8ce3231",agent:"Mozilla/5.0 (Linux; Android 14; Redmi 14C) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Mobile Safari/537.36"},
  // Live catalog validated 2026-11-23 (config_version 1, 19 countries, 177 servers, 0 VIP).
  // Plain GET, no headers, no auth, no signature — exactly like the app; UA "WinZapVPN/1.1.69"
  // is the app's own User-Agent (a curl control fetch with a default UA returned byte-identical
  // bodies, so the result does not depend on it). The bootstrap URL carries a non-standard
  // port (2083) and a mandatory device_id query, so the generic path rejects it (port check);
  // the dedicated downloader below (downloadWinzapVpn) fetches it with pinnedRequest instead.
  // device_id is the verified synthetic test id WINZAP-TEST0001 (the bootstrap answers 422
  // without it); see §0 of the edit spec for the 4 production places to swap if the owner
  // issues a dedicated SP-DECODE id.
  "winzap-vpn": {url:"https://vpnapi.winzapg.online:2083/api/v1/bootstrap?device_id=WINZAP-TEST0001",agent:"WinZapVPN/1.1.69"},
  // Live catalog validated 2026-11-24 (Version 1.0.49, 5 servers, 78 networks).
  // Plain GET, no headers, no auth — exactly like the app (HttpURLConnection,
  // 15 s timeouts, ?t=<millis> anti-cache only; the broker fetches the fixed
  // URL without the query, like the other raw.githubusercontent.com
  // providers). A default-UA control fetch returns byte-identical bodies,
  // so the result does not depend on the agent. Generic 443 path: no
  // dedicated downloader needed (unlike Winzap port 2083).
  "ways-tunnel": {url:"https://raw.githubusercontent.com/waystunnel/politicas/refs/heads/main/config.json",agent:"Ways Tunnel/18"},
  // Live catalog validated 2026-11-24 (Version 7.34, 90 servers, 792 networks).
  // Plain GET, no headers, no auth, no signature -- exactly like the app; UA "B SHIELD NET"
  // follows the RENZ-family pattern. The result does not depend on it: the dossier fetch
  // (urllib default UA) and a control fetch with a custom UA returned byte-identical blobs.
  "bshield-net": {url:"https://raw.githubusercontent.com/snapb/B-SHIELD-NET-2026/refs/heads/main/b_shield_net_2026",agent:"B SHIELD NET"},
  // Live catalog validated 2026-12-18 (catalog_version 97, 2 servers, 19 configs, build 157).
  // Plain HTTP GET, no headers, no auth — exactly like the app (raw socket).
  // The generic path rejects non-HTTPS, so the dedicated downloader below
  // (downloadMsyVpn) fetches it with pinnedRequest; same fixed URL S Tunnel
  // already uses via supplied. No redirects, ever.
  "msy-vpn": {url:"http://servers.jk5.fun/servers.json",agent:"Dalvik/2.1.0"},
  // Live catalog validated 2026-11-25 (Version 9.9.72, 4 servers).
  // Plain GET, User-Agent okhttp/4.12.0 (the app's OkHttp default, no other
  // headers) — exactly like the app. The old URL (Alsaher.json) returns 404
  // live; the file was renamed to Alsaherjihad.json on 2026-11-22.
  "alsaherfree": {url:"https://raw.githubusercontent.com/Skytells0/Alsaher/main/Alsaherjihad.json",agent:"okhttp/4.12.0"},
  // Live catalog validated 2026-11-25 (Version 1.0.102, 9 servers all premium,
  // 1077 networks, 201 payloads). Plain GET with the analysis UA and
  // Accept */* — the app itself sends Play Integrity headers, but the
  // verified fetch needs none of them.
  "pulse-tunnel": {url:"https://xxxbeeghub.com/api/app?json=a1c4f329af86d98a93ed",agent:"SP-DECODE/1.0 (+https://spdecode.xyz)",headers:{"Accept":"*/*"}},
  // Live catalog validated 2026-11-25 (Version 2.8, 3 servers, 63 networks).
  // Plain GET, User-Agent IRFAN VPN — exactly like the app.
  "irfan-vpn": {url:"https://strongteam.co/api/irfan/irfan1.txt",agent:"IRFAN VPN"},
  // Live catalog validated 2026-11-25 (Version 1.12, 57 servers, 235 networks;
  // 21 values in 15 networks stay encrypted — key not in the APK).
  // POST with body hash=xsandokUpdatex — exactly like the app (mm-tunnel shape).
  "katiba-vpn": {url:"https://strongteam.co/api/katibanew/",agent:"Go-http-client/1.1",
    headers:{"Content-Type":"application/x-www-form-urlencoded"},
    method:"POST",body:Buffer.from("hash=xsandokUpdatex")},
  // Live catalog validated 2026-11-25 (Version 436, 16 profiles, all DTUNNEL).
  // gRPC TLS, not a plain GET: the dedicated downloader below
  // (downloadDtunnelVpn) owns the transport; this entry only registers the
  // provider and its authority for providerIds()/providerEnabled().
  "dtunnel-vpn": {url:"https://grpc.dtunnel.com.br",agent:"DTunnel VPN/4.5.8"},
  // Live catalog validated 2026-12-18 (version 8631, 12 profiles, 6 categories).
  // Same gRPC service as dtunnel-vpn; dedicated downloader owns transport,
  // secret only from SPDECODE_CONECTA_HTTP_REQUEST_ID server env.
  "conecta-http": {url:"https://grpc.dtunnel.com.br",agent:"Conecta HTTP/5.0.0"},
  // CAT 164 (2026-12-20): three DTunnel-framework white-labels on the
  // same gRPC service; dedicated downloader owns transport, secrets
  // only from their SPDECODE_*_REQUEST_ID server envs. TRY MOS is a
  // plain card like conecta-http; LURZAVIC/KING are supplied entries
  // with existingBroker (catnet precedent), so they register here too.
  "vpn-lurzavic": {url:"https://grpc.dtunnel.com.br",agent:"VPN LURZAVIC/5.0.0"},
  "trymos": {url:"https://grpc.dtunnel.com.br",agent:"TRY MOS/5.0.0"},
  "the-king-vpn": {url:"https://grpc.dtunnel.com.br",agent:"THE KING VPN/5.0.0"},
  // CAT 164 same tanda: two more DTunnel white-labels (existingBroker
  // supplied entries); secrets only from their SPDECODE_*_REQUEST_ID envs.
  "angelonet": {url:"https://grpc.dtunnel.com.br",agent:"ANGELONET/5.0.0"},
  "silkroad-vpn": {url:"https://grpc.dtunnel.com.br",agent:"SilkRoad VPN/5.0.0"},
  // CAT 164 same tanda: BOOST 3.7.11/100112 (com.proxy.fastnode),
  // guest oath_login + encrypted main/game/stream catalogs; dedicated
  // downloader below owns transport, android_id only from
  // SPDECODE_BOOST_ANDROID_ID server env.
  // CAT 165: ARTHUR VPN 1.15.1/38 (com.arthur.vpn), free networks
  // GET /v1/free + POST /v1/free/connect; dedicated downloader below
  // owns transport, no auth/code/token/env.
  "arthur-vpn": {url:"https://arthur-vpn-admin.onrender.com/v1/free",agent:"Dalvik/2.1.0 (Linux; U; Android 13; Mobile)"},
  "boost": {url:"https://api.getboost.app",agent:"Android/34(Redmi_14C) FastNode/3.7.11 model/Xiaomi+board+Redmi_14C+hardware os/14"},
  // CAT 164 VTunnel pair: SSH T PROJECT live catalog is the REST
  // bundle (X-App-Id secret header, one fixed 301 to the panel host);
  // ZR CONECTA VPN is gRPC GetConfigBundle (x-app-id secret header).
  // Dedicated downloaders below own both transports.
  "ssh-t-project": {url:"https://grpc-vtunnel.sshtproject.com/api/v1/config/bundle",agent:"okhttp/4.12.0"},
  "zr-conecta-vpn": {url:"https://grpc-vtunnel.sshtproject.com",agent:"ZR CONECTA VPN/1.1.6"},
  // Live catalog validated 2026-11-27 (config rev 150086 / 15.86,
  // 76 servers, 38 payloads, 6 certs; ECDSA signatures valid).
  // Plain GET, Dalvik UA — exactly like the app. Three paired
  // sources (config/modes/policy); this url is the "servers" source.
  "stlray-vpn": {url:STLRAY_SOURCES.config,agent:"Dalvik/2.1.0 (Linux; U; Android 14)"},
  // Live catalog validated 2026-11-27 (Version 17.9, 1 server,
  // 24 networks). Plain GET, no headers, no auth — exactly like
  // the app (MainActivity.y()).
  "thaivpn-connect": {url:"https://thaivapp.my.id/app/thvpn.json",agent:"Dalvik/2.1.0 (Linux; U; Android 14)"},
  // Live catalog validated 2026-11-27 (Version 5.8, 6 servers all PREMIUM, 13 networks).
  // Plain GET, no headers — exactly like the app.
  "exoticfast-vpn": {url:"https://exoticfastvip.xyz/api/app?json=21dbd51eae6e8e810f71",agent:"SP-DECODE/1.0 (+https://spdecode.xyz)"},
  // Live catalog revalidated 2026-12-18 (Version 20.14, 35 servers all free, 293 tweaks, 3929/3929 fields open).
  // Plain GET, no headers, no auth — exactly like the app.
  "asl-tunnel": {url:"https://raw.githubusercontent.com/th3fre/Testing/refs/heads/main/Alt",agent:"SP-DECODE/1.0 (+https://spdecode.xyz)"},
  // Live catalog validated 2026-11-27 (VPNGate public feed — the app's own
  // free-server browser; 98 servers, 95 on same-day re-run). HTTPS only, exactly
  // like the app (UA "SentinelTunnel/2.5"); the analyst script's plain-HTTP
  // fallback is a VM-egress workaround and is NOT reproduced here.
  "sentinel-tunnel": {url:"https://www.vpngate.net/api/iphone/",agent:"SentinelTunnel/2.5"},
  // Live catalog validated 2026-11-28 (Version 1.0.0, 1,233 servers, 63 configs
  // at 08:28; 1,216 servers on re-run at 11:10 - the live feed churns daily).
  // Plain GET with the app's exact headers, including its fixed X-API-KEY
  // (shipped in the public APK, not an account credential; same precedent as
  // JyFast's X-IGNIX-SIG header).
  "v2ray-injector": {url:"https://xraytunnel-config.admin6795.workers.dev/api/config",agent:"XrayTunnel/1.0",headers:{"Accept":"application/json","X-API-KEY":"a112be46639d73d581813ecd2a382c6b"}},
  // Live snapshot validated 2026-11-28 (rotating public feed, no catalog
  // version, no snapshot timestamp; 40 profiles, all Shadowsocks,
  // parsed 500 / rejected 57; identical 40 on re-run 11:12). Plain GET, no
  // headers, no auth - exactly like the app (UA "DGMTunnel/1.5"); the app
  // never follows redirects, and this id is in the no-redirect list below.
  "dgm-tunnel": {url:"https://raw.githubusercontent.com/barry-far/V2ray-config/main/All_Configs_Sub.txt",agent:"DGMTunnel/1.5"},
  // Live catalog validated 2026-11-28 (plain-text feed, no catalog version,
  // no snapshot timestamp; HTTP 200, 1,639 B, 7 arjienx:// links, all 7
  // decoded: 1 real profile + 6 backend templates). Plain GET, no headers,
  // no auth - exactly like the app (UA "Mozilla/5.0"); the app follows
  // redirects manually (max 6), so this id stays OUT of the no-redirect
  // list below: the generic path allows up to 3 same-origin hops.
  "custom": {url:"https://cdn.jsdelivr.net/gh/arjienx/imports@main/custom",agent:"Mozilla/5.0"},
  // Live catalog validated 2026-11-30 (Version 11.142, 32 free servers,
  // 1712 payloads; 0 encoded values remain). Plain GET, no headers, no
  // auth - exactly like the app (Volley StringRequest via
  // HttpURLConnection); the Dalvik UA is REQUIRED - Cloudflare answers
  // 403 to a bare Python-urllib UA. The app follows redirects, so this
  // id stays OUT of the no-redirect list below.
  "tss-tunnel": {url:"https://habibipro.xyz/api/app?json=3ec1d9e370d9e45a9748",agent:"Dalvik/2.1.0 (Linux; U; Android 14)"},
  // Live catalog validated 2026-12-03 (bundled MtkNEw 1.0.2: 12 servers,
  // 10 networks; live MTK URL verified by construction - live download not
  // yet confirmed from a normal network). Plain GET with the app's exact
  // headers (OpenVPNClient checkUpdateShan); response raw JSON or one Z5
  // layer. No redirects, ever - this id is in the no-redirect list below.
  "creeb-tunnel": {url:"https://box5gspeedpro.mvpn-tunnel.click/uploads/json/7ff3f67a7d2caa8e38e2.json",agent:"Mozilla",headers:{"Accept-Language":"en-US,en;q=0.8","Referer":"google.com"}},
  // Live catalog validated 2026-12-03 (servers Version 393, 42 servers +
  // users Version 406, 1 user; PARTIAL: 98 sealed AEAD field values).
  // Plain GET, no headers, no auth - exactly like the app (Firebase
  // Remote Config resolves both URLs). Two paired sources
  // (servers/users); this url is the "servers" source. No redirects,
  // ever - this id is in the no-redirect list below.
  "teamhz-plus": {url:TEAMHZ_SOURCES.servers,agent:"SP-DECODE/1.0 (+https://spdecode.xyz)"},
  // CAT 164: CrissenHz Servers 8.5/code 85 reuses the TeamHz paired
  // sources (Version 396, 42+1, 98 sealed partial). No redirects.
  "crissenhz-servers": {url:TEAMHZ_SOURCES.servers,agent:"SP-DECODE/1.0 (+https://spdecode.xyz)"},
  // Live catalog revalidated 2026-12-18 (GTK VPN 1.0.1750): the plain
  // list is dead (outdated stub for every version); the app's GTKX
  // handshake on :9443 returns the lazy list (70 servers, 53 free +
  // 17 premium, PARTIAL: per-server credentials are Play-Integrity
  // gated on /connect). Dedicated downloadGtkVpn below; no redirects.
  "gtk-vpn": {url:"https://gtkpro.xyz:9443/api/servers",agent:"SP-DECODE/1.0 (+https://spdecode.xyz)",headers:{"X-App-Version":"1.0.1750"}},
  "xhypher-tunnel-pro": {url:"https://raw.githubusercontent.com/XyrussProject/infinite88/refs/heads/main/xhyphertunnelpro888.hs",agent:"Xhypher Tunnel Pro/43"},
  "turbomx-vpn": {url:TURBOMX_SOURCES.servers,agent:"TurboMX VPN/143.1.26"},
  // Live catalog revalidated 2026-12-20 (187.0.1/code187): updater rotated
  // servers to gen.spei.click (Version 3, 267 servers, 3750 leaves, 0 sealed;
  // plain GET Accept octet-stream, Dalvik UA like the app, no auth/integrity).
  // New-host users endpoint answers 404 "no catalog published yet", so users
  // stays on the previous fixed source (Version 5, 1 record, identical to the
  // 187 packaged users) until that endpoint publishes; paired fetch would
  // otherwise fail whole. No redirects (paired list below).
  "superflash-vpn": {url:SUPERFLASH_SOURCES.servers,agent:"Dalvik/2.1.0 (Linux; U; Android 14)"},
  "rmp-tunnel-pro": {url:"https://raw.githubusercontent.com/pipoyrichards/RMPSYSTEM/refs/heads/main/RMPPRO",agent:"RMP TUNNEL PRO/RMP-5"},
  // Live catalog validated 2026-11-22 (Version 10.4, 40 free servers, 1255 payloads;
  // bytes identical to live RMPPRO). UA "RMP TUNNEL LITE/RMP-4" is the app's own
  // User-Agent, used in the live verification (dossier ANALYSIS.md §5, RESULTS.md).
  "rmp-tunnel-lite": {url:"https://raw.githubusercontent.com/pipoyrichards/RMPSYSTEM/refs/heads/main/RMPLITE",agent:"RMP TUNNEL LITE/RMP-4"},
  "rjc-tunnel-pro": {url:"https://raw.githubusercontent.com/pipoyrichards/RJCPRO/refs/heads/main/FEBRUARY",agent:"RJC TUNNEL PRO/RJC-6"},
  // CAT 164 same tanda (build 96): paired usuario/token above; this
  // url is the usuario source. App sets no UA; Dalvik profile.
  "proneet-vpn": {url:PRONEET_SOURCES.usuario,agent:"Dalvik/2.1.0 (Linux; U; Android 14)"},
  "onspace-vpn": {url:ONSPACE_SOURCES.servers,agent:"OnSpace VPN/4.2"},
  "mx-tunnel-pro": {url:"https://rasedpanel.xyz/updater/750b71355b025b19884ee835b759d6",agent:"Mx Tunnel PRO/Mx-Build49"},
  "megatunnel": {url:"https://raw.githubusercontent.com/SpkHexX/HexX/refs/heads/main/MegaTunnel.js",agent:"MegaTunnel/1.17.1"},
  "http-internet-infinito": {url:"https://raw.githubusercontent.com/nemygoku/nemy/refs/heads/main/httpinfi",agent:"HTTP Internet Infinito/1.3.9"},
  "freedom-vpn": {url:"https://raw.githubusercontent.com/geko2023/shield/refs/heads/master/free",agent:"FreedomVPN/1.0.29"},
  "focus-vpn-cloud": {url:"https://raw.githubusercontent.com/Rotdtd/Upagost17/refs/heads/main/NewSepFocass",agent:"Focus VPN Cloud/5.0"},
  "v2ray-tunnel-plus": {url:V2PLUS_SOURCES.base64,agent:"V2ray Tunnel Plus/10.0.0"},
  "http-wakko": {url:WAKKO_SOURCES.servers,agent:"HTTP Wakko/4.9"},
  "http-socketclay": {
    url:SOCKETCLAY_SOURCES.servers,
    agent:"HTTP SocketClay/3.4.0",
  },
  "tunneltweak": {
    url:"https://tunneltweak.com/api/servers",
    agent:"TunnelTweak/1.0 (Android)",
    headers:{"ngrok-skip-browser-warning":"true","x-app-version":String(TUNNELTWEAK_INITIAL_BUILD),"x-cfg-keyed":"1"},
  },
  "http-jireh": {
    // Build 13 moved NETWORK to Dropbox; the former GitHub URL is stale.
    // Use the fixed raw-content host so no cross-origin redirect is needed.
    url:"https://dl.dropboxusercontent.com/scl/fi/9p6vvoa8jfch3ribneckq/HTTPJIREH1117?rlkey=05z97u9cg8tv4k5xem9m1uxu2&st=huezcplw&dl=1",
    agent:"HTTP Jireh/2.2",
  },
  "http-fenixvpn": {
    // 21.7 rotated the source; the former repo now serves an
    // update-notice stub (Version 1598, "ACTUALIZA NUESTRA APP").
    url:"https://raw.githubusercontent.com/Fenix1998x/GEN-SERVIDORES-NUEVO-13-12-2026-ACTUAL-ESTE/refs/heads/main/Fenix",
    agent:"HTTP FenixVPN/21.7",
  },
  "austroplus-vpn": {
    // 20.0.0 embedded updater moved to update-v16.json (catalog v0.2,
    // 6 servers/189 tweaks, ovpn_* fields); app does a plain
    // HttpURLConnection GET with no custom headers/auth.
    url:"https://raw.githubusercontent.com/spkhexx/vpnupdates/main/update-v16.json",
    agent:"AustroPlus VPN/20.0.0",
  },
  "ac-tunnel-vpn": {
    url:"https://rttunnelv2ray.xyz/api/files/app?json=7ef7a9a142eb1f77a56f",
    agent:"AC TUNNEL VPN/1.4",
  },
  "24clan-green": {
    url:"https://24clanvpn.com/updater/6d5d4a5fb3d053300c1a89f85dbf05",
    agent:"24clan VPN Green/3.3",
  },
  "hx-tunnel": {
    url:"https://ctxrelay.online/updater/e7aa9907021632c39b0e0573e11861",
    agent:"HX Tunnel VPN/Hx-Build14",
  },
  "mkk-hyper": {
    url:"https://f005.backblazeb2.com/file/mkkhyper/api_server.json",
    agent:"MKK Hyper VPN/2.9.3",
  },
  "ksh-vpn": {
    url:"https://vpn.kshadmin.com/api/servers",
    agent:"KSH VPN/1.3.6",
  },
  "my-tunnel-proxy": {
    url:"https://mfmpro.xyz/api/app?json=3c9a2a29f3a4180271da",
    agent:"My Tunnel Proxy/2.3",
  },
  "robust-tunnel": {
    url:"https://xkingvpn.xyz/api/files/app?json=beae113e6e46d674a068",
    agent:"Robust Tunnel VPN/isvsoft 16.4.7",
  },
  // Live catalog validated 2026-11-14 (v5.43, 29 servers, 105 tweaks).
  // URL and UA are exactly the verified script's CATALOG_URL / USER_AGENT.
  "royal-tunnel": {url:"https://exoticfastvip.xyz/api/app?json=7e68cd3b41df962babe0", agent:"Dalvik/2.1.0 (Linux; U; Android 13; Pixel 7)"},
  "trv-tunnel": {
    url:"https://trmrelay.store/updater/b67b57c85f49c34ee09fd87f2d6915",
    agent:"TRV TUNNEL/2.4",
  },
  "4u-tunnel-lite": {
    url:"https://ctxrelay.online/updater/08f9aa63574a055cffdac66783b05b",
    agent:"4U TUNNEL LITE/2.2",
  },
});
// All MKK sources are approved literals; no user-supplied download targets.
const MKK_SOURCES=Object.freeze({
  servers:"https://f005.backblazeb2.com/file/mkkhyper/api_server.json",
  static:"https://blaze-vpn.sgp1.digitaloceanspaces.com/sv.json",
  subscriptions:"https://f005.backblazeb2.com/file/mkkhyper/subscriptions.json",
  "legacy-subscriptions":"https://raw.githubusercontent.com/Tunzen665/flash-vpn/refs/heads/main/sub.json",
});
export function mkkSourceIds(){return Object.keys(MKK_SOURCES);}
const MAX_BYTES=8*1024*1024;
const DEADLINE_MS=30000;
const CONNECT_MS=10000;
const RETRY_CODES=new Set(["ECONNRESET","ETIMEDOUT","ESOCKETTIMEDOUT","ECONNREFUSED","EHOSTUNREACH","ENETUNREACH","EPIPE"]);

export class VpnProviderError extends Error {
  constructor(code,{retryable=false,httpStatus=null}={}) {super(code);this.code=code;this.retryable=retryable;this.httpStatus=httpStatus;}
}
function fail(code){throw new VpnProviderError(code);}
export function providerEnabled(id,env=process.env){
  if(SUPPLIED_IDS.has(id))return env.CLOUD_SERVER_VPN_ENABLED==="true"&&suppliedProviderConfigured(id,env);
  if(!Object.hasOwn(PROVIDERS,id) || env.CLOUD_SERVER_VPN_ENABLED!=="true")return false;
  if(id==="halcon-r-net")return halconConfigured(env);
  // CAT 169: HXC3 native material only in server env; fail-closed.
  if(id==="http-conexion")return httpConexionHxc3Configured(env);
  if(id==="alfaisal-tunnel-plus")return alfaisalConfigured(env);
  if(id!=="vip-snipher-pro")return true;
  const authorization=env.SPDECODE_VIP_SNIPHER_AUTHORIZATION;
  return typeof authorization==="string" && authorization.length<=2048 &&
    /^(Bearer|token) [!-~]+$/.test(authorization) && !/[\r\n]/.test(authorization);
}
export function providerIds(){return [...new Set([...Object.keys(PROVIDERS),...SUPPLIED_IDS])];}

async function vettedIpv4(host) {
  let list;
  try{list=await dns.lookup(host,{all:true,family:4,verbatim:true});}
  catch{fail("REMOTE_NETWORK_DENIED");}
  if(!Array.isArray(list)||!list.length||list.length>32||
     list.some(item=>item.family!==4||!publicIpv4(item.address)))
    fail("REMOTE_NETWORK_DENIED");
  return [...new Set(list.map(item=>item.address))].slice(0,8);
}

function pinnedRequest(url,ip,agent,timeout,headers={}, {method="GET",body=null,maxBytes=MAX_BYTES,allowUpdateRequired=false,allowPartial=false,keepAliveAgent=null}={}){
  return new Promise((resolve,reject)=>{
    const parsed=new URL(url);
    let settled=false,bytes=0;
    const chunks=[];
    const finish=(err,data)=>{
      if(settled)return;settled=true;
      if(err)reject(err);else resolve(data);
    };
    const transport=parsed.protocol==="http:"?http:https;
    const req=transport.request(parsed,{
      method,agent:keepAliveAgent??false,
      ...(parsed.protocol==="https:"?{rejectUnauthorized:true,minVersion:"TLSv1.2"}:{}),
      timeout,
      headers:{...headers,...(body?{"Content-Length":String(body.length)}:{}),"User-Agent":agent,"Accept-Encoding":"identity",...(keepAliveAgent?{}:{"Connection":"close"})},
      lookup:(host,options,callback)=>{
        if(host!==parsed.hostname)return callback(Object.assign(new Error("hostname"),{code:"EHOSTUNREACH"}));
        if(options?.all)return callback(null,[{address:ip,family:4}]);
        return callback(null,ip,4);
      },
    },res=>{
      const status=res.statusCode||0;
      if([301,302,307,308].includes(status)){
        const location=res.headers.location;
        res.resume();
        return finish(null,{redirect:location});
      }
      if(status!==200&&!(allowUpdateRequired&&status===426)&&!(allowPartial&&status===206)){
        res.resume();
        // Retry only transient upstream throttling/outages, never auth, TLS or
        // a redirected origin. The bound IP, TLS hostname and deadline remain.
        const retryable=[429,500,502,503,504].includes(status);
        return finish(new VpnProviderError("REMOTE_PROVIDER_UNAVAILABLE",{retryable,httpStatus:status}));
      }
      if((res.headers["content-encoding"]||"identity")!=="identity"){
        res.resume();return finish(new VpnProviderError("REMOTE_RESPONSE_INVALID"));
      }
      res.on("data",part=>{
        bytes+=part.length;
        if(bytes>Math.min(maxBytes,status===426?65536:maxBytes)){
          finish(new VpnProviderError("REMOTE_TOO_LARGE"));req.destroy();
          return;
        }
        chunks.push(part);
      });
      res.on("error",err=>finish(err));
      // A server that cuts the connection mid-body (AM Tunnel Lite does
      // this on every plain response) otherwise hangs until the request
      // timeout; fail fast with a retryable code instead.
      res.on("aborted",()=>finish(Object.assign(new Error("response aborted"),{code:"ECONNRESET"})));
      res.on("end",()=>finish(null,{data:Buffer.concat(chunks),...(status===426?{status}: {}),...(allowPartial&&status===206?{contentRange:res.headers["content-range"]||null}: {})}));
    });
    req.on("timeout",()=>req.destroy(Object.assign(new Error("timeout"),{code:"ETIMEDOUT"})));
    req.on("error",err=>finish(err));
    req.end(body??undefined);
  });
}

// The build39 app uses metadata policy + a signed POST, not a public GET.
async function downloadAlfaisal(provider){
  const config={SPDECODE_ALFAISAL_API_KEY:process.env.SPDECODE_ALFAISAL_API_KEY,
    SPDECODE_ALFAISAL_SIGNING_KEY:process.env.SPDECODE_ALFAISAL_SIGNING_KEY,
    SPDECODE_ALFAISAL_DEVICE_UUID:process.env.SPDECODE_ALFAISAL_DEVICE_UUID};
  const deadline=Date.now()+DEADLINE_MS;
  async function request(url,headers,options={}){
    const dest=new URL(url);
    // Both paths are build39 literals. Never follow metadata-provided URLs.
    if(dest.origin!==new URL(ALFAISAL_SOURCE).origin ||
       ![ALFAISAL_METADATA,ALFAISAL_SOURCE].includes(dest.origin+dest.pathname))fail("REMOTE_NETWORK_DENIED");
    const addresses=await vettedIpv4(dest.hostname);
    const remaining=deadline-Date.now();
    if(remaining<=0)fail("REMOTE_PROVIDER_UNAVAILABLE");
    let answer;
    try{answer=await pinnedRequest(url,addresses[0],provider.agent,
      Math.min(options.method==="POST"?20000:10000,remaining),headers,options);}
    catch(error){
      if(error instanceof VpnProviderError)throw error;
      fail("REMOTE_PROVIDER_UNAVAILABLE");
    }
    // A signed POST is never retried with a reused nonce, even on a 503.
    if(Object.hasOwn(answer,"redirect"))fail("REMOTE_NETWORK_DENIED");
    if(!Buffer.isBuffer(answer.data)||!answer.data.length)fail("REMOTE_RESPONSE_INVALID");
    return answer.data;
  }
  const metadata=new URL(ALFAISAL_METADATA);
  metadata.searchParams.set("json_client_capability","2");
  metadata.searchParams.set("device_uuid",config.SPDECODE_ALFAISAL_DEVICE_UUID);
  const raw=await request(metadata.href,{Accept:"application/json"});
  if(raw.length>1024*1024)fail("REMOTE_RESPONSE_INVALID");
  let policy;
  try{policy=JSON.parse(raw.toString("utf8"));}catch{fail("REMOTE_RESPONSE_INVALID");}
  if(!policy||Array.isArray(policy)||(policy.success!==undefined&&policy.success!==true)||policy.json_requires_integrity!==false)
    fail("REMOTE_PROVIDER_UNAVAILABLE");
  const signed=alfaisalRequest(config);
  const data=await request(ALFAISAL_SOURCE,signed.headers,{method:"POST",body:signed.body});
  if(data.subarray(0,64).toString("utf8").trimStart().startsWith("<"))fail("REMOTE_RESPONSE_INVALID");
  return data;
}

async function downloadHalcon(provider){
  const dest=new URL(HALCON_SOURCE);
  const addresses=await vettedIpv4(dest.hostname);
  const signed=halconRequest();
  let answer;
  try{answer=await pinnedRequest(HALCON_SOURCE,addresses[0],provider.agent,DEADLINE_MS,
    signed.headers,{method:"POST",body:signed.body});}
  catch(error){
    if(error instanceof VpnProviderError)throw error;
    fail("REMOTE_PROVIDER_UNAVAILABLE");
  }
  // Never forward signed headers to another path/origin or retry a signed POST.
  if(Object.hasOwn(answer,"redirect"))fail("REMOTE_NETWORK_DENIED");
  if(!Buffer.isBuffer(answer.data)||!answer.data.length||
     answer.data.subarray(0,64).toString("utf8").trimStart().startsWith("<"))fail("REMOTE_RESPONSE_INVALID");
  // Build1442 (CAT 159): the envelope password ends with the signed
  // timestamp, so pack it with the body for the offline worker
  // (Sibo precedent). Reusing a timestamp is rejected by the panel
  // as expired/replayed; this POST is never retried.
  const packed=Buffer.from(JSON.stringify({kind:"spdecode-halcon-catalog-v2",
    timestamp:signed.timestamp,body:answer.data.toString("base64")}));
  if(packed.length>MAX_BYTES)fail("REMOTE_TOO_LARGE");
  return packed;
}

async function downloadSpeicersPro(provider){
  // CAT 161: two fixed GETs exactly like the app (signed manifest,
  // then the SPCF1 file it binds by size/SHA-256). Redirects never
  // follow; only transient socket/HTTP failures retry on a vetted
  // IP. The packed bundle lets the offline worker re-verify both
  // signatures and the Version/count binding before serving.
  const deadline=Date.now()+DEADLINE_MS;
  async function get(url,accept,limit){
    const dest=new URL(url);
    if(dest.protocol!=="https:"||dest.hostname!=="gen.spei.click"||
       dest.port||dest.username||dest.password||dest.search||dest.hash)
      fail("REMOTE_NETWORK_DENIED");
    const addresses=await vettedIpv4(dest.hostname);
    const attempts=addresses.length===1?[addresses[0],addresses[0]]:addresses;
    for(const ip of attempts){
      const remaining=deadline-Date.now();
      if(remaining<=0)fail("REMOTE_PROVIDER_UNAVAILABLE");
      let answer;
      try{
        answer=await pinnedRequest(url,ip,provider.agent,
          Math.min(CONNECT_MS,remaining),
          {"Cache-Control":"no-cache",Accept:accept},
          {method:"GET",body:null,maxBytes:limit});
      }catch(error){
        if(error instanceof VpnProviderError){
          if(!error.retryable)throw error;
          continue;
        }
        if(!RETRY_CODES.has(error?.code))fail("REMOTE_PROVIDER_UNAVAILABLE");
        continue;
      }
      if(answer.redirect!==undefined)fail("REMOTE_NETWORK_DENIED");
      if(!Buffer.isBuffer(answer.data)||!answer.data.length||
         answer.data.length>limit)fail("REMOTE_RESPONSE_INVALID");
      return answer.data;
    }
    fail("REMOTE_PROVIDER_UNAVAILABLE");
  }
  const manifestBytes=await get(SPEICERS_MANIFEST_URL,
    "application/json",SPEICERS_MANIFEST_MAX);
  let manifest;
  try{manifest=speicersParseManifest(manifestBytes);}
  catch(error){fail(error.message);}
  const fileBytes=await get(manifest.url,
    "application/octet-stream",SPEICERS_FILE_MAX);
  try{speicersVerifyFile(manifest,fileBytes);}
  catch(error){fail(error.message);}
  const packed=speicersPackBundle(manifestBytes,fileBytes);
  if(packed.length>MAX_BYTES)fail("REMOTE_TOO_LARGE");
  return packed;
}

async function downloadHttpConexion(provider,{forceRefresh=false}={}){
  const deadline=Date.now()+DEADLINE_MS,options=HTTP_CONEXION_FIREBASE_OPTIONS;
  const base=`https://firebaseinstallations.googleapis.com/v1/projects/${options.project_id}/installations`;
  const remote=`https://firebaseremoteconfig.googleapis.com/v1/projects/${options.app_id.split(":")[1]}/namespaces/firebase:fetch`;
  async function request(url,requestOptions={}){
    const metadata=url===base||url===remote||new RegExp("^"+base.replace(/[.*+?^${}()|[\]\\]/g,"\\$&")+"/[A-Za-z0-9_-]{22}$").test(url);
    const parsed=new URL(url),remaining=deadline-Date.now();
    if(!metadata&&parsed.hostname!=="raw.githubusercontent.com")fail("REMOTE_NETWORK_DENIED");
    if(remaining<=0)fail("REMOTE_PROVIDER_UNAVAILABLE");
    const ips=await vettedIpv4(parsed.hostname);
    let answer;
    try{answer=await pinnedRequest(url,ips[0],metadata?"Dalvik/2.1.0":provider.agent,Math.min(CONNECT_MS,remaining),
      requestOptions.headers||HTTP_CONEXION_HEADERS,{method:requestOptions.method||"GET",body:requestOptions.body||null,
      maxBytes:metadata?1024*1024:MAX_BYTES});}
    catch(error){if(error instanceof VpnProviderError)throw error;fail("REMOTE_PROVIDER_UNAVAILABLE");}
    if(Object.hasOwn(answer,"redirect"))fail("REMOTE_NETWORK_DENIED");
    if(!Buffer.isBuffer(answer.data)||(!answer.data.length&&requestOptions.method!=="DELETE")||
       answer.data.subarray(0,64).toString("utf8").trimStart().startsWith("<"))fail("REMOTE_RESPONSE_INVALID");
    return answer.data;
  }
  let config=null;
  try{config=await httpConexionResolver.get(request,{force:forceRefresh});}
  catch{config=null;}
  // Firebase ockla_url rotates the source (today it points at the
  // app default HXC3 file); if Firebase is unavailable the app
  // default catalog_v3.hxc3 still serves. Legacy glyph catalogs
  // (pre-HXC3) still pack with gretta_pass.
  const sources=[config?config.source:HTTP_CONEXION_HXC3_SOURCE];
  let lastError=null;
  for(const source of sources){
    let bytes;
    try{bytes=await request(httpConexionRequestUrl(Date.now(),source));}
    catch(error){
      // Redirects/private DNS fail closed; only an unavailable
      // source falls through to the app default.
      if(error instanceof VpnProviderError&&
         error.code==="REMOTE_NETWORK_DENIED")throw error;
      lastError=error;continue;
    }
    try{
      if(isHttpConexionHxc3(bytes))
        return packHttpConexionHxc3Catalog(decryptHttpConexionHxc3(bytes));
      if(config&&source===config.source)
        return packHttpConexionCatalog(bytes,config.password);
      fail("REMOTE_RESPONSE_INVALID");
    }catch(error){
      if(error instanceof VpnProviderError)throw error;
      if(error.message==="REMOTE_NOT_CONFIGURED")fail("REMOTE_NOT_CONFIGURED");
      fail(error.message==="HTTP_CONEXION_BUNDLE_TOO_LARGE"?"REMOTE_TOO_LARGE":"REMOTE_RESPONSE_INVALID");
    }
  }
  throw lastError??new VpnProviderError("REMOTE_PROVIDER_UNAVAILABLE");
}

async function downloadThailand(provider,{forceRefresh=false}={}){
  const deadline=Date.now()+DEADLINE_MS,options=THAILAND_FIREBASE_OPTIONS;
  const base=`https://firebaseinstallations.googleapis.com/v1/projects/${options.project_id}/installations`;
  const remote=`https://firebaseremoteconfig.googleapis.com/v1/projects/${options.app_id.split(":")[1]}/namespaces/firebase:fetch`;
  const catalogUrl="https://globalvpn.uk/global_admin/api/server?package_name=thailand.vpn.globalvpn";
  async function request(url,requestOptions={}){
    const metadata=url===base||url===remote||(url.startsWith(base+"/")&&/^[A-Za-z0-9_-]{22}$/.test(url.slice(base.length+1)));
    if(!metadata&&url!==catalogUrl)fail("REMOTE_NETWORK_DENIED");
    const remaining=deadline-Date.now();if(remaining<=0)fail("REMOTE_PROVIDER_UNAVAILABLE");
    const addresses=await vettedIpv4(new URL(url).hostname);
    let answer;
    try{answer=await pinnedRequest(url,addresses[0],metadata?"Dalvik/2.1.0":provider.agent,Math.min(CONNECT_MS,remaining),
      requestOptions.headers||{},{method:requestOptions.method||"GET",body:requestOptions.body||null,maxBytes:metadata?1024*1024:MAX_BYTES});}
    catch(error){if(error instanceof VpnProviderError)throw error;fail("REMOTE_PROVIDER_UNAVAILABLE");}
    if(Object.hasOwn(answer,"redirect"))fail("REMOTE_NETWORK_DENIED");
    if(!Buffer.isBuffer(answer.data)||(!answer.data.length&&requestOptions.method!=="DELETE")||
       answer.data.subarray(0,64).toString("utf8").trimStart().startsWith("<"))fail("REMOTE_RESPONSE_INVALID");
    return answer.data;
  }
  let config;
  try{config=await thailandResolver.get(request,{force:forceRefresh});}catch{fail("REMOTE_PROVIDER_UNAVAILABLE");}
  return request(config.source);
}

const AM_CHUNK=16384;
const AM_MAX_RANGE_RETRIES=8;
async function downloadAmTunnelLite(provider){
  // Live catalog validated 2026-11-22 (Version 4.6, 172 free servers, 137
  // payloads). LiteSpeed cuts every response to multiples of 16 KiB and
  // closes the connection: a plain GET aborts after 98-115 KiB, so the
  // catalog is fetched by 16 KiB ranges with resumption, exactly like the
  // app and the Python decoder (codec.fetch_catalog). Without the Android
  // UA the server answers 403. No redirects, ever.
  const deadline=Date.now()+DEADLINE_MS;
  const parsed=new URL(provider.url);
  const chunks=[];let start=0,total=null,retries=0;
  while(total===null||start<total){
    const remaining=deadline-Date.now();if(remaining<=0)fail("REMOTE_PROVIDER_UNAVAILABLE");
    const addresses=await vettedIpv4(parsed.hostname);
    let answer;
    try{answer=await pinnedRequest(provider.url,addresses[0],provider.agent,Math.min(CONNECT_MS,remaining),
      {Range:`bytes=${start}-${start+AM_CHUNK-1}`},{allowPartial:true});}
    catch(error){
      if(error instanceof VpnProviderError && !error.retryable)throw error;
      if(++retries>AM_MAX_RANGE_RETRIES)fail("REMOTE_PROVIDER_UNAVAILABLE");
      continue;
    }
    if(Object.hasOwn(answer,"redirect"))fail("REMOTE_NETWORK_DENIED");
    const data=answer.data;
    if(!Buffer.isBuffer(data)||!data.length){
      if(++retries>AM_MAX_RANGE_RETRIES)fail("REMOTE_PROVIDER_UNAVAILABLE");
      continue;
    }
    if(answer.contentRange!==undefined){
      const match=/^bytes \d+-\d+\/(\d+)$/.exec(answer.contentRange||"");
      if(!match)fail("REMOTE_RESPONSE_INVALID");
      total=Number(match[1]);
    }else if(total===null){
      // A 200 without ranges is the whole body (defensive; the live
      // server always answers 206 to a Range request).
      total=data.length;
    }
    retries=0;chunks.push(data);start+=data.length;
    if(total!==null&&start>total)fail("REMOTE_RESPONSE_INVALID");
  }
  const body=Buffer.concat(chunks);
  if(total===null||body.length!==total||!body.length)fail("REMOTE_RESPONSE_INVALID");
  return body;
}

async function downloadTunneltweak(provider){
  const deadline=Date.now()+DEADLINE_MS;
  try{return await resolveTunneltweakCatalog(async build=>{
    const parsed=new URL(provider.url),remaining=deadline-Date.now();
    if(remaining<=0)fail("REMOTE_PROVIDER_UNAVAILABLE");
    const addresses=await vettedIpv4(parsed.hostname);
    let answer;
    try{answer=await pinnedRequest(provider.url,addresses[0],provider.agent,Math.min(CONNECT_MS,remaining),
      {...provider.headers,"x-app-version":String(build)},{allowUpdateRequired:true});}
    catch(error){if(error instanceof VpnProviderError)throw error;fail("REMOTE_PROVIDER_UNAVAILABLE");}
    if(Object.hasOwn(answer,"redirect"))fail("REMOTE_NETWORK_DENIED");
    return answer;
  });}catch(error){
    if(error instanceof VpnProviderError)throw error;
    fail(error.message==="REMOTE_RESPONSE_INVALID"?"REMOTE_RESPONSE_INVALID":"REMOTE_PROVIDER_UNAVAILABLE");
  }
}

async function downloadOpentunnelPublic(provider,deadline){
  // Single fixed GET, same pinned transport as the generic path. This id
  // never follows redirects (see the deny list in downloadVpnCatalog).
  const dest=new URL(provider.url);
  const addresses=await vettedIpv4(dest.hostname);
  const attempts=addresses.length===1?[addresses[0],addresses[0]]:addresses;
  for(const ip of attempts){
    const remaining=deadline-Date.now();
    if(remaining<=0)fail("REMOTE_PROVIDER_UNAVAILABLE");
    let answer;
    try{answer=await pinnedRequest(dest.href,ip,provider.agent,Math.min(CONNECT_MS,remaining),{});}
    catch(error){
      if(error instanceof VpnProviderError){if(!error.retryable)throw error;continue;}
      if(!RETRY_CODES.has(error?.code))fail("REMOTE_PROVIDER_UNAVAILABLE");
      continue;
    }
    if(Object.hasOwn(answer,"redirect"))fail("REMOTE_NETWORK_DENIED");
    if(!Buffer.isBuffer(answer.data)||!answer.data.length||answer.data.length>MAX_BYTES)
      fail("REMOTE_RESPONSE_INVALID");
    return answer.data;
  }
  fail("REMOTE_PROVIDER_UNAVAILABLE");
}

async function downloadWinzapVpn(provider){
  // Live catalog validated 2026-11-23 (config_version 1, 19 countries, 177 servers, 0 VIP;
  // two consecutive downloads byte-identical). Single fixed GET, same pinned transport as
  // the generic path: vetted public IPv4, TLS >= 1.2, exact approved path on port 2083 with
  // the mandatory device_id query. This id never follows redirects (see the deny list in
  // downloadVpnCatalog). No auth, no signature; the server answers 422 without device_id.
  const deadline=Date.now()+DEADLINE_MS;
  const dest=new URL(provider.url);
  const addresses=await vettedIpv4(dest.hostname);
  const attempts=addresses.length===1?[addresses[0],addresses[0]]:addresses;
  for(const ip of attempts){
    const remaining=deadline-Date.now();
    if(remaining<=0)fail("REMOTE_PROVIDER_UNAVAILABLE");
    let answer;
    try{answer=await pinnedRequest(dest.href,ip,provider.agent,Math.min(CONNECT_MS,remaining),{});}
    catch(error){
      if(error instanceof VpnProviderError){if(!error.retryable)throw error;continue;}
      if(!RETRY_CODES.has(error?.code))fail("REMOTE_PROVIDER_UNAVAILABLE");
      continue;
    }
    if(Object.hasOwn(answer,"redirect"))fail("REMOTE_NETWORK_DENIED");
    if(!Buffer.isBuffer(answer.data)||!answer.data.length||answer.data.length>MAX_BYTES)
      fail("REMOTE_RESPONSE_INVALID");
    return answer.data;
  }
  fail("REMOTE_PROVIDER_UNAVAILABLE");
}

function gtkxOpen(ecdh,clientPub,clientNonce,blob){
  // GTKX box (pm1.f): "GTKX" || 0x02 || 65 || serverPub(65) ||
  // gcmNonce(12) || plen u32be || AES-256-GCM ciphertext+tag.
  // Key = HKDF-SHA256(salt=clientNonce, ikm=ECDH secret,
  // info="GTK/servers/v2"||clientPub||serverPub); AAD =
  // "GTKX"||0x02||serverPub||clientNonce.
  if(!Buffer.isBuffer(blob)||blob.length<=87||blob.subarray(0,4).toString()!=="GTKX"||
     blob[4]!==2||blob[5]!==65)fail("REMOTE_RESPONSE_INVALID");
  const serverPub=blob.subarray(6,71),gcmNonce=blob.subarray(71,83);
  const plen=blob.readUInt32BE(83);
  if(plen<1||plen>=20971521||blob.length-87<plen)fail("REMOTE_RESPONSE_INVALID");
  const body=blob.subarray(87,87+plen);
  let secret;
  try{secret=ecdh.computeSecret(serverPub);}catch{fail("REMOTE_RESPONSE_INVALID");}
  const prk=createHmac("sha256",clientNonce).update(secret).digest();
  const key=createHmac("sha256",prk)
    .update(Buffer.concat([Buffer.from("GTK/servers/v2"),clientPub,serverPub,Buffer.from([1])]))
    .digest();
  const decipher=createDecipheriv("aes-256-gcm",key,gcmNonce);
  decipher.setAAD(Buffer.concat([Buffer.from("GTKX"),Buffer.from([2]),serverPub,clientNonce]));
  decipher.setAuthTag(body.subarray(body.length-16));
  try{
    return Buffer.concat([decipher.update(body.subarray(0,body.length-16)),decipher.final()]);
  }catch{fail("REMOTE_RESPONSE_INVALID");}
}

async function downloadGtkVpn(provider){
  // GTK VPN 1.0.1750 lazy catalog: single fixed GET on :9443 with the
  // app's GTKX handshake headers (ephemeral EC P-256, X-Lazy-Creds: 1).
  // Same pinned transport as the generic path; never redirects. The
  // decrypted lazy JSON goes to the worker; per-server credentials
  // stay Play-Integrity gated upstream (partial honest result).
  const deadline=Date.now()+DEADLINE_MS;
  const dest=new URL(provider.url);
  const addresses=await vettedIpv4(dest.hostname);
  const attempts=addresses.length===1?[addresses[0],addresses[0]]:addresses;
  for(const ip of attempts){
    const remaining=deadline-Date.now();
    if(remaining<=0)fail("REMOTE_PROVIDER_UNAVAILABLE");
    const ecdh=createECDH("prime256v1");ecdh.generateKeys();
    const clientPub=ecdh.getPublicKey(null,"uncompressed");
    const clientNonce=randomBytes(32);
    const headers={...provider.headers,
      "X-Kx-Pub":clientPub.toString("base64url"),
      "X-Kx-Nonce":clientNonce.toString("base64url"),
      "X-Lazy-Creds":"1"};
    let answer;
    try{answer=await pinnedRequest(dest.href,ip,provider.agent,Math.min(CONNECT_MS,remaining),headers);}
    catch(error){
      if(error instanceof VpnProviderError){if(!error.retryable)throw error;continue;}
      if(!RETRY_CODES.has(error?.code))fail("REMOTE_PROVIDER_UNAVAILABLE");
      continue;
    }
    if(Object.hasOwn(answer,"redirect"))fail("REMOTE_NETWORK_DENIED");
    if(!Buffer.isBuffer(answer.data)||!answer.data.length||answer.data.length>MAX_BYTES)
      fail("REMOTE_RESPONSE_INVALID");
    return gtkxOpen(ecdh,clientPub,clientNonce,answer.data);
  }
  fail("REMOTE_PROVIDER_UNAVAILABLE");
}

async function downloadMsyVpn(provider){
  // Live catalog validated 2026-11-25 (catalog_version 64, 3 servers, 18
  // configs). Single fixed GET over plain HTTP (the app fetches the same
  // URL with a raw socket; the generic path rejects non-HTTPS, so this
  // dedicated downloader fetches it with pinnedRequest instead — the
  // transport already supports http:, same vetted IPv4 pinning, no
  // redirects). The endpoint is shared with S Tunnel (supplied), which
  // uses the same fixed URL.
  const deadline=Date.now()+DEADLINE_MS;
  const dest=new URL(provider.url);
  const addresses=await vettedIpv4(dest.hostname);
  const attempts=addresses.length===1?[addresses[0],addresses[0]]:addresses;
  for(const ip of attempts){
    const remaining=deadline-Date.now();
    if(remaining<=0)fail("REMOTE_PROVIDER_UNAVAILABLE");
    let answer;
    try{answer=await pinnedRequest(dest.href,ip,provider.agent,Math.min(CONNECT_MS,remaining),{});}
    catch(error){
      if(error instanceof VpnProviderError){if(!error.retryable)throw error;continue;}
      if(!RETRY_CODES.has(error?.code))fail("REMOTE_PROVIDER_UNAVAILABLE");
      continue;
    }
    if(Object.hasOwn(answer,"redirect"))fail("REMOTE_NETWORK_DENIED");
    if(!Buffer.isBuffer(answer.data)||!answer.data.length||answer.data.length>MAX_BYTES)
      fail("REMOTE_RESPONSE_INVALID");
    return answer.data;
  }
  fail("REMOTE_PROVIDER_UNAVAILABLE");
}

// DTunnel VPN 4.5.8 (2026-11-25): the live catalog is a gRPC call, not a
// plain HTTP GET, so the generic path (pinnedRequest) cannot fetch it.
// downloadDtunnelVpn below speaks gRPC over the built-in node:http2
// transport (TLS, ALPN h2, no external grpc library): one unary call to
// com.app.config.ConfigService/getConfigsV2 with the request protobuf
// {user_id} and the response field `data` extracted. The user_id is a
// SERVER SECRET: it is read ONLY from SPDECODE_DTUNNEL_VPN_REQUEST_ID
// (added to /etc/spdecode/cloud.env on the VPS) and never logged, never
// shipped to the worker, never in the repo. Missing or non-UUID value
// fails REMOTE_NOT_CONFIGURED. NOTE: the variable is intentionally
// distinct from dtunnel-mod's secretHeader.env
// (cloud/web/lib/dtunnel-credentials.server.mjs, SPDECODE_DTUNNEL_REQUEST_ID
// with fallback DEFAULT_DTUNNEL_REQUEST_ID), so the two apps never share
// a token.
const DTUNNEL_GRPC_AUTHORITY="grpc.dtunnel.com.br";
const DTUNNEL_GRPC_PATH="/com.app.config.ConfigService/getConfigsV2";
const DTUNNEL_GRPC_MAX_BYTES=8*1024*1024;
const _DTUNNEL_UUID=/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

function _dtunnelGrpcFrame(userId){
  // gRPC frame: 0x00 + 4-byte BE length + protobuf {user_id: string = 1}
  // (tag 0x0A, varint length, UTF-8 bytes).
  const id=Buffer.from(userId,"utf8");
  const message=Buffer.concat([Buffer.from([0x0a,id.length]),id]);
  const header=Buffer.alloc(5);
  header[0]=0;
  header.writeUInt32BE(message.length,1);
  return Buffer.concat([header,message]);
}

function _dtunnelGrpcData(frames){
  // Concatenate all DATA frames; parse the 5-byte gRPC headers; the
  // first message (compressed flag 0) is the response protobuf.
  let offset=0;
  let payload=null;
  while(offset+5<=frames.length){
    const compressed=frames[offset];
    const length=frames.readUInt32BE(offset+1);
    if(offset+5+length>frames.length)fail("REMOTE_RESPONSE_INVALID");
    if(compressed!==0)fail("REMOTE_RESPONSE_INVALID");
    if(payload===null)payload=frames.subarray(offset+5,offset+5+length);
    offset+=5+length;
  }
  if(offset!==frames.length||payload===null)fail("REMOTE_RESPONSE_INVALID");
  // Response protobuf: field 1 (tag 0x0A) is the `data` string.
  if(payload.length<2||payload[0]!==0x0a)fail("REMOTE_RESPONSE_INVALID");
  let pos=1,len=0,shift=0;
  for(;;){
    if(pos>=payload.length)fail("REMOTE_RESPONSE_INVALID");
    const byte=payload[pos++];
    len|=(byte&0x7f)<<shift;
    if((byte&0x80)===0)break;
    shift+=7;
    if(shift>28)fail("REMOTE_RESPONSE_INVALID");
  }
  if(pos+len>payload.length)fail("REMOTE_RESPONSE_INVALID");
  return payload.subarray(pos,pos+len);
}

async function downloadDtunnelVpn(envName="SPDECODE_DTUNNEL_VPN_REQUEST_ID",clientVersion="4.5.8"){
  const userId=process.env[envName];
  if(typeof userId!=="string"||!_DTUNNEL_UUID.test(userId))fail("REMOTE_NOT_CONFIGURED");
  const deadline=Date.now()+DEADLINE_MS;
  const addresses=await vettedIpv4(DTUNNEL_GRPC_AUTHORITY);
  const attempts=addresses.length===1?[addresses[0],addresses[0]]:addresses;
  for(const ip of attempts){
    const remaining=deadline-Date.now();
    if(remaining<=0)fail("REMOTE_PROVIDER_UNAVAILABLE");
    const client=http2.connect(`https://${DTUNNEL_GRPC_AUTHORITY}`,{
      lookup:(host,options,callback)=>{
        if(host!==DTUNNEL_GRPC_AUTHORITY)return callback(Object.assign(new Error("hostname"),{code:"EHOSTUNREACH"}));
        if(options?.all)return callback(null,[{address:ip,family:4}]);
        return callback(null,ip,4);
      },
    });
    try{
      const data=await new Promise((resolve,reject)=>{
        const timer=setTimeout(()=>{
          client.destroy();
          reject(new VpnProviderError("REMOTE_PROVIDER_UNAVAILABLE",{retryable:true}));
        },remaining);
        timer.unref?.();
        let status=0,grpcStatus=null,settled=false;
        const chunks=[];
        let bytes=0;
        const done=(error,value)=>{
          if(settled)return;settled=true;
          clearTimeout(timer);
          if(error)reject(error);else resolve(value);
        };
        client.on("error",error=>done(error));
        const req=client.request({
          ":method":"POST",
          ":path":DTUNNEL_GRPC_PATH,
          "content-type":"application/grpc",
          "te":"trailers",
          "client-version":clientVersion,
        });
        req.on("response",headers=>{
          status=headers[":status"]||0;
          if(headers["grpc-status"]!==undefined)grpcStatus=headers["grpc-status"];
        });
        req.on("trailers",headers=>{grpcStatus=headers["grpc-status"];});
        req.on("data",part=>{
          bytes+=part.length;
          if(bytes>DTUNNEL_GRPC_MAX_BYTES){req.close();done(new VpnProviderError("REMOTE_TOO_LARGE"));return;}
          chunks.push(part);
        });
        req.on("end",()=>{
          if(status!==200)return done(new VpnProviderError("REMOTE_PROVIDER_UNAVAILABLE",{retryable:[429,500,502,503,504].includes(status)}));
          if(grpcStatus!==null&&grpcStatus!=="0")return done(new VpnProviderError("REMOTE_PROVIDER_UNAVAILABLE",{retryable:false}));
          try{done(null,_dtunnelGrpcData(Buffer.concat(chunks)));}
          catch(error){done(error);}
        });
        req.on("error",error=>done(error));
        req.end(_dtunnelGrpcFrame(userId));
      });
      return data;
    }catch(error){
      if(error instanceof VpnProviderError){if(!error.retryable)throw error;continue;}
      if(!RETRY_CODES.has(error?.code))fail("REMOTE_PROVIDER_UNAVAILABLE");
      continue;
    }finally{
      client.destroy();
    }
  }
  fail("REMOTE_PROVIDER_UNAVAILABLE");
}

// CAT 164 VTunnel pair (2026-12-20). SSH T PROJECT 1.1.5/code 6018:
// REST GET bundle with X-App-Id = SPDECODE_SSHTPROJECT_CLIENT_ID (server
// secret, private ZIP). The origin answers one fixed 301 to the panel
// host; only that exact redirect (same path, painel-vtunnel host) is
// followed, with the secret header re-sent only there. The text/bundle
// keys (SPDECODE_SSHTPROJECT_TEXT_KEY_B64 / _BUNDLE_KEY_B64) never reach
// the broker: the text key goes to the decoder-worker env only.
const SSHTPROJECT_BUNDLE_URL="https://grpc-vtunnel.sshtproject.com/api/v1/config/bundle";
const SSHTPROJECT_PANEL_URL="https://painel-vtunnel.sshtproject.com/api/v1/config/bundle";
async function downloadSshTProject(provider){
  const clientId=process.env.SPDECODE_SSHTPROJECT_CLIENT_ID;
  if(typeof clientId!=="string"||!/^[\x21-\x7e]{1,512}$/.test(clientId))
    fail("REMOTE_NOT_CONFIGURED");
  const deadline=Date.now()+DEADLINE_MS;
  let target=SSHTPROJECT_BUNDLE_URL;
  for(let hop=0;hop<2;hop++){
    const remaining=deadline-Date.now();
    if(remaining<=0)fail("REMOTE_PROVIDER_UNAVAILABLE");
    const addresses=await vettedIpv4(new URL(target).hostname);
    let answer=null,lastError=null;
    for(const ip of addresses.length===1?[addresses[0],addresses[0]]:addresses){
      const budget=deadline-Date.now();
      if(budget<=0)fail("REMOTE_PROVIDER_UNAVAILABLE");
      try{
        answer=await pinnedRequest(target,ip,provider.agent,
          Math.min(CONNECT_MS,budget),{"X-App-Id":clientId});
        break;
      }catch(error){
        lastError=error;
        if(error instanceof VpnProviderError){if(!error.retryable)throw error;}
        else if(!RETRY_CODES.has(error?.code))fail("REMOTE_PROVIDER_UNAVAILABLE");
      }
    }
    if(!answer)throw lastError instanceof VpnProviderError?lastError:
      new VpnProviderError("REMOTE_PROVIDER_UNAVAILABLE");
    if(answer.redirect!==undefined){
      // Only the one fixed origin->panel redirect, never a vendor URL.
      if(hop===0&&target===SSHTPROJECT_BUNDLE_URL&&
         answer.redirect===SSHTPROJECT_PANEL_URL){target=SSHTPROJECT_PANEL_URL;continue;}
      fail("REMOTE_NETWORK_DENIED");
    }
    if(!Buffer.isBuffer(answer.data)||!answer.data.length||answer.data.length>MAX_BYTES||
       answer.data.subarray(0,256).toString("utf8").trimStart().startsWith("<"))
      fail("REMOTE_RESPONSE_INVALID");
    return answer.data;
  }
  fail("REMOTE_NETWORK_DENIED");
}

// ZR CONECTA VPN 1.1.6/code 456: gRPC GetConfigBundle (empty request)
// on the VTunnel authority, x-app-id = SPDECODE_ZR_CONECTA_VPN_APP_ID
// (server secret, private ZIP). Response is the plain protobuf
// ConfigBundleResponse; the offline worker parses it. Same pinned
// http2 transport as downloadDtunnelVpn.
const VTUNNEL_GRPC_AUTHORITY="grpc-vtunnel.sshtproject.com";
const VTUNNEL_GRPC_PATH="/com.app.config.ConfigService/GetConfigBundle";
async function downloadZrConectaVpn(){
  const appId=process.env.SPDECODE_ZR_CONECTA_VPN_APP_ID;
  if(typeof appId!=="string"||!/^[\x21-\x7e]{1,512}$/.test(appId))
    fail("REMOTE_NOT_CONFIGURED");
  const deadline=Date.now()+DEADLINE_MS;
  const addresses=await vettedIpv4(VTUNNEL_GRPC_AUTHORITY);
  const attempts=addresses.length===1?[addresses[0],addresses[0]]:addresses;
  for(const ip of attempts){
    const remaining=deadline-Date.now();
    if(remaining<=0)fail("REMOTE_PROVIDER_UNAVAILABLE");
    const client=http2.connect(`https://${VTUNNEL_GRPC_AUTHORITY}`,{
      lookup:(host,options,callback)=>{
        if(host!==VTUNNEL_GRPC_AUTHORITY)return callback(Object.assign(new Error("hostname"),{code:"EHOSTUNREACH"}));
        if(options?.all)return callback(null,[{address:ip,family:4}]);
        return callback(null,ip,4);
      },
    });
    try{
      const data=await new Promise((resolve,reject)=>{
        const timer=setTimeout(()=>{
          client.destroy();
          reject(new VpnProviderError("REMOTE_PROVIDER_UNAVAILABLE",{retryable:true}));
        },remaining);
        timer.unref?.();
        let status=0,grpcStatus=null,settled=false;
        const chunks=[];
        let bytes=0;
        const done=(error,value)=>{
          if(settled)return;settled=true;
          clearTimeout(timer);
          if(error)reject(error);else resolve(value);
        };
        client.on("error",error=>done(error));
        const req=client.request({
          ":method":"POST",
          ":path":VTUNNEL_GRPC_PATH,
          "content-type":"application/grpc",
          "te":"trailers",
          "user-agent":"grpc-java-okhttp/1.68.0",
          "x-device-id":randomUUID(),
          "x-app-id":appId,
          "x-vtunnel-reply":"native-grpc",
          "x-vtunnel-nonce-bin":randomBytes(32).toString("base64"),
        });
        req.on("response",headers=>{
          status=headers[":status"]||0;
          if(headers["grpc-status"]!==undefined)grpcStatus=headers["grpc-status"];
        });
        req.on("trailers",headers=>{grpcStatus=headers["grpc-status"];});
        req.on("data",part=>{
          bytes+=part.length;
          if(bytes>MAX_BYTES){req.close();done(new VpnProviderError("REMOTE_TOO_LARGE"));return;}
          chunks.push(part);
        });
        req.on("end",()=>{
          if(status!==200)return done(new VpnProviderError("REMOTE_PROVIDER_UNAVAILABLE",{retryable:[429,500,502,503,504].includes(status)}));
          if(grpcStatus!==null&&grpcStatus!=="0")return done(new VpnProviderError("REMOTE_PROVIDER_UNAVAILABLE",{retryable:false}));
          const frames=Buffer.concat(chunks);
          let offset=0,payload=null;
          while(offset+5<=frames.length){
            const compressed=frames[offset];
            const length=frames.readUInt32BE(offset+1);
            if(offset+5+length>frames.length||compressed!==0)
              return done(new VpnProviderError("REMOTE_RESPONSE_INVALID"));
            if(payload===null)payload=frames.subarray(offset+5,offset+5+length);
            offset+=5+length;
          }
          if(offset!==frames.length||payload===null||!payload.length)
            return done(new VpnProviderError("REMOTE_RESPONSE_INVALID"));
          done(null,payload);
        });
        req.on("error",error=>done(error));
        const header=Buffer.alloc(5); // empty request message
        req.end(header);
      });
      return data;
    }catch(error){
      if(error instanceof VpnProviderError){if(!error.retryable)throw error;continue;}
      if(!RETRY_CODES.has(error?.code))fail("REMOTE_PROVIDER_UNAVAILABLE");
      continue;
    }finally{
      client.destroy();
    }
  }
  fail("REMOTE_PROVIDER_UNAVAILABLE");
}

// OpenTunnel variant B (Pedro, 2026-11-19): the app sends the user's own
// device_id in the op 12 request; the broker invents that device's pair
// (spdecode-... / spdecode-...), registers it with ONE POST generate for
// the whole catalog, and merges sshUser/sshPass per server BEFORE the
// worker, so rawText==structuredJson parity still holds. No deviceId (old
// APK) serves the public list byte-identical to before: a single GET, no
// POST, no account generation. The GET pre-check (?username=) is skipped
// on purpose: the broker invents a fresh pair per load, so there is
// nothing stored to pre-check. A failed generate never fails the catalog:
// the public list is served with every server marked credentialsMissing.
async function downloadOpentunnel(provider,{deviceId=null}={}){
  // One shared 30 s budget for the GET plus the generate POST, like the
  // generic path: a slow GET must not grant the POST a fresh deadline.
  const deadline=Date.now()+DEADLINE_MS;
  const publicBytes=await downloadOpentunnelPublic(provider,deadline);
  if(!deviceId)return publicBytes;
  if(!isValidOpentunnelDeviceId(deviceId))fail("INVALID_REQUEST");
  let doc;
  try{doc=JSON.parse(publicBytes.toString("utf8"));}catch{fail("REMOTE_RESPONSE_INVALID");}
  if(!doc||typeof doc!=="object"||Array.isArray(doc)||!Array.isArray(doc.servers)||
     !doc.servers.length)fail("REMOTE_RESPONSE_INVALID");
  const credentials=inventOpentunnelCredentials();
  let merged;
  try{
    const remaining=deadline-Date.now();
    if(remaining<=0)fail("REMOTE_PROVIDER_UNAVAILABLE");
    const addresses=await vettedIpv4(new URL(OPENTUNNEL_GENERATE_URL).hostname);
    const body=buildGenerateBody(deviceId,credentials);
    const payload=Buffer.from(JSON.stringify(body),"utf8");
    let answer;
    const budget=deadline-Date.now();
    if(budget<=0)fail("REMOTE_PROVIDER_UNAVAILABLE");
    try{answer=await pinnedRequest(OPENTUNNEL_GENERATE_URL,addresses[0],provider.agent,
      Math.min(CONNECT_MS,budget),{"Content-Type":"application/json; charset=UTF-8"},
      {method:"POST",body:payload});}
    catch(error){
      // Never retry a generation POST: a timed-out POST may already have
      // registered the pair server-side. One attempt, then degrade.
      if(error instanceof VpnProviderError)throw error;
      fail("REMOTE_PROVIDER_UNAVAILABLE");
    }
    if(!answer)fail("REMOTE_PROVIDER_UNAVAILABLE");
    if(Object.hasOwn(answer,"redirect"))fail("REMOTE_NETWORK_DENIED");
    if(!Buffer.isBuffer(answer.data)||!answer.data.length)fail("REMOTE_RESPONSE_INVALID");
    merged=mergeOpentunnelGenerateResult(doc,answer.data.toString("utf8"),credentials);
  }catch(error){
    if(error instanceof VpnProviderError&&error.code==="INVALID_REQUEST")throw error;
    merged=markOpentunnelCredentialsMissing(doc);
  }
  try{return packOpentunnelCatalog(merged);}
  catch(error){fail(error.message);}
}

async function downloadCatnet(provider){
  const headers=catnetHeaders(),deadline=Date.now()+DEADLINE_MS;
  async function get(url,maxBytes){
    const addresses=await vettedIpv4(new URL(url).hostname);
    const remaining=deadline-Date.now();
    if(remaining<=0)fail("REMOTE_PROVIDER_UNAVAILABLE");
    let answer;
    for(let attempt=0;attempt<2;attempt++){
      const budget=deadline-Date.now();if(budget<=0)fail("REMOTE_PROVIDER_UNAVAILABLE");
      try{answer=await pinnedRequest(url,addresses[attempt%addresses.length],provider.agent,Math.min(CONNECT_MS,budget),headers,{maxBytes});break;}
      catch(error){
        const transient=[502,503,504].includes(error.httpStatus)||RETRY_CODES.has(error.code);
        if(attempt===0&&transient)continue;
        if(error instanceof VpnProviderError)throw error;
        fail("REMOTE_PROVIDER_UNAVAILABLE");
      }
    }
    if(Object.hasOwn(answer,"redirect"))fail("REMOTE_NETWORK_DENIED");
    if(!Buffer.isBuffer(answer.data)||!answer.data.length||
       answer.data.subarray(0,64).toString("utf8").trimStart().startsWith("<"))fail("REMOTE_RESPONSE_INVALID");
    return answer.data;
  }
  const preflight=await get(CATNET_PREFLIGHT,65536);
  try{catnetPreflight(preflight);}catch(error){
    fail(["REMOTE_NOT_CONFIGURED","REMOTE_PROVIDER_UNAVAILABLE"].includes(error.message)?error.message:"REMOTE_RESPONSE_INVALID");
  }
  return get(CATNET_SOURCE,MAX_BYTES);
}

// CAT 164 same tanda: BOOST 3.7.11/code 100112 (com.proxy.fastnode).
// Live catalog verified 2026-12-20 complete: guest oath_login, then
// main (26 countries/124 nodes), game (8/29) and stream (7/32),
// 3773 leaf fields, 0 sealed. Transport exactly like the app: V-*
// headers, random 16-char AES-128-CBC key/IV wrapped RSA-4096 PKCS1
// in V-Encrypt-Key, POST bodies {data:AES-CBC/base64}, response data
// AES-CBC/base64. Guest mfp is "02"+base64 of the device fingerprint
// JSON RSA-1024 chunk-encrypted (117-byte chunks); android_id is a
// SERVER SECRET from SPDECODE_BOOST_ANDROID_ID only (private
// tokens.env, never git/chat/worker). V-Run-Model is omitted on
// purpose: "1" is the app's emulator flag and guest then fails 10059.
// No Play Integrity/AppCheck in the app.
const BOOST_PUBLIC_KEY="MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAy6odix5Gs3idq/0o8yodQ1sJKopcFki9cK2tzcSkgF5SAIUx6hED6rEB1cfXDDz+6cMUUYJMKDqggFSLc0apW7RVuGlB09aduJ4bnjfabAZsrv4gHmFH48CwD+ZScQ+/bIhCgPf6tBuZQFfUmKhDEeqM/CUtdsZQ0sVYYAetcCxklVtIPL8JKS6lbkOekVXP3UmP/rs5YG3CTyNIYCm55ChBJcPvnC0TOjzisPKH3v33mhpIjbWifZXIuX1OUG/48OfRM0MmM+zAsfFdgaSS+CkXEcvNqH0Izw8Xf69TSSpHYWfLKL2cwsiuYphHCPH5AsiG19p+qQx7rhu0S966Dt67wQP1Tlfs0aPacSOp7JpL8iAbKaLz/DRMLvlIomBl/iFkaYL8/Hvlo2I228acBqtoiw3G8HQqS1WinpzqofR39XTPQJOWj7pZt3FmzcRks8esf9srh4d0RkSh6Jy9exlMrHlkYJ9eqrtv/xWhEdVxKkp/kPSt/RKGe9i/y21EYxtSmi/vU0w2YA6RJ+qnDCNmfjo3k4cA63/c8NFkWUmb3ogXY31KRnFXThw6shC804Nb0gZi2mGOvUMVR49Dujf/l/s8HffRRgPRIjFbr41an2g75pBoRZLo1Gv1s7zcQfoDrYel4Gqs+0rXM5FsdC1/KpC5qBcUS9ghs3NUNAkCAwEAAQ==";
const BOOST_FINGERPRINT_KEY="MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCXQ8fUn3aJfePWl+72zueR1/favtGo5qF/9ojsui027QwU4yod7joKVPG7Lg4Cdxp9UQCXji6jJ5a7kAWb9NWrq0mss3t491w2H3Ff/xjIIcWIjf8avMqB3Al1FpOONIM7nmIEhO7PdHnRlDLvBhnT+7Txe4Euw3dqZHKEarUk1QIDAQAB";
function _boostRandom16(){
  const alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  return [...randomBytes(16)].map(b=>alphabet[b%alphabet.length]).join("");
}
async function downloadBoostVpn(provider){
  const androidId=process.env.SPDECODE_BOOST_ANDROID_ID;
  if(typeof androidId!=="string"||!/^[0-9a-fA-F]{8,64}$/.test(androidId))
    fail("REMOTE_NOT_CONFIGURED");
  const key=_boostRandom16(),iv=_boostRandom16();
  const encryptKey=publicEncrypt(
    {key:Buffer.from(BOOST_PUBLIC_KEY,"base64"),format:"der",type:"spki",
     padding:constants.RSA_PKCS1_PADDING},
    Buffer.from(`${key}|${iv}`,"utf8")).toString("base64");
  const aesEncrypt=text=>{
    const cipher=createCipheriv("aes-128-cbc",Buffer.from(key),Buffer.from(iv));
    return Buffer.concat([cipher.update(text,"utf8"),cipher.final()]).toString("base64");
  };
  const aesDecrypt=text=>{
    const decipher=createDecipheriv("aes-128-cbc",Buffer.from(key),Buffer.from(iv));
    return Buffer.concat([decipher.update(Buffer.from(text,"base64")),decipher.final()]).toString("utf8");
  };
  const deadline=Date.now()+DEADLINE_MS;
  const addresses=await vettedIpv4("api.getboost.app");
  async function call(path,body,token){
    const headers={"V-App-Sn":"fastnode","V-App-Version":"3.7.11",
      "V-Brand":"Xiaomi","V-Device-Type":"Android","V-Device-Model":"Redmi 14C",
      "V-System-Version":"14","V-App-Language":"en","V-Encrypt-Key":encryptKey,
      ...(token?{"V-Access-Token":token}:{}),
      ...(body!==undefined?{"Content-Type":"application/json; charset=utf-8"}:{})};
    const payload=body===undefined?null:
      Buffer.from(JSON.stringify({data:aesEncrypt(JSON.stringify(body))}),"utf8");
    let answer,lastError;
    for(let attempt=0;attempt<2;attempt++){
      const budget=deadline-Date.now();
      if(budget<=0)fail("REMOTE_PROVIDER_UNAVAILABLE");
      try{
        answer=await pinnedRequest(`https://api.getboost.app/${path}`,
          addresses[attempt%addresses.length],provider.agent,
          Math.min(CONNECT_MS,budget),headers,
          {method:body===undefined?"GET":"POST",body:payload});
        break;
      }catch(error){
        lastError=error;
        const transient=[429,500,502,503,504].includes(error.httpStatus)||RETRY_CODES.has(error.code);
        if(attempt===0&&transient)continue;
        if(error instanceof VpnProviderError)throw error;
        fail("REMOTE_PROVIDER_UNAVAILABLE");
      }
    }
    if(!answer)throw lastError instanceof VpnProviderError?lastError:
      new VpnProviderError("REMOTE_PROVIDER_UNAVAILABLE");
    if(Object.hasOwn(answer,"redirect"))fail("REMOTE_NETWORK_DENIED");
    let doc;
    try{doc=JSON.parse(answer.data.toString("utf8"));}catch{fail("REMOTE_RESPONSE_INVALID");}
    if(doc.error_code!==10000||typeof doc.data!=="string"||!doc.data)
      fail("REMOTE_RESPONSE_INVALID");
    try{return JSON.parse(aesDecrypt(doc.data));}
    catch{fail("REMOTE_RESPONSE_INVALID");}
  }
  const fingerprint=JSON.stringify({
    meta:{sdk_ver:"a3.0.0",app_ver:"3.7.11",platform:"Android"},
    app_info:{android_id:`${androidId}a`,os:"Android 14"},
    native_info:{product_brand:"xiaomi",product_model:"23129RAA4G"}});
  const fpBytes=Buffer.from(fingerprint,"utf8"),chunks=[];
  for(let offset=0;offset<fpBytes.length;offset+=117){
    chunks.push(publicEncrypt(
      {key:Buffer.from(BOOST_FINGERPRINT_KEY,"base64"),format:"der",type:"spki",
       padding:constants.RSA_PKCS1_PADDING},
      fpBytes.subarray(offset,offset+117)));
  }
  const guest=await call("api/v2/sso/oath_login",
    {mfp:"02"+Buffer.concat(chunks).toString("base64")});
  const token=guest?.access_token;
  if(typeof token!=="string"||!token)fail("REMOTE_RESPONSE_INVALID");
  const main=await call("api/v4/node/list",{protocol:-1,variant_key:1},token);
  const game=await call("api/v1/game/node/list",undefined,token);
  const stream=await call("api/v1/stream/node/list",undefined,token);
  const bundle=Buffer.from(JSON.stringify({main,game,stream}),"utf8");
  if(!bundle.length||bundle.length>MAX_BYTES)fail("REMOTE_TOO_LARGE");
  return bundle;
}

// CAT 165: ARTHUR VPN free networks, exactly like the app (1.15.1):
// GET /v1/free -> items[{id,label}], then POST /v1/free/connect
// {"id":...} per item -> {label,tunnel}. Plain HttpURLConnection in
// the app: no auth, activation code, Play Integrity or AppCheck on
// the free route; POST carries Content-Type application/json only.
// The coded (Orange) /v1/activate route needs the user's own code
// and is never called here. Fail closed on any malformed item.
async function downloadArthurVpn(provider){
  const deadline=Date.now()+DEADLINE_MS;
  const addresses=await vettedIpv4("arthur-vpn-admin.onrender.com");
  async function call(path,body){
    const budget=deadline-Date.now();
    if(budget<=0)fail("REMOTE_PROVIDER_UNAVAILABLE");
    const answer=await pinnedRequest(
      `https://arthur-vpn-admin.onrender.com${path}`,
      addresses[0],provider.agent,Math.min(CONNECT_MS,budget),
      body===undefined?{}:{"Content-Type":"application/json"},
      {method:body===undefined?"GET":"POST",
       body:body===undefined?null:Buffer.from(JSON.stringify(body),"utf8")});
    if(Object.hasOwn(answer,"redirect"))fail("REMOTE_NETWORK_DENIED");
    try{return JSON.parse(answer.data.toString("utf8"));}
    catch{fail("REMOTE_RESPONSE_INVALID");}
  }
  const list=await call("/v1/free");
  if(!list||!Array.isArray(list.items)||!list.items.length||
     list.items.length>32)fail("REMOTE_RESPONSE_INVALID");
  const items=[];
  for(const item of list.items){
    if(!item||!Number.isSafeInteger(item.id)||
       typeof item.label!=="string"||!item.label)
      fail("REMOTE_RESPONSE_INVALID");
    const doc=await call("/v1/free/connect",{id:item.id});
    if(!doc||!doc.tunnel||typeof doc.tunnel!=="object"||
       Array.isArray(doc.tunnel)||!Object.keys(doc.tunnel).length)
      fail("REMOTE_RESPONSE_INVALID");
    items.push({id:item.id,
      label:typeof doc.label==="string"&&doc.label?doc.label:item.label,
      tunnel:doc.tunnel});
  }
  const bundle=Buffer.from(JSON.stringify({items}),"utf8");
  if(!bundle.length||bundle.length>MAX_BYTES)fail("REMOTE_TOO_LARGE");
  return bundle;
}

export async function downloadVpnCatalog(id,source=id==="jyfast-vpn-ultra"?"free":id==="v2ray-tunnel-plus"?"base64":"servers",options={}){
  // Existing CATNET keeps its dedicated preflight resolver. Every supplied
  // literal source uses the same pinned DNS/TLS transport as older providers.
  if(id==="kays-vpn"){
    // CAT 161: dedicated broker below (boot + catalog + payload2).
    if(source!=="servers")fail("UNSUPPORTED_FORMAT");
    if(!providerEnabled(id))fail("REMOTE_NOT_CONFIGURED");
    return downloadKaysFull();
  }
  if(id==="singapore-plus-vpn"){
    // CAT 169: dedicated signed broker below (app_list + one
    // remote_session per granted server; premium stays sealed).
    if(source!=="servers")fail("UNSUPPORTED_FORMAT");
    if(!providerEnabled(id))fail("REMOTE_NOT_CONFIGURED");
    return downloadSingaporePlus();
  }
  if(id==="net-spark-smoker"){
    // CAT 176: dedicated broker below (ref8+proxy8+rec4 on ONE
    // keep-alive pinned connection; the flow is IP-bound).
    if(source!=="servers")fail("UNSUPPORTED_FORMAT");
    if(!providerEnabled(id))fail("REMOTE_NOT_CONFIGURED");
    return downloadNetSparkSmoker();
  }
  if(id==="techplug-vpn"){
    // CAT 167 same tanda: dedicated broker below (challenge +
    // activate + profiles + connect per profile, lease released).
    if(source!=="servers")fail("UNSUPPORTED_FORMAT");
    if(!providerEnabled(id))fail("REMOTE_NOT_CONFIGURED");
    return downloadTechplug();
  }
  if(SUPPLIED_IDS.has(id)&&id!=="catnet-vpn"){
    if(source!=="servers")fail("UNSUPPORTED_FORMAT");
    if(!providerEnabled(id))fail("REMOTE_NOT_CONFIGURED");
    // Static supplied (Stark): extracted copy only, no network fetch.
    if(suppliedStaticCatalog(id))return suppliedStaticMarker(id);
    return downloadSupplied(id,options);
  }
  const provider=PROVIDERS[id];
  if(!provider)fail("UNSUPPORTED_FORMAT");
  if(!providerEnabled(id))fail("REMOTE_NOT_CONFIGURED");
  if(id==="thailand-vpn"){
    if(source!=="servers")fail("UNSUPPORTED_FORMAT");
    return downloadThailand(provider,options);
  }
  if(id==="am-tunnel-lite"){
    if(source!=="servers")fail("UNSUPPORTED_FORMAT");
    return downloadAmTunnelLite(provider);
  }
  if(id==="tunneltweak"){
    if(source!=="servers")fail("UNSUPPORTED_FORMAT");
    return downloadTunneltweak(provider);
  }
  if(id==="winzap-vpn"){
    if(source!=="servers")fail("UNSUPPORTED_FORMAT");
    return downloadWinzapVpn(provider);
  }
  if(id==="gtk-vpn"){
    if(source!=="servers")fail("UNSUPPORTED_FORMAT");
    return downloadGtkVpn(provider);
  }
  if(id==="msy-vpn"){
    if(source!=="servers")fail("UNSUPPORTED_FORMAT");
    return downloadMsyVpn(provider);
  }
  if(id==="dtunnel-vpn"){
    if(source!=="servers")fail("UNSUPPORTED_FORMAT");
    return downloadDtunnelVpn();
  }
  if(id==="conecta-http"){
    if(source!=="servers")fail("UNSUPPORTED_FORMAT");
    return downloadDtunnelVpn("SPDECODE_CONECTA_HTTP_REQUEST_ID","5.0.0");
  }
  // CAT 164 DTunnel white-labels: same gRPC transport, per-app secret env.
  if(id==="vpn-lurzavic"){
    if(source!=="servers")fail("UNSUPPORTED_FORMAT");
    return downloadDtunnelVpn("SPDECODE_VPN_LURZAVIC_REQUEST_ID","5.0.0");
  }
  if(id==="trymos"){
    if(source!=="servers")fail("UNSUPPORTED_FORMAT");
    return downloadDtunnelVpn("SPDECODE_TRYMOS_REQUEST_ID","5.0.0");
  }
  if(id==="the-king-vpn"){
    if(source!=="servers")fail("UNSUPPORTED_FORMAT");
    return downloadDtunnelVpn("SPDECODE_THEKINGVPN_REQUEST_ID","5.0.0");
  }
  if(id==="angelonet"){
    if(source!=="servers")fail("UNSUPPORTED_FORMAT");
    return downloadDtunnelVpn("SPDECODE_ANGELONET_REQUEST_ID","5.0.0");
  }
  if(id==="silkroad-vpn"){
    if(source!=="servers")fail("UNSUPPORTED_FORMAT");
    return downloadDtunnelVpn("SPDECODE_SILKROAD_VPN_REQUEST_ID","5.0.0");
  }
  if(id==="ssh-t-project"){
    if(source!=="servers")fail("UNSUPPORTED_FORMAT");
    return downloadSshTProject(provider);
  }
  if(id==="zr-conecta-vpn"){
    if(source!=="servers")fail("UNSUPPORTED_FORMAT");
    return downloadZrConectaVpn();
  }
  if(id==="arthur-vpn"){
    if(source!=="servers")fail("UNSUPPORTED_FORMAT");
    return downloadArthurVpn(provider);
  }
  if(id==="boost"){
    if(source!=="servers")fail("UNSUPPORTED_FORMAT");
    return downloadBoostVpn(provider);
  }
  if(id==="catnet-vpn"){
    if(source!=="servers")fail("UNSUPPORTED_FORMAT");
    return downloadCatnet(provider);
  }
  if(id==="http-conexion"){
    if(source!=="servers")fail("UNSUPPORTED_FORMAT");
    return downloadHttpConexion(provider,options);
  }
  if(id==="halcon-r-net"){
    if(source!=="servers")fail("UNSUPPORTED_FORMAT");
    return downloadHalcon(provider);
  }
  if(id==="speicers-pro-vpn"){
    if(source!=="servers")fail("UNSUPPORTED_FORMAT");
    return downloadSpeicersPro(provider);
  }
  if(id==="alfaisal-tunnel-plus"){
    if(source!=="servers")fail("UNSUPPORTED_FORMAT");
    return downloadAlfaisal(provider);
  }
  if(id==="opentunnel-ssh"){
    if(source!=="servers")fail("UNSUPPORTED_FORMAT");
    return downloadOpentunnel(provider,options);
  }
  // Read the secret per request, only for the fixed VIP updater. Never expose it
  // in the public catalog, worker payload, provider switches or error messages.
  const headers=id==="vip-snipher-pro" ?
    {...provider.headers,Authorization:process.env.SPDECODE_VIP_SNIPHER_AUTHORIZATION} : provider.headers;
  if(id!=="mkk-hyper" && !Object.hasOwn(PAIRED_SOURCES,id) && source!=="servers")fail("UNSUPPORTED_FORMAT");
  if(id==="mkk-hyper" && !Object.hasOwn(MKK_SOURCES,source))fail("UNSUPPORTED_FORMAT");
  if(Object.hasOwn(PAIRED_SOURCES,id) && !Object.hasOwn(PAIRED_SOURCES[id],source))fail("UNSUPPORTED_FORMAT");
  const initial=new URL(id==="mkk-hyper"?MKK_SOURCES[source]:
    Object.hasOwn(PAIRED_SOURCES,id)?PAIRED_SOURCES[id][source]:provider.url);
  const jyfast=id==="jyfast-vpn-ultra";
  if((jyfast ? (initial.protocol!=="http:"||initial.port!=="85"||initial.hostname!=="dev.jenrri.shop")
               : (initial.protocol!=="https:"||initial.port)) || initial.username||initial.password||
     initial.hash)fail("REMOTE_NETWORK_DENIED");
  const deadline=Date.now()+DEADLINE_MS;
  let target=initial.href;
  const visited=new Set();
  for(let hop=0;hop<3;hop++){
    if(visited.has(target))fail("REMOTE_NETWORK_DENIED");
    visited.add(target);
    const dest=new URL(target);
    if(dest.protocol!==initial.protocol||dest.host!==initial.host||dest.username||
       dest.password||dest.search!==initial.search||dest.hash||dest.port!==initial.port)fail("REMOTE_NETWORK_DENIED");
    const addresses=await vettedIpv4(dest.hostname);
    let redirected=false;
    // A single-address CDN sometimes drops one request. Retry once on the
    // *same revalidated public IPv4* only for temporary HTTP/socket errors.
    const attempts=addresses.length===1?[addresses[0],addresses[0]]:addresses;
    for(const ip of attempts){
      const remaining=deadline-Date.now();
      if(remaining<=0)fail("REMOTE_PROVIDER_UNAVAILABLE");
      let answer;
      try{answer=await pinnedRequest(target,ip,provider.agent,Math.min(CONNECT_MS,remaining),headers,
        {method:provider.method??"GET",body:provider.body??null});}
      catch(error){
        if(error instanceof VpnProviderError){
          if(!error.retryable)throw error;
          continue;
        }
        // TLS/certificate errors and definitive HTTP statuses never retry.
        if(!RETRY_CODES.has(error?.code))fail("REMOTE_PROVIDER_UNAVAILABLE");
        continue;
      }
      if(answer.redirect!==undefined){
        if(["kham-vpn","opentunnel-ssh","md-proxy-vpn","xxpicore-tunnel","speigo-vpn-configs","speigo-vpn-ssh","litron-vpn","litron-pro-vpn","genis-vpn","http-conexion","namo-vpn","fnf-tunnel-bd","alsaher-vip","ha-tunnel-plus","ultra-tunnel","mm-tunnel","zig-tunnel","enaa-tunnel","izph-vpn-pro","vip-snipher-pro","netcol-vpn","wolf-custom-vpn","tunneldoom-vpn","mtm-tunnel-lite","mnr-tunnel-plus","bd-net-vpn","aura-net-vpn","apna-vpn","any-vpn","speicers-pro-vpn","7net-vpn","gcp-vpn","netflux-vpn","maya-tun-pro","pm-tunnel-lite","am-tunnel-lite","xhypher-tunnel-pro","focus-vpn-cloud","freedom-vpn","http-internet-infinito","megatunnel","mx-tunnel-pro","rjc-tunnel-pro","rmp-tunnel-pro","rmp-tunnel-lite","http-jireh","winzap-vpn","bshield-net","ways-tunnel","alsaherfree","pulse-tunnel","irfan-vpn","katiba-vpn","stlray-vpn","thaivpn-connect","exoticfast-vpn","asl-tunnel","sentinel-tunnel","v2ray-injector","dgm-tunnel","creeb-tunnel","teamhz-plus","crissenhz-servers","gtk-vpn"].includes(id)||Object.hasOwn(PAIRED_SOURCES,id))fail("REMOTE_NETWORK_DENIED");
        const next=answer.redirect;
        if(typeof next!=="string"||next.length>2048)fail("REMOTE_NETWORK_DENIED");
        target=new URL(next,dest).href;
        redirected=true;
        break;
      }
      if(!Buffer.isBuffer(answer.data)||answer.data.length===0||
         answer.data.length>MAX_BYTES)fail("REMOTE_RESPONSE_INVALID");
      if(id==="xxpicore-tunnel" && answer.data.subarray(0,256).toString("utf8").trimStart().startsWith("<"))
        fail("REMOTE_RESPONSE_INVALID");
      return answer.data;
    }
    if(!redirected)fail("REMOTE_PROVIDER_UNAVAILABLE");
  }
  fail("REMOTE_NETWORK_DENIED");
}

async function downloadSupplied(id,options={}){
  let requests;try{requests=suppliedRequests(id,process.env,options);}catch(error){fail(error.message);}
  const sources={};const deadline=Date.now()+DEADLINE_MS;
  const fetchSupplied=async(request,requestUrl)=>{
    const url=new URL(requestUrl);
    // Two owner-supplied apps use HTTP. Exceptions are exact URL literals,
    // never a client URL or an arbitrary host, port, redirect or query.
    // CHIDO TUNNEL VIP: exact vendor host:port/path over HTTP; the
    // only variable part is the hwid query (guest literal or the
    // user's own 16-hex HWID validated in the gateway).
    const chidoPlain=url.protocol==="http:"&&url.hostname==="chidito1-gc.com"&&
      url.port==="81"&&url.pathname==="/chidotunel/api.php"&&
      [...url.searchParams.keys()].length===1&&
      /^(spdecode|[0-9a-f]{16})$/.test(url.searchParams.get("hwid")||"");
    const plain=chidoPlain||["http://servers.jk5.fun/servers.json","http://unifi.thai-vpn.com/app-patch/patch-siam-3",
     // SiboVPN 2.0.7 (CAT 158): bootstrap HTTP exacto IP:puerto de la app, proof HMAC en cabeceras; nunca otra URL/puerto/query.
     "http://102.210.146.77:3000/api/app/bootstrap"].includes(requestUrl);
    // SL Tunnel (CAT 148) signed configs live on the exact vendor
    // host:port literal in supplied-integrations.json; no other
    // explicit port is ever allowed.
    const slPort=url.hostname==="api.zarray.online"&&url.port==="2096";
    if((url.protocol!=="https:"&&!plain)||(url.port&&!slPort&&!plain)||url.username||url.password||url.hash)fail("REMOTE_NETWORK_DENIED");
    const addresses=await vettedIpv4(url.hostname);
    let bytes;
    for(const ip of addresses.length===1?[addresses[0],addresses[0]]:addresses){
      const remaining=deadline-Date.now();if(remaining<=0)fail("REMOTE_PROVIDER_UNAVAILABLE");
      try{
        const answer=await pinnedRequest(url.href,ip,request.agent,Math.min(CONNECT_MS,remaining),request.headers,
          {method:request.method,body:request.body});
        if(answer.redirect!==undefined)fail("REMOTE_NETWORK_DENIED");
        bytes=answer.data;break;
      }catch(error){
        if(error instanceof VpnProviderError){if(!error.retryable)throw error;}
        else if(!RETRY_CODES.has(error?.code))fail("REMOTE_PROVIDER_UNAVAILABLE");
      }
    }
    if(!bytes)fail("REMOTE_PROVIDER_UNAVAILABLE");
    if(!Buffer.isBuffer(bytes)||!bytes.length||bytes.length>MAX_BYTES||
       bytes.subarray(0,256).toString("utf8").trimStart().startsWith("<"))fail("REMOTE_RESPONSE_INVALID");
    return bytes;
  };
  for(const request of requests){
    let currentUrl=request.url;
    let bytes=await fetchSupplied(request,currentUrl);
    // CAT 168 Guruz family: follow the catalog's own url_updater
    // (validated exact guruzgh-ed raw URL for the same file in
    // guruz-updater.mjs) so a vendor repo move does not freeze the
    // card on a stale catalog. Max 3 hops, no cycles; if a hop
    // fails, the already-downloaded catalog is served instead.
    if(request.followUrlUpdater){
      const visited=new Set([currentUrl]);
      for(let hop=0;hop<3;hop++){
        const next=guruzNextUrl(id,bytes,currentUrl);
        if(!next||visited.has(next))break;
        visited.add(next);
        try{bytes=await fetchSupplied(request,next);currentUrl=next;}
        catch{break;}
      }
    }
    sources[request.name]=bytes;
  }
  if(id==="sibo-vpn"){
    // CAT 158: el sobre ENV2 se abre con el contexto device|nonce de
    // ESTA peticion; el broker lo empaqueta con el cuerpo para el
    // bridge offline (sin red en el worker). Nunca se reintenta con
    // otro nonce ni se sigue redirect (ya rechazado arriba).
    const head=requests[0].headers;
    const packed=Buffer.from(JSON.stringify({kind:"spdecode-sibo-catalog-v1",
      deviceId:head["x-device-id"],nonce:head["x-sibo-nonce"],
      body:sources.servers.toString("base64")}));
    if(packed.length>MAX_BYTES)fail("REMOTE_TOO_LARGE");
    return packed;
  }
  if(id==="cloud-custom"){
    // CAT 146: the live catalog is two private GitHub
    // directory listings (custom-codes1/public + /servers). Expand
    // each listing here, fetching only validated .json file names
    // from the same fixed repos with the same operator token; no
    // client URL, no download_url from the listing is ever followed.
    const bundle={public:[],servers:[]};
    for(const request of requests){
      let listing;
      try{listing=JSON.parse(sources[request.name].toString("utf8"));}
      catch{fail("REMOTE_RESPONSE_INVALID");}
      if(!Array.isArray(listing)||listing.length>200)fail("REMOTE_RESPONSE_INVALID");
      for(const entry of listing){
        if(!entry||entry.type!=="file"||typeof entry.name!=="string"||
           !/^[A-Za-z0-9._-]+\.json$/.test(entry.name)||entry.name.startsWith("_")||
           !Number.isSafeInteger(entry.size)||entry.size<1||entry.size>1048576)
          continue;
        const repo=request.name==="public"?"public":"servers";
        const fileRequest={...request,
          url:"https://api.github.com/repos/custom-codes1/"+repo+
              "/contents/config/"+encodeURIComponent(entry.name)+"?ref=main"};
        const url=new URL(fileRequest.url);
        const addresses=await vettedIpv4(url.hostname);
        let bytes;
        for(const ip of addresses.length===1?[addresses[0],addresses[0]]:addresses){
          const remaining=deadline-Date.now();if(remaining<=0)fail("REMOTE_PROVIDER_UNAVAILABLE");
          try{
            const answer=await pinnedRequest(url.href,ip,fileRequest.agent,
              Math.min(CONNECT_MS,remaining),fileRequest.headers,
              {method:"GET",body:null});
            if(answer.redirect!==undefined)fail("REMOTE_NETWORK_DENIED");
            bytes=answer.data;break;
          }catch(error){
            if(error instanceof VpnProviderError){if(!error.retryable)throw error;}
            else if(!RETRY_CODES.has(error?.code))fail("REMOTE_PROVIDER_UNAVAILABLE");
          }
        }
        if(!bytes)fail("REMOTE_PROVIDER_UNAVAILABLE");
        let fileDoc;
        try{fileDoc=JSON.parse(bytes.toString("utf8"));}
        catch{fail("REMOTE_RESPONSE_INVALID");}
        if(!fileDoc||typeof fileDoc.content!=="string")fail("REMOTE_RESPONSE_INVALID");
        const content=Buffer.from(fileDoc.content.replace(/\s+/g,""),"base64");
        if(!content.length||content.length>1048576)fail("REMOTE_RESPONSE_INVALID");
        bundle[request.name].push({name:entry.name,content:content.toString("utf8")});
      }
    }
    const packed=Buffer.from(JSON.stringify(bundle));
    if(packed.length>MAX_BYTES)fail("REMOTE_TOO_LARGE");
    return packed;
  }
  try{return packSuppliedCatalog(id,sources);}catch(error){fail(error.message);}
}

const kaysDelay=ms=>new Promise(resolve=>setTimeout(resolve,ms));
// One fixed Kays RPC over the pinned transport. Only transient
// socket/HTTP failures retry (fresh connection, same read-only RPC
// body for boot; payload2 callers rebuild with a fresh nonce when
// the app itself denies 409/429). Redirects never follow.
async function kaysRpc(request,deadline){
  const url=new URL(request.url);
  if(![KAYS_CATALOG_URL,KAYS_BOOT_URL,KAYS_PAYLOAD_URL].includes(request.url)||
     url.username||url.password||url.hash)fail("REMOTE_NETWORK_DENIED");
  const addresses=await vettedIpv4(url.hostname);
  let last=null;
  for(let attempt=0;attempt<4;attempt++){
    const remaining=deadline-Date.now();
    if(remaining<=0)fail("REMOTE_PROVIDER_UNAVAILABLE");
    try{
      const answer=await pinnedRequest(request.url,
        addresses[attempt%addresses.length],request.agent,
        Math.min(CONNECT_MS,remaining),request.headers,
        {method:request.method,body:request.body});
      if(answer.redirect!==undefined)fail("REMOTE_NETWORK_DENIED");
      if(!Buffer.isBuffer(answer.data)||!answer.data.length||
         answer.data.length>MAX_BYTES||
         answer.data.subarray(0,256).toString("utf8").trimStart().startsWith("<"))
        fail("REMOTE_RESPONSE_INVALID");
      return answer.data;
    }catch(error){
      last=error;
      const transient=(error instanceof VpnProviderError&&error.retryable)||
        RETRY_CODES.has(error?.code);
      if(!transient||attempt===3)break;
      await kaysDelay(500*(attempt+1));
    }
  }
  if(last instanceof VpnProviderError)throw last;
  fail("REMOTE_PROVIDER_UNAVAILABLE");
}
// TECHPLUG VPN 1.0.3 (CAT 167 same tanda): one fixed-origin account
// flow over the pinned transport. The operator code lives only in
// env; the device key is derived deterministically from it, so the
// account sees one registered device. Every lease is released.
async function techplugRpc(request,deadline){
  const url=new URL(request.url);
  if(url.protocol!=="https:"||url.hostname!=="techplug-vpn-production.up.railway.app"||
     url.port||url.username||url.password||url.hash||
     !["/v1/challenge","/v1/activate","/v1/profiles","/v1/connect","/v1/xray/disconnect"].includes(url.pathname))
    fail("REMOTE_NETWORK_DENIED");
  const addresses=await vettedIpv4(url.hostname);
  const remaining=deadline-Date.now();
  if(remaining<=0)fail("REMOTE_PROVIDER_UNAVAILABLE");
  let answer;
  try{
    answer=await pinnedRequest(request.url,addresses[0],request.agent,
      Math.min(CONNECT_MS,remaining),request.headers,
      {method:request.method,body:request.body});
  }catch(error){
    if(error instanceof VpnProviderError)throw error;
    fail("REMOTE_PROVIDER_UNAVAILABLE");
  }
  if(answer.redirect!==undefined)fail("REMOTE_NETWORK_DENIED");
  if(!Buffer.isBuffer(answer.data)||!answer.data.length||
     answer.data.length>MAX_BYTES)fail("REMOTE_RESPONSE_INVALID");
  let doc;try{doc=JSON.parse(answer.data.toString("utf8"));}
  catch{fail("REMOTE_RESPONSE_INVALID");}
  if(!doc||typeof doc!=="object"||Array.isArray(doc))
    fail("REMOTE_RESPONSE_INVALID");
  return doc;
}
async function downloadTechplug(code=parseTechplugCode(process.env.SPDECODE_TECHPLUG_CODE)){
  if(!code)fail("REMOTE_NOT_CONFIGURED");
  const deadline=Date.now()+DEADLINE_MS;
  const proof=async purpose=>techplugProof(code,purpose,
    await techplugRpc(techplugChallengeRequest(code,purpose),deadline));
  const activated=await techplugRpc(techplugRequest("/v1/activate",
    {...await proof("activate"),code}),deadline);
  if(typeof activated.token!=="string"||!activated.token||
     !activated.account||typeof activated.account!=="object")
    fail("REMOTE_RESPONSE_INVALID");
  const token=activated.token;
  const listed=await techplugRpc(
    techplugRequest("/v1/profiles",null,token),deadline);
  if(!Array.isArray(listed.profiles)||!listed.profiles.length||
     listed.profiles.length>64)fail("REMOTE_RESPONSE_INVALID");
  const connects=[];
  for(const profile of listed.profiles){
    if(!profile||typeof profile.id!=="string"||!profile.id)
      fail("REMOTE_RESPONSE_INVALID");
    const result=await techplugRpc(techplugRequest("/v1/connect",
      {...await proof("connect"),profile_id:profile.id},token),deadline);
    if(result.engine!=="xray"||!result.config||
       typeof result.config!=="object"||Array.isArray(result.config))
      fail("REMOTE_RESPONSE_INVALID");
    connects.push({profile:result.profile||profile,config:result.config});
    if(typeof result.lease==="string"&&result.lease){
      try{await techplugRpc(techplugRequest("/v1/xray/disconnect",
        {lease:result.lease},token),deadline);}catch{}
    }
  }
  try{return techplugPackBundle(activated.account,listed.profiles,connects);}
  catch(error){fail(error.message);}
}
// Singapore Plus VPN (CAT 169): signed app_list + remote_session per
// granted server over the pinned transport. Only the two fixed paths
// on the fixed host are ever requested; redirects never follow. The
// HMAC secret stays in env (singapore-plus-protocol.mjs); the bundle
// handed to the worker carries opened catalog data only. Premium
// servers answer access_denied and ship metadata-only (honest
// partial); a granted server whose session fails also stays sealed,
// never invented. telegram_link/tunneled_packages/counters stripped.
async function singaporeRpc(request,deadline){
  const url=new URL(request.url);
  if(url.protocol!=="https:"||url.hostname!=="vpn.usermatrix.my.id"||
     !["/api/servers.php","/api/remote_session.php"].includes(url.pathname)||
     url.username||url.password||url.hash)fail("REMOTE_NETWORK_DENIED");
  const addresses=await vettedIpv4(url.hostname);
  let last=null;
  for(const ip of addresses){
    const remaining=deadline-Date.now();
    if(remaining<=0)fail("REMOTE_PROVIDER_UNAVAILABLE");
    try{
      const answer=await pinnedRequest(url.href,ip,request.agent,
        Math.min(CONNECT_MS,remaining),request.headers,
        {method:"POST",body:request.body});
      if(answer.redirect!==undefined)fail("REMOTE_NETWORK_DENIED");
      if(!Buffer.isBuffer(answer.data)||!answer.data.length||
         answer.data.length>MAX_BYTES)fail("REMOTE_RESPONSE_INVALID");
      return JSON.parse(answer.data.toString("utf8"));
    }catch(error){
      if(error instanceof VpnProviderError&&!error.retryable)throw error;
      if(error instanceof SyntaxError)fail("REMOTE_RESPONSE_INVALID");
      last=error;
    }
  }
  throw last??new VpnProviderError("REMOTE_PROVIDER_UNAVAILABLE",{retryable:true});
}
async function downloadSingaporePlus(){
  const deadline=Date.now()+DEADLINE_MS;
  let list;try{list=await singaporeRpc(singaporePlusAppListRequest(),deadline);}
  catch(error){fail(error.code??"REMOTE_PROVIDER_UNAVAILABLE");}
  const servers=list?.data?.servers;
  if(!list?.success||!Array.isArray(servers)||!servers.length||
     servers.length>2048)fail("REMOTE_RESPONSE_INVALID");
  const deviceId=singaporePlusDeviceId();
  let opened=0;const sealedIds=[];
  for(const server of servers){
    if(!server||typeof server!=="object"||server.id===undefined)
      fail("REMOTE_RESPONSE_INVALID");
    if(server.Access_Granted!==1){sealedIds.push(server.id);continue;}
    let config=null;
    try{
      const reply=await singaporeRpc(
        singaporePlusSessionRequest(server.id),deadline);
      const bundle=reply?.success?reply?.data?.encrypted_bundle:null;
      if(bundle)config=singaporePlusDecryptBundle(bundle,deviceId)
        [String(server.id)]??null;
    }catch{config=null;}
    if(config&&typeof config==="object"){
      for(const field of ["Vconfig","Username","Password","allowed_package"])
        if(config[field])server[field]=config[field];
    }
    if(server.Vconfig)opened++;else sealedIds.push(server.id);
  }
  if(!opened)fail("REMOTE_PROVIDER_UNAVAILABLE");
  try{return singaporePlusPackBundle(servers,list.data.summary??null,
    opened,sealedIds);}
  catch(error){fail(error.message);}
}
async function downloadKaysFull(){
  // Catalog RPC is a read-only POST; kaysRpc retries transient
  // transport failures (observed live 2026-12-20: intermittent
  // connection resets) before the boot/payload phase.
  const deadline=Date.now()+DEADLINE_MS;
  const catalogBytes=await kaysRpc(kaysCatalogRequest(),deadline);
  return downloadKays(catalogBytes,deadline);
}
async function downloadKays(catalogBytes,deadline){
  let catalog;try{catalog=kaysParseCatalog(catalogBytes);}
  catch(error){fail(error.message);}
  // Boot keys only open kvpn1: payloads in the worker; a boot failure
  // must not kill an otherwise complete link catalog.
  let bootKeys=[];
  try{bootKeys=kaysParseBoot(await kaysRpc(kaysBootRequest(),deadline));}
  catch{bootKeys=[];}
  const payloads={},missing={};
  let skew=0;
  const entries=[...catalog.plugs,...catalog.servers];
  for(const [index,entry] of entries.entries()){
    if(index)await kaysDelay(250);
    let opened=false;
    for(let attempt=0;attempt<4&&!opened;attempt++){
      const {nonce,request}=kaysPayloadRequest(entry.id,process.env,
        {timestamp:Date.now()+skew});
      let reply;
      try{reply=await kaysRpc(request,deadline);}
      catch(error){
        // 403 "Not assigned" and other definitive HTTP answers mark
        // this entry missing; the rest of the catalog still ships.
        // Transient transport failures (no HTTP status) retry the
        // whole payload request with a fresh nonce.
        if(!error?.httpStatus&&attempt<3){
          await kaysDelay(750*(attempt+1));continue;
        }
        missing[entry.id]=error?.httpStatus?
          `payload HTTP ${error.httpStatus}`:"payload unavailable";
        break;
      }
      let result;try{result=kaysDecryptPayload(reply,entry.id,nonce);}
      catch(error){fail(error.message);}
      if(result.payload!==undefined){
        payloads[entry.id]=result.payload;opened=true;break;
      }
      // App deny envelope: 409 = resync clock once, 429 = try again
      // with a fresh nonce after a short backoff (both observed live
      // 2026-12-20). Any other deny is definitive for this entry.
      if(result.deny===409&&result.serverTime&&attempt<3){
        skew=result.serverTime-Date.now();continue;
      }
      if(result.deny===429&&attempt<3){
        await kaysDelay(750*(attempt+1));continue;
      }
      missing[entry.id]=`payload denied ${result.deny}`;
    }
    if(!opened&&!(entry.id in missing))missing[entry.id]="payload unavailable";
  }
  try{return kaysPackBundle(catalog,payloads,missing,bootKeys);}
  catch(error){fail(error.message);}
}

// Net Spark x Smoker (NetSpark-SocksIP) 15.14.11/131 (CAT 176): the
// ref8/proxy8/rec4 flow is bound to the client IP ref8 embedded, so
// every call rides ONE keep-alive connection to ONE vetted IPv4 of the
// fixed host. Only the three fixed paths are ever requested; redirects
// never follow. A server whose proxy8/rec4 leg fails stays sealed in
// the bundle (explicit in the worker result), never invented; if no
// server opens at all the catalog fails closed instead of shipping
// metadata-only rows as complete.
async function downloadNetSparkSmoker(){
  const deadline=Date.now()+DEADLINE_MS;
  const addresses=await vettedIpv4(NETSPARK_SMOKER_HOST);
  const ip=addresses[0];
  const lookup=(host,options,callback)=>{
    if(host!==NETSPARK_SMOKER_HOST)
      return callback(Object.assign(new Error("hostname"),{code:"EHOSTUNREACH"}));
    if(options?.all)return callback(null,[{address:ip,family:4}]);
    return callback(null,ip,4);
  };
  const agent=new https.Agent({keepAlive:true,maxSockets:1,
    rejectUnauthorized:true,minVersion:"TLSv1.2",lookup});
  const call=async(request)=>{
    const url=new URL(request.url);
    if(url.protocol!=="https:"||url.hostname!==NETSPARK_SMOKER_HOST||url.port||
       url.username||url.password||url.hash||
       !["/ref8.php","/proxy8.php","/rec4.php"].includes(url.pathname))
      fail("REMOTE_NETWORK_DENIED");
    const remaining=deadline-Date.now();
    if(remaining<=0)fail("REMOTE_PROVIDER_UNAVAILABLE");
    let answer;
    try{
      answer=await pinnedRequest(url.href,ip,request.agent,
        Math.min(CONNECT_MS,remaining),request.headers,
        {method:request.method,body:request.body,keepAliveAgent:agent});
    }catch(error){
      if(error instanceof VpnProviderError)throw error;
      fail("REMOTE_PROVIDER_UNAVAILABLE");
    }
    if(answer.redirect!==undefined)fail("REMOTE_NETWORK_DENIED");
    if(!Buffer.isBuffer(answer.data)||!answer.data.length||
       answer.data.length>MAX_BYTES||
       answer.data.subarray(0,256).toString("utf8").trimStart().startsWith("<"))
      fail("REMOTE_RESPONSE_INVALID");
    return answer.data;
  };
  try{
    let rows;
    try{rows=netsparkSmokerParseRef8(await call(netsparkSmokerRef8Request()));}
    catch(error){fail(error.code??error.message??"REMOTE_RESPONSE_INVALID");}
    const expirations=[],rec4=[];let opened=0;
    for(const row of rows){
      let expiration=null,credentials=null;
      try{
        const text=(await call(netsparkSmokerProxy8Request(row[1])))
          .toString("utf8").trim();
        if(/^\d{1,12}$/.test(text))expiration=Number(text);
      }catch{expiration=null;}
      try{
        credentials=(await call(netsparkSmokerRec4Request(row[3])))
          .toString("utf8").trim();
        if(credentials)opened++;
      }catch{credentials=null;}
      expirations.push(expiration);rec4.push(credentials);
    }
    if(!opened)fail("REMOTE_PROVIDER_UNAVAILABLE");
    try{return netsparkSmokerPackBundle(rows,expirations,rec4);}
    catch(error){fail(error.message);}
  }finally{
    agent.destroy();
  }
}
