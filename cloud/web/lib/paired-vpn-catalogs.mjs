/** Both source documents travel intact; missing/oversize sources fail together. */
import {VpnProviderError} from "./server-vpn-provider.mjs";
export const PAIRED_CATALOG_LIMIT=8*1024*1024;
const KINDS=Object.freeze({
 "speicers-turbo-vpn":{kind:"spdecode-speicers-turbo-vpn-catalogs-v1",sources:["servers","users"]},
 "jyfast-vpn-ultra":{kind:"spdecode-jyfast-vpn-ultra-catalogs-v1",sources:["free","premium"]},
 "abowaged-vpn":{kind:"spdecode-abowaged-vpn-catalogs-v1",sources:["servers","udp"]},
 "turbomx-vpn":{kind:"spdecode-turbomx-vpn-catalogs-v1",sources:["servers","users"]},
 "superflash-vpn":{kind:"spdecode-superflash-vpn-catalogs-v1",sources:["servers","users"]},
 "onspace-vpn":{kind:"spdecode-onspace-vpn-catalogs-v1",sources:["servers","users"]},
 "http-socketclay":{kind:"spdecode-socketclay-catalogs-v1",sources:["servers","users"]},
 "http-wakko":{kind:"spdecode-wakko-catalogs-v1",sources:["servers","users"]},
 "v2ray-tunnel-plus":{kind:"spdecode-v2ray-tunnel-plus-catalogs-v1",sources:["base64","raw"]},
 "stlray-vpn":{kind:"spdecode-stlray-vpn-catalogs-v1",sources:["config","modes","policy"]},
 "teamhz-plus":{kind:"spdecode-teamhz-plus-catalogs-v1",sources:["servers","users"]},
 // CAT 164: CrissenHz reuses the TeamHz paired bundle kind/decoder.
 "crissenhz-servers":{kind:"spdecode-teamhz-plus-catalogs-v1",sources:["servers","users"]},
 // CAT 164 same tanda: ProNeet paired usuario/token; a blank token
 // source travels intact and the decoder marks it missing/partial.
 "proneet-vpn":{kind:"spdecode-proneet-vpn-catalogs-v1",sources:["usuario","token"]},
});
export function packPairedVpnCatalogs(providerId,sources){
 if(!Object.hasOwn(KINDS,providerId))throw new VpnProviderError("UNSUPPORTED_FORMAT");
 const config=KINDS[providerId];
 if(!sources||Object.keys(sources).sort().join(",")!==[...config.sources].sort().join(","))throw new VpnProviderError("REMOTE_RESPONSE_INVALID");
 const catalogs={};
 for(const name of config.sources){
  const source=sources[name];
  if(!Buffer.isBuffer(source)||source.length===0)throw new VpnProviderError("REMOTE_RESPONSE_INVALID");
  catalogs[name]=source.toString("base64");
 }
 const data=Buffer.from(JSON.stringify({kind:config.kind,catalogs}),"utf8");
 if(data.length>PAIRED_CATALOG_LIMIT)throw new VpnProviderError("REMOTE_TOO_LARGE");
 return data;
}
