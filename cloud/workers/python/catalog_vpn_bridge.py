#!/usr/bin/env python3
"""Private, offline, allowlisted C8 VPN catalog decoder bridge."""
from __future__ import annotations
import importlib
import json
import sys
from pathlib import Path
from cloud.workers.python.supplied_bridge import offline

PROVIDERS = {
    "thailand-vpn": "decoders.Python.apps.Thailand_VPN.server_catalog_decoder",
    "kham-vpn": "decoders.Python.apps.KHAM_VPN.server_catalog_decoder",
    "opentunnel-ssh": "decoders.Python.apps.OpenTunnel.server_catalog_decoder",
    "md-proxy-vpn": "decoders.Python.apps.MD_Proxy_VPN.server_catalog_decoder",
    "xxpicore-tunnel": "decoders.Python.apps.XXPICore_Tunnel.server_catalog_decoder",
    "catnet-vpn": "decoders.Python.apps.CATNET_VPN.server_catalog_decoder",
    "litron-vpn": "decoders.Python.apps.Litron_VPN.server_catalog_decoder",
    "litron-pro-vpn": "decoders.Python.apps.Litron_Pro_VPN.server_catalog_decoder",
    "speigo-vpn-configs": "decoders.Python.apps.SpeiGo_VPN.server_catalog_decoder",
    "speigo-vpn-ssh": "decoders.Python.apps.SpeiGo_VPN.ssh_catalog_decoder",
    "genis-vpn": "decoders.Python.apps.Genis_VPN.server_catalog_decoder",
    "speicers-turbo-vpn": "decoders.Python.apps.Speicers_Turbo_VPN.server_catalog_decoder",
    "http-conexion": "decoders.Python.apps.HTTP_Conexion.server_catalog_decoder",
    "namo-vpn": "decoders.Python.apps.NAMO_VPN.server_catalog_decoder",
    "fnf-tunnel-bd": "decoders.Python.apps.FNF_TUNNEL_BD.server_catalog_decoder",
    "alsaher-vip": "decoders.Python.apps.ALSAHER_VIP.server_catalog_decoder",
    "halcon-r-net": "decoders.Python.apps.Halcon_R_Net.server_catalog_decoder",
    "ha-tunnel-plus": "decoders.Python.apps.HA_Tunnel_Plus.server_catalog_decoder",
    "ultra-tunnel": "decoders.Python.apps.Ultra_Tunnel.server_catalog_decoder",
    "zig-tunnel": "decoders.Python.apps.ZiG_Tunnel.server_catalog_decoder",
    "enaa-tunnel": "decoders.Python.apps.Enaa_Tunnel.server_catalog_decoder",
    "alfaisal-tunnel-plus": "decoders.Python.apps.ALFAISAL_Tunnel_Plus.server_catalog_decoder",
    "izph-vpn-pro": "decoders.Python.apps.IZPH_VPN_PRO.server_catalog_decoder",
    "vip-snipher-pro": "decoders.Python.apps.VIP_Snipher_Pro.server_catalog_decoder",
    "netcol-vpn": "decoders.Python.apps.Netcol_VPN.server_catalog_decoder",
    "wolf-custom-vpn": "decoders.Python.apps.Wolf_Custom_VPN.server_catalog_decoder",
    "jyfast-vpn-ultra": "decoders.Python.apps.JyFast_VPN_Ultra.server_catalog_decoder",
    "tunneldoom-vpn": "decoders.Python.apps.TunnelDOOM_VPN.server_catalog_decoder",
    "mtm-tunnel-lite": "decoders.Python.apps.MTM_Tunnel_Lite.server_catalog_decoder",
    "mnr-tunnel-plus": "decoders.Python.apps.MNR_TUNNEL_PLUS.server_catalog_decoder",
    "bd-net-vpn": "decoders.Python.apps.BD_NET_VPN.server_catalog_decoder",
    "aura-net-vpn": "decoders.Python.apps.Aura_Net_VPN.server_catalog_decoder",
    "any-vpn": "decoders.Python.apps.ANY_VPN.server_catalog_decoder",
    "speicers-pro-vpn": "decoders.Python.apps.Speicers_Pro_VPN.server_catalog_decoder",
    "tx-tunnel": "decoders.Python.apps.Tx_Tunnel.server_catalog_decoder",
    # Build 47 hash POST is performed by the broker; this worker stays offline.
    "mm-tunnel": "decoders.Python.apps.MM_Tunnel.server_catalog_decoder",
    "creeb-vpn": "decoders.Python.apps.CREEB_VPN.server_catalog_decoder",
    "abowaged-vpn": "decoders.Python.apps.AboWaged_VPN.server_catalog_decoder",
    # Fixed APK updater validated independently from the stale embedded UpdaterLink.
    "apna-vpn": "decoders.Python.apps.APNA_VPN.server_catalog_decoder",
    "7net-vpn": "decoders.Python.apps.SevenNET_VPN.server_catalog_decoder",
    "xhypher-tunnel-pro": "decoders.Python.apps.Xhypher_Tunnel_Pro.server_catalog_decoder",
    "ut-loop-pro-vpn": "decoders.Python.apps.UT_Loop_Pro_VPN.server_catalog_decoder",
    "turbomx-vpn": "decoders.Python.apps.TurboMX_VPN.server_catalog_decoder",
    "superflash-vpn": "decoders.Python.apps.SuperFlash_VPN.server_catalog_decoder",
    "rmp-tunnel-pro": "decoders.Python.apps.RMP_TUNNEL_PRO.server_catalog_decoder",
    "rmp-tunnel-lite": "decoders.Python.apps.RMP_Tunnel_Lite.server_catalog_decoder",
    "rjc-tunnel-pro": "decoders.Python.apps.RJC_TUNNEL_PRO.server_catalog_decoder",
    "proneet-vpn": "decoders.Python.apps.ProNeet_VPN.server_catalog_decoder",
    "onspace-vpn": "decoders.Python.apps.OnSpace_VPN.server_catalog_decoder",
    "mx-tunnel-pro": "decoders.Python.apps.Mx_Tunnel_PRO.server_catalog_decoder",
    "megatunnel": "decoders.Python.apps.MegaTunnel.server_catalog_decoder",
    "http-internet-infinito": "decoders.Python.apps.HTTP_Internet_Infinito.server_catalog_decoder",
    "freedom-vpn": "decoders.Python.apps.FreedomVPN.server_catalog_decoder",
    "focus-vpn-cloud": "decoders.Python.apps.Focus_VPN_Cloud.server_catalog_decoder",
    "eut-vpn": "decoders.Python.apps.EUT_VPN.server_catalog_decoder",
    "v2ray-tunnel-plus": "decoders.Python.apps.V2ray_Tunnel_Plus.server_catalog_decoder",
    "tunelguard-vpn": "decoders.Python.apps.TunelGuard_VPN.server_catalog_decoder",
    "http-wakko": "decoders.Python.apps.HTTP_Wakko.server_catalog_decoder",
    "http-socketclay": "decoders.Python.apps.HTTP_SocketClay.server_catalog_decoder",
    "tunneltweak": "decoders.Python.apps.Tunneltweak.server_catalog_decoder",
    "http-jireh": "decoders.Python.apps.HTTP_Jireh.server_catalog_decoder",
    "http-fenixvpn": "decoders.Python.apps.HTTP_FenixVPN.server_catalog_decoder",
    "austroplus-vpn": "decoders.Python.apps.AustroPlus_VPN.server_catalog_decoder",
    "ac-tunnel-vpn": "decoders.Python.apps.AC_TUNNEL_VPN.server_catalog_decoder",
    "24clan-green": "decoders.Python.apps.24clan_VPN_Green.24clan_VPN_Green",
    "hx-tunnel": "decoders.Python.apps.HX_Tunnel_VPN.HX_Tunnel_VPN",
    "mkk-hyper": "decoders.Python.apps.MKK_Hyper_VPN.MKK_Hyper_VPN",
    "ksh-vpn": "decoders.Python.apps.KSH_VPN.ksh_vpn",
    "dtunnel-mod": "decoders.Python.apps.DTunnel_Mod.dtunnelmod",
    "my-tunnel-proxy": "decoders.Python.apps.My_Tunnel_Proxy.server_catalog_decoder",
    "robust-tunnel": "decoders.Python.apps.Robust_Tunnel_VPN.server_catalog_decoder",
    # Royal 7.0 live catalog validated (v5.43, 29 servers, 105 tweaks;
    # revalidated 2026-12-18); result JSON strips download APIs and ad IDs.
    "royal-tunnel": "decoders.Python.apps.Royal_Tunnel_VPN.server_catalog_decoder",
    "trv-tunnel": "decoders.Python.apps.TRV_TUNNEL.server_catalog_decoder",
    "4u-tunnel-lite": "decoders.Python.apps.4U_TUNNEL_LITE.server_catalog_decoder",
    "gcp-vpn": "decoders.Python.apps.GCP_VPN.server_catalog_decoder",
    "netflux-vpn": "decoders.Python.apps.NETFLUX_VPN.server_catalog_decoder",
    "maya-tun-pro": "decoders.Python.apps.Maya_Tun_Pro.server_catalog_decoder",
    "pm-tunnel-lite": "decoders.Python.apps.PM_Tunnel_Lite.server_catalog_decoder",
    "am-tunnel-lite": "decoders.Python.apps.AM_Tunnel_Lite.server_catalog_decoder",
    "winzap-vpn": "decoders.Python.apps.WinzapVPN.server_catalog_decoder",
    "ways-tunnel": "decoders.Python.apps.Ways_Tunnel.server_catalog_decoder",
    "bshield-net": "decoders.Python.apps.BShieldNet.server_catalog_decoder",
    "msy-vpn": "decoders.Python.apps.MSY_VPN.server_catalog_decoder",
    "alsaherfree": "decoders.Python.apps.AlsaherFree.alsaherfree",
    "pulse-tunnel": "decoders.Python.apps.PulseTunnel.server_catalog_decoder",
    "irfan-vpn": "decoders.Python.apps.IrfanVPN.server_catalog_decoder",
    "katiba-vpn": "decoders.Python.apps.KatibaVPN.server_catalog_decoder",
    "dtunnel-vpn": "decoders.Python.apps.DTunnel_VPN.server_catalog_decoder",
    "conecta-http": "decoders.Python.apps.Conecta_HTTP.server_catalog_decoder",
    "stlray-vpn": "decoders.Python.apps.STLRAY.server_catalog_decoder",
    "thaivpn-connect": "decoders.Python.apps.ThaiVPN_Connect.server_catalog_decoder",
    "exoticfast-vpn": "decoders.Python.apps.ExoticFast_VIP.server_catalog_decoder",
    "asl-tunnel": "decoders.Python.apps.ASL_Tunnel.server_catalog_decoder",
    "sentinel-tunnel": "decoders.Python.apps.Sentinel_Tunnel.server_catalog_decoder",
    "v2ray-injector": "decoders.Python.apps.V2Ray_Injector.server_catalog_decoder",
    "dgm-tunnel": "decoders.Python.apps.DGM_Tunnel.server_catalog_decoder",
    "custom": "decoders.Python.apps.Custom.server_catalog_decoder",
    "tss-tunnel": "decoders.Python.apps.TSS_Tunnel.server_catalog_decoder",
    "creeb-tunnel": "decoders.Python.apps.Creeb_Tunnel.server_catalog_decoder",
    "teamhz-plus": "decoders.Python.apps.TeamHz_Plus.server_catalog_decoder",
    "gtk-vpn": "decoders.Python.apps.GTK_VPN.server_catalog_decoder",
    # CAT 164: DTunnel white-labels + VTunnel pair (broker downloaders
    # in server-vpn-provider.mjs; supplied existingBroker entries for
    # all but trymos, which is a plain card like conecta-http).
    "vpn-lurzavic": "decoders.Python.apps.VPN_LURZAVIC.server_catalog_decoder",
    "trymos": "decoders.Python.apps.TRY_MOS.server_catalog_decoder",
    "the-king-vpn": "decoders.Python.apps.THE_KING_VPN.server_catalog_decoder",
    "ssh-t-project": "decoders.Python.apps.SSH_T_PROJECT.server_catalog_decoder",
    "zr-conecta-vpn": "decoders.Python.apps.ZR_CONECTA_VPN.server_catalog_decoder",
    # CAT 164 same tanda: CrissenHz paired TeamHz partial +
    # ANGELONET/SilkRoad DTunnel existingBroker entries.
    "crissenhz-servers": "decoders.Python.apps.CrissenHz_Servers.server_catalog_decoder",
    "angelonet": "decoders.Python.apps.ANGELONET.server_catalog_decoder",
    "silkroad-vpn": "decoders.Python.apps.SilkRoad_VPN.server_catalog_decoder",
    # CAT 164 same tanda: BOOST guest/AES-RSA existingBroker entry.
    "boost": "decoders.Python.apps.BOOST.server_catalog_decoder",
    # CAT 165: ARTHUR VPN free networks existingBroker entry.
    "arthur-vpn": "decoders.Python.apps.ARTHUR_VPN.server_catalog_decoder",
}

def decode(provider_id: str, payload: bytes) -> str:
    from cloud.workers.python.supplied_bridge import BY_ID, catalog as decode_supplied
    # eut-vpn is supplied ONLY for its file route (new-format .eut); its
    # catalog decoder stays on the C8 bridge below (server_catalog_decoder
    # exposes run(), not decode()), so it must not be diverted here.
    if provider_id in BY_ID and provider_id not in {"catnet-vpn", "litron-vpn", "hx-tunnel", "eut-vpn",
            # CAT 164 existingBroker entries: catalog decoders expose
            # run(), not the supplied decode() contract.
            "vpn-lurzavic", "the-king-vpn", "ssh-t-project", "zr-conecta-vpn",
            "angelonet", "silkroad-vpn", "boost", "arthur-vpn"}:
        return json.dumps(decode_supplied(provider_id, payload), ensure_ascii=False, indent=2)
    module_name = PROVIDERS.get(provider_id)
    if module_name is None:
        raise ValueError("Unsupported provider")
    if provider_id=="mkk-hyper" and payload.startswith(b'{"kind":"spdecode-mkk-sources-v1"'):
        from cloud.workers.python.mkk_bundle import decode as decode_mkk_bundle
        result=decode_mkk_bundle(payload)
    else:
        module = importlib.import_module(module_name)
        result = module.run(payload)
    if not isinstance(result, str) or not result.strip():
        raise ValueError("Unable to decode complete catalog")
    # Reject malformed and incomplete catalogs, preserve original entire JSON.
    value = json.loads(result)
    if not isinstance(value, (dict, list)) or not value:
        raise ValueError("Invalid catalog result")
    return result

@offline()
def main() -> int:
    if len(sys.argv)!=3:
        return 2
    try:
        data=Path(sys.argv[2]).read_bytes()
        limit=45*1024*1024 if sys.argv[1]=="mkk-hyper" else 8*1024*1024
        if not data or len(data)>limit:
            return 1
        rendered=decode(sys.argv[1],data)
        if sys.argv[1]=="mkk-hyper" and len(rendered.encode("utf-8"))>32*1024*1024:
            # Explicit, bounded error marker so the parent can return 413.
            # Never emit or truncate the actual configuration.
            sys.stdout.write('{"workerError":"OUTPUT_TOO_LARGE"}\n')
            return 3
    except (ValueError, OSError, ImportError, RecursionError):
        return 1
    sys.stdout.write(rendered)
    return 0

if __name__=="__main__":
    raise SystemExit(main())
