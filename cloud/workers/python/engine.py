#!/usr/bin/env python3
"""C2 file-engine adapter: isolated subprocess, canonical C0 map, no bot imports.

No arbitrary script paths or runtime names are accepted from requests.
Input and output stay in a private temporary directory and are never logged.
"""
from __future__ import annotations

import base64
import binascii
import csv
from functools import partial
import json
import os
from pathlib import Path
import re
import resource
import shutil
import signal
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
MATRIX = ROOT / "docs/cloud/C0_FORMAT_MATRIX.csv"
DECODERS = (ROOT / "decoders").resolve()
MAX_INPUT_BYTES = 16 * 1024 * 1024
MAX_OUTPUT_BYTES = 4 * 1024 * 1024
# Provider-specific cap: all other routes retain the existing 4 MiB quota.
MAX_MKK_OUTPUT_BYTES = 32 * 1024 * 1024
MAX_MKK_BUNDLE_BYTES = 45 * 1024 * 1024
TIMEOUT_SECONDS = 20
# NUR server lists contain many independently Argon2id-protected fields.
# A dedicated budget must not weaken the 20-second cap of other decoders.
CATALOG_TIMEOUT_SECONDS = 120
_ALLOWED_RUNTIMES = frozenset({"python", "node", "php"})


# CAT 163 honest-partial marking (Pedro order 2026-12-20: partials are
# delivered labelled "(Parcial)", never blocked at the gateway and
# never presented as complete). The document itself must prove sealed
# fields remain; this mirrors the shared gateway/cache validator in
# cloud/web/lib/partial-result.mjs. No provider/format list: hidden
# partials (bee/deeptune/at-net/reg/mk live, onessh/flex/tcx files)
# are marked exactly when their document proves it, nothing invented.
def _partial_positive(value) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return value > 0
    return (isinstance(value, list) and bool(value)
            and all(isinstance(item, str) and item for item in value))


def _decryption_status_partial(status) -> bool:
    if not isinstance(status, dict) or status.get("complete") is not False:
        return False
    for key in ("unresolvedFields", "sealedFields", "failed",
                "failedFields", "failed_fields", "locations"):
        value = status.get(key)
        if value is not None and not (
                (isinstance(value, int) and not isinstance(value, bool)
                 and value >= 0)
                or (isinstance(value, list)
                    and all(isinstance(i, str) and i for i in value))):
            return False
    for key, value in status.items():
        if key == "complete":
            continue
        if re.search(r"unresolved|sealed|failed|missing|pending|locations",
                     key, re.IGNORECASE) and _partial_positive(value):
            return True
    # Zero sealed fields can still be honest when the status itself
    # explains what is missing (non-empty reason/missing descriptor).
    return status.get("unresolvedFields") == 0 and any(
        key not in ("complete", "unresolvedFields")
        and ((isinstance(value, str) and bool(value))
             or _partial_positive(value))
        for key, value in status.items())


def _honest_partial_document(structured, provider_id=None,
                             catalog=False) -> bool:
    if not isinstance(structured, dict):
        return False
    keys = [key for key in structured
            if key not in ("decryptionStatus", "complete")]
    if not keys or all(structured[key] is None for key in keys):
        return False
    status = structured.get("decryptionStatus")
    if status is not None:
        if not isinstance(status, dict) or not isinstance(
                status.get("complete"), bool):
            return False
        if status["complete"]:
            return False
        if _decryption_status_partial(status):
            return True
        # MK Tunnel: 0 sealed fields, partial only because the local
        # preset_configs are not part of the live document.
        if (provider_id == "mk-tunnel-vpn"
                and status.get("unresolvedFields") == 0
                and isinstance(structured.get("preset_configs"), list)
                and isinstance(structured.get("servers"), dict)):
            return True
        if structured.get("complete") is not False:
            return False
    if catalog and structured.get("complete") is False:
        # Multisource bundle (e.g. Edoz/AboWaged): top-level
        # complete:false with real catalog content.
        return ((isinstance(structured.get("catalogs"), dict)
                 and bool(structured["catalogs"]))
                or (isinstance(structured.get("sources"), list)
                    and bool(structured["sources"]))
                or (isinstance(structured.get("configs"), list)
                    and bool(structured["configs"]))
                or isinstance(structured.get("servers"), dict)
                or isinstance(structured.get("Servers"), list))
    # DocNet: configuration fields stay sealed, document is the
    # configs list only (card disabled; shape kept for re-enabling).
    if provider_id == "docnet-vpn":
        configs = structured.get("configs")
        return (isinstance(configs, list) and bool(configs)
                and all(isinstance(item, dict) for item in configs)
                and structured.get("total", len(configs)) == len(configs))
    return False


def _normalize_partial_document(structured, raw_text):
    """Add unresolvedFields next to sealedFields evidence.

    App 1.1.52/1.1.53 reject a partial document whose
    decryptionStatus carries sealedFields (Singapore Plus/KSH/VIP
    shape, emitted by supplied_bridge) without the unresolvedFields
    count other routes emit. Normalize centrally here, where every
    worker result is assembled, instead of at each bridge site:
    existing fields are never removed or rewritten, a list counts
    its entries, and raw_text is re-rendered only when the document
    actually changed (it was parsed from raw_text, so parity holds).
    Mirrors normalizePartialResult in cloud/web/lib/partial-result.mjs.
    """
    if not isinstance(structured, dict):
        return structured, raw_text
    changed = False
    seen = 0
    stack = [(structured, 0)]
    while stack:
        node, depth = stack.pop()
        seen += 1
        if seen > 200000 or depth > 12 or not isinstance(node, (dict, list)):
            continue
        if isinstance(node, dict):
            status = node.get("decryptionStatus")
            if (isinstance(status, dict)
                    and status.get("complete") is False
                    and not (isinstance(status.get("unresolvedFields"), int)
                             and not isinstance(status.get("unresolvedFields"), bool)
                             and status["unresolvedFields"] >= 0)):
                for key in ("sealedFields", "failedFields", "failed_fields",
                            "sealed", "failed"):
                    value = status.get(key)
                    if (isinstance(value, int)
                            and not isinstance(value, bool) and value >= 0):
                        status["unresolvedFields"] = value
                        changed = True
                        break
                    if (isinstance(value, list) and value and all(
                            isinstance(item, str) and item for item in value)):
                        status["unresolvedFields"] = len(value)
                        changed = True
                        break
            stack.extend((value, depth + 1) for value in node.values())
        else:
            stack.extend((value, depth + 1) for value in node)
    if changed:
        raw_text = json.dumps(structured, ensure_ascii=False, indent=2)
    return structured, raw_text


class DecodeFailure(Exception):
    """A sanitized error is safe to share with a caller."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def load_file_engines() -> dict[str, dict[str, str]]:
    with MATRIX.open("r", encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    if len(rows) != 240 or len({item["suffix"] for item in rows}) != 240:
        raise RuntimeError("Invalid frozen C0 inventory")
    engines = {}
    for item in rows:
        suffix = item["suffix"]
        script = item["source_script"]
        runtime = item["source_runtime"]
        source = (ROOT / script).resolve()
        if (
            runtime not in _ALLOWED_RUNTIMES
            or not source.is_relative_to(DECODERS)
            or not source.is_file()
            or not suffix
            or "/" in suffix
            or "\\" in suffix
        ):
            raise RuntimeError("Invalid frozen C0 engine mapping")
        engines[suffix] = {
            "source": str(source),
            "runtime": runtime,
            "name": item["app_name"],
            "phase": item["android_phase"],
        }
    return engines



# C8 additions are separate from the frozen 240-route C0 inventory.
# Keep each format pinned to its own source codec; never route HX .hxt into xor_family.
_C8_FILE_ENGINES = {
    "tnl": ("decoders/Python/apps/OpenTunnel/file_decoder.py", "OpenTunnel 1.1.1 / Tunnel"),
    "hexcm": ("decoders/Python/apps/Hex_Tunnel/file_decoder.py", "Hex Tunnel / HexVPN 1.7.3-Rev"),
    "enaa": ("decoders/Python/apps/Enaa_Tunnel/file_decoder.py", "Enaa Tunnel Enna-1.07"),
    "wolf": ("decoders/Python/apps/Wolf_Custom_VPN/file_decoder.py", "Wolf Custom VPN v2.8.1.2"),
    "v2": ("decoders/Python/apps/MTM_Tunnel_Lite/file_decoder.py", "e-V2Ray / MTM Tunnel Lite"),
    "stp": ("decoders/Python/apps/MNR_TUNNEL_PLUS/file_decoder.py", "MNR TUNNEL PLUS 3.7"),
    "kyz": ("decoders/Python/apps/HTTP_Door/file_decoder.py", "HTTP Door 5.0"),
    "bdnet": ("decoders/Python/apps/BD_NET_VPN/file_decoder.py", "BD NET VPN PrinceBuild111"),
    "aura": ("decoders/Python/apps/Aura_Net_VPN/file_decoder.py", "Aura Net VPN v1.11.06.4"),
    "apnavpn": ("decoders/Python/apps/APNA_VPN/file_decoder.py", "APNA VPN 3.9"),
    "dtk": ("decoders/Python/apps/ANY_VPN/file_decoder.py", "ANY VPN build 40"),
    "tx": ("decoders/Python/apps/Tx_Tunnel/file_decoder.py", "Tx Tunnel v2.17"),
    "mmt": ("decoders/Python/apps/MM_Tunnel/file_decoder.py", "MM Tunnel v1.10.30.2"),
    "crev": ("decoders/Python/apps/CREEB_VPN/file_decoder.py", "CREEB VPN 50.6"),
    "creeb": ("decoders/Python/apps/CREEB_INJECTOR/file_decoder.py", "CREEB INJECTOR 38.0"),
    "awg": ("decoders/Python/apps/AboWaged_VPN/file_decoder.py", "AboWaged VPN 1.0"),
    "1ftnl": ("decoders/Python/apps/OneFTunnel/file_decoder.py", "1FTunnel 0.7.26"),
    "1ftnb": ("decoders/Python/apps/OneFTunnel/file_decoder.py", "1FTunnel 0.7.26 backup"),
    "tgv": ("decoders/Python/apps/TunelGuard_VPN/file_decoder.py", "TunelGuard VPN 20.5"),
    "rt": ("decoders/Python/apps/REESE_TUNNEL/reese_tunnel.py", "REESE TUNNEL"),
    "gol": ("decoders/Python/apps/VPN_PLUS_PERU/vpn_plus_peru.py", "VPN PLUS PERÚ"),
    "ua": ("decoders/Python/apps/Ultra_Custom/ultra_custom.py", "Ultra Custom 15.7"),
    "nvpnc": ("decoders/Python/apps/Neutro_VPN/neutro_vpn.py", "Neutro VPN"),
    "green": ("decoders/Python/apps/24clan_VPN_Green/24clan_VPN_Green_archivos.py", "24clan VPN Green"),
    "hxt": ("decoders/Python/apps/HX_Tunnel_VPN/HX_Tunnel_VPN_archivos.py", "HX Tunnel VPN"),
    "mtp": ("decoders/Python/apps/My_Tunnel_Proxy/file_decoder.py", "My Tunnel Proxy"),
    "roy": ("decoders/Python/apps/Royal_Tunnel_VPN/file_decoder.py", "Royal Tunnel VPN 7.0"),
    "aro": ("decoders/Python/apps/AustroPlus_VPN/file_decoder.py", "AustroPlus VPN 20.0.0"),
    "sks": ("decoders/Python/apps/HTTP_FenixVPN/file_decoder.py", "HTTP FenixVPN 21.7 / HTTP Jireh 2.0 / HTTP SocketClay 3.4.0 / TunnelDOOM VPN 4.2.4–4.3.6"),
    "tut": ("decoders/Python/apps/Tunneltweak/file_decoder.py", "Tunneltweak 6.2.1"),
    "actun": ("decoders/Python/apps/AC_TUNNEL_VPN/file_decoder.py", "AC TUNNEL VPN 1.4"),
    "4ulite": ("decoders/Python/apps/4U_TUNNEL_LITE/file_decoder.py", "4U TUNNEL LITE"),
    # C8 Tier A (2026-11-14 integration): eleven new app file decoders.
    "rev": ("decoders/Python/apps/Hunter_VPN/Hunter_VPN_archivos.py", "Rev Hunter 48"),
    "custom": ("decoders/Python/apps/Hunter_VPN/Hunter_VPN_archivos.py", "Rev Hunter 48"),
    "atnet": ("decoders/Python/apps/AT_NET_VPN/AT_NET_VPN_archivos.py", "AT NET VPN v1.11.27.1"),
    "hamaratnl": ("decoders/Python/apps/HAMARA_TUNNEL_LITE/HAMARA_TUNNEL_LITE_archivos.py", "HAMARA TUNNEL LITE 2.9"),
    "bvv": ("decoders/Python/apps/Binke_Volt/Binke_Volt_archivos.py", "Binke Volt 1.1"),
    "zvn": ("decoders/Python/apps/Zam_VIP_NET/Zam_VIP_NET_archivos.py", "Zam VIP NET 42.0"),
    "reg": ("decoders/Python/apps/REG_Tunnel_VPN/REG_Tunnel_VPN_archivos.py", "REG Tunnel VPN v1.11.27.1"),
    "bccnet": ("decoders/Python/apps/JetRoi/JetRoi_archivos.py", "BC Net Lite v1.11.27.1"),
    "fat": ("decoders/Python/apps/Fat_Tunnel_Lite/Fat_Tunnel_Lite_archivos.py", "Fat Tunnel Lite V1.12"),
    "rnv": ("decoders/Python/apps/RNV_Tunnel_VPN/RNV_Tunnel_VPN_archivos.py", "RNV Tunnel VPN v1.11.27.1"),
    "rjc": ("decoders/Python/apps/RJC_Tunnel_VPN/RJC_Tunnel_VPN_archivos.py", "RJC Tunnel VPN RJC-19"),
    # C8 family overrides (2026-11-14 integration): the verified app-specific
    # decoder takes priority; the frozen C0 family engine stays as fallback.
    "osp": ("decoders/Python/apps/OSP_Tunnel/OSP_Tunnel_archivos.py", "OSP Tunnel 3.7"),
    "letsvpngo": ("decoders/Python/apps/Lets_VPN_Go/Lets_VPN_Go_archivos.py", "Lets VPN Go 1.7"),
    "noypivpn": ("decoders/Python/apps/NOYPI_VPN/NOYPI_VPN_archivos.py", "NOYPI VPN 1.8"),
    "bshield": ("decoders/Python/apps/BShieldNet/file_decoder.py", "B SHIELD NET 2.9"),
    "safetunnel": ("decoders/Python/apps/Safe_Tunnel_VPN/Safe_Tunnel_VPN_archivos.py", "Safe Tunnel Vpn 1.5"),
    "rlb": ("decoders/Python/apps/Safe_Tunnel_VPN/Safe_Tunnel_VPN_archivos.py", "Safe Tunnel Vpn 1.5"),
    "mhr": ("decoders/Python/apps/Safe_Tunnel_VPN/Safe_Tunnel_VPN_archivos.py", "Safe Tunnel Vpn 1.5"),
    "tour": ("decoders/Python/apps/Tour_VPN/Tour_VPN_archivos.py", "Tour VPN 1.4"),
    # CAT 151: GTK VPN 1.0.1750 .gtk export (v0/v1/v2/v4, optional
    # exporter password via stdin, exit 3 PASSWORD_REQUIRED).
    "gtk": ("decoders/Python/apps/GTK_VPN/GTK_VPN_archivos.py", "GTK VPN 1.0.1750"),
    # MAYA TUN PRO 43.0 revalidation: stdlib .maya decoder, C0 fallback.
    "maya": ("decoders/Python/apps/Maya_Tun_Pro/Maya_Tun_Pro_archivos.py", "MAYA TUN PRO 43.0"),
    "xtun": ("decoders/Python/apps/MK_Tunnel_VPN/MK_Tunnel_VPN_archivos.py", "MK Tunnel VPN 1.0.25"),
    "asly": ("decoders/Python/apps/Asly_Tunnel_VPN/Asly_Tunnel_VPN_archivos.py", "Asly Tunnel VPN v1.0.8.9"),
    "mxt": ("decoders/Python/apps/Mx_Tunnel/Mx_Tunnel_archivos.py", "Mx Tunnel Mx-Build36"),
    "taj": ("decoders/Python/apps/Taj_Tunnel_Pro/Taj_Tunnel_Pro_archivos.py", "Taj Tunnel Pro TAJ-Build36"),
    "mega": ("decoders/Python/apps/MegaTunnel/MegaTunnel_archivos.py", "MegaTunnel 1.17.1"),
    "mxpro": ("decoders/Python/apps/Mx_Tunnel_PRO/Mx_Tunnel_PRO_archivos.py", "Mx Tunnel PRO Mx-Build49"),
    "hsome": ("decoders/Python/apps/Handsome_Fast/Handsome_Fast_archivos.py", "Handsome Fast 2.2"),
    "v2box": ("decoders/Python/apps/V2Box/V2Box_archivos.py", "V2Box 6.2.3"),
    "ar": ("decoders/Python/apps/AR_PRO_VPN/AR_PRO_VPN_archivos.py", "AR PRO VPN 1.0"),
    # CAT 164: STM TUNNEL 5.0 .stm profile (NoobCrypt CBC, own keys);
    # supplied FILE_ROUTES override with the same module decode().
    "stm": ("decoders/Python/apps/STM_TUNNEL/stm_tunnel.py", "STM TUNNEL 5.0"),
    "t20": ("decoders/Python/apps/Marvs_SSH/Marvs_SSH_archivos.py", "Marvs SSH / T20-VPN 1.10.5.3"),
    "ost": ("decoders/Python/apps/Shield_Tunnel/Shield_Tunnel_archivos.py", "Shield Tunnel 1.11.27.1"),
    "lnk": ("decoders/Python/apps/LinkLayer/LinkLayer_archivos.py", "LinkLayer VPN 3.12.3"),
    "xj": ("decoders/Python/apps/XJ_VPN/XJ_VPN_archivos.py", "XJ VPN 1.9.7"),
    "xui": ("decoders/Python/apps/XUI_Tunnel/XUI_Tunnel_archivos.py", "XUI Tunnel VPN 6.0"),
    "xu": ("decoders/Python/apps/XU_Tunnel/xutunnel_archivos.py", "XU Tunnel VPN 6.0"),
    "sn": ("decoders/Python/apps/SN_VPN/snvpn_snx1_decoder.py", "SN VPN 5.4.5"),
    "vcv": ("decoders/Python/apps/VC_VPN/VC_VPN_archivos.py", "VC VPN 8.0"),
    # C8 (2026-11-15 integration): new suffixes of the 20-app batch. The
    # supplied FILE_ROUTES override these in load_runtime_file_engines();
    # .hs is dispatched by content in supplied_bridge (JK vs RH, RH default).
    "hs": ("decoders/Python/apps/RH_Tunnel_Lite/RH_Tunnel_Lite_archivos.py", "RH Tunnel Lite 39.0.1"),
    "bbtun": ("decoders/Python/apps/Marvs_V2Ray/Marvs_V2Ray_archivos.py", "Marvs V2Ray RHV1"),
    # C8 (2026-11-17 integration): new suffixes of the 8-app batch.
    # The supplied FILE_ROUTES override these in load_runtime_file_engines().
    "isc": ("decoders/Python/apps/STR_VIP_Proxy/STR_VIP_Proxy_archivos.py", "STR VIP Proxy 1.42.5"),
    "sup": ("decoders/Python/apps/Lagos_VPN/lagos_vpn.py", "LAGOS VPN / Click Tunnel"),  # CAT 167 same tanda: shared, see below
    "wsuiou": ("decoders/Python/apps/Click_Tunnel/Click_Tunnel_archivos.py", "Click Tunnel 1.0"),
    "fxt": ("decoders/Python/apps/Fx_Tunnel/Fx_Tunnel_archivos.py", "Fx Tunnel 4.8"),
    "pausa": ("decoders/Python/apps/M_Light/M_Light_archivos.py", "M Light 3.1.55"),
    # C8 (2026-11-20 integration): NetFlux VPN 1.1 is a separate provider
    # that shares the RENZ method and catalog with GCP VPN 1.1.
    "netflux": ("decoders/Python/apps/NETFLUX_VPN/file_decoder.py", "NetFlux VPN 1.1"),
    # C8 (2026-11-22 integration): RMP Tunnel Lite RMP-4 shares the
    # python-shared-mx-xxtea catalog engine with RMP TUNNEL PRO; its file
    # route is new (.rmplite hex + XOR key + JNI modified UTF-8 tweak).
    "rmplite": ("decoders/Python/apps/RMP_Tunnel_Lite/file_decoder.py", "RMP Tunnel Lite RMP-4"),
    # C8 (2026-11-22 integration): AM Tunnel Lite AM shares the catalog
    # outer format with its own pdrv2.json local copy (Base64 -> XXTEA,
    # static key, non-standard delta 0x9E5729B1). No user import, no text
    # scheme; the wg am*.conf assets parse direct/CLI only.
    "pdtv2": ("decoders/Python/apps/AM_Tunnel_Lite/file_decoder.py", "AM Tunnel Lite AM"),
    # C8 (2026-11-23 integration): XVEON Tunnel Pro 8.1, FILE_ONLY, no
    # catalog. The supplied FILE_ROUTES override these in
    # load_runtime_file_engines(); the entries below keep the C0/C8
    # inventory test (file-formats vs _C8_FILE_ENGINES) consistent.
    "xveon": ("decoders/Python/apps/XVEON_Tunnel_Pro/file_decoder.py", "XVEON Tunnel Pro 8.1"),
    "xvn": ("decoders/Python/apps/XVEON_Tunnel_Pro/file_decoder.py", "XVEON Tunnel Pro 8.1"),
    # C8 (2026-11-24 integration): TOP-PLUG-SA VPN 0.29.26, FILE_ONLY, no
    # catalog. The supplied FILE_ROUTES override this entry in
    # load_runtime_file_engines(); the entry below keeps the C0/C8
    # inventory test (file-formats vs _C8_FILE_ENGINES) consistent.
    "tpc": ("decoders/Python/apps/TopPlugSA/topplugsa.py", "TOP-PLUG-SA VPN 0.29.26"),
    # C8 (2026-11-25 integration): four new file suffixes of the 13-app
    # batch — PULSE TUNNEL VPN 1.7, IRFAN VPN V3, Katiba VPN v1.11.06.1
    # and Tx Tunnel v1.10.11.3. Mehaf VPN 1.0.9.20 (.mehaf) needs no
    # _C8 entry: its supplied FILE_ROUTES override already renames the
    # frozen C0 ultra.py route, like xveon/tpc above.
    "pulse": ("decoders/Python/apps/PulseTunnel/file_decoder.py", "PULSE TUNNEL VPN 1.7"),
    "irfan": ("decoders/Python/apps/IrfanVPN/file_decoder.py", "IRFAN VPN V3"),
    "katiba": ("decoders/Python/apps/KatibaVPN/file_decoder.py", "Katiba VPN v1.11.06.1"),
    "txtunnel": ("decoders/Python/apps/Tx_Tunnel/txtunnel_file_decoder.py", "Tx Tunnel v1.10.11.3"),
    # C8 (2026-11-26 integration): NadiaVPN 1.4.6, FILE_ONLY, no
    # catalog (owner decision). The supplied FILE_ROUTES override this
    # entry in load_runtime_file_engines(); the entry below keeps the
    # C0/C8 inventory test (file-formats vs _C8_FILE_ENGINES)
    # consistent.
    "nad": ("decoders/Python/apps/NadiaVPN/file_decoder.py", "NadiaVPN 1.4.6"),
    # C8 (2026-11-27 integration): STLRAY 1.1.36, TVC codec. Eight
    # suffixes share one file decoder (scheme from the file
    # extension; hyb:// links reuse the sray:// key). The "gv"
    # entry overrides the frozen C0 Generic AES-GCM/PBKDF2 route;
    # decode_file() below falls back to it when the content is a
    # generic 3-segment envelope (see _is_generic_aes_gcm).
    "sray": ("decoders/Python/apps/STLRAY/file_decoder.py", "STLRAY 1.1.36"),
    "tvc": ("decoders/Python/apps/STLRAY/file_decoder.py", "STLRAY 1.1.36"),
    "uv": ("decoders/Python/apps/STLRAY/file_decoder.py", "STLRAY 1.1.36"),
    "gpx": ("decoders/Python/apps/STLRAY/file_decoder.py", "STLRAY 1.1.36"),
    "test": ("decoders/Python/apps/STLRAY/file_decoder.py", "STLRAY 1.1.36"),
    "insan": ("decoders/Python/apps/STLRAY/file_decoder.py", "STLRAY 1.1.36"),
    "opq": ("decoders/Python/apps/STLRAY/file_decoder.py", "STLRAY 1.1.36"),
    "gv": ("decoders/Python/apps/STLRAY/file_decoder.py", "STLRAY 1.1.36 / Generic AES-GCM / PBKDF2"),
    # C8 (2026-11-27 integration): ExoticFast VIP "Rk1" (.rj offline-update
    # blob) and ASL TUNNEL 3.0 (.asl). Both catalogs live in this same
    # delivery (CAT 102). ASL revalidated 2026-12-18 (same build 3.0/3):
    # .asl is a protected format (isPassON/MyPass gate, stdin password,
    # exit 3 PASSWORD_REQUIRED/AUTH_FAILED; native key hex-decoded).
    "rj": ("decoders/Python/apps/ExoticFast_VIP/file_decoder.py", "ExoticFast VIP Rk1"),
    # CAT 164 same tanda: Exotic Tunnel Plus 1.8 carrier (app update
    # file is generic .js/.rj; .rj retries this reader in decode_file
    # only after ExoticFast fails, .js stays unregistered generic).
    "exotictunnelplus": ("decoders/Python/apps/Exotic_Tunnel_Plus/Exotic_Tunnel_Plus_archivos.py", "Exotic Tunnel Plus 1.8"),
    "asl": ("decoders/Python/apps/ASL_Tunnel/file_decoder.py", "ASL TUNNEL 3.0"),
    # C8 (2026-11-27 integration): Sentinel Tunnel 4.0.0, .st override.
    # The frozen C0 decoders/Python/sentinel.py route uses the stored
    # passwordHash as the data key, which can never be correct for
    # password-protected exports (verified app bug: passwordHash is
    # PBKDF2(password, a second random salt that is never stored), so the
    # app itself cannot open its own protected exports). The new app-dir
    # decoder derives PBKDF2(password, salt) and ignores passwordHash.
    # Verified 14/14 round-trips (7 types x with/without password).
    # The C0 decoder stays as the frozen record; "st" is deliberately NOT
    # added to _C8_GENERIC_FALLBACK (the new decoder is a superset for
    # no-password files and the only correct one for protected files).
    "st": ("decoders/Python/apps/Sentinel_Tunnel/file_decoder.py", "Sentinel Tunnel 4.0.0"),
    # C8 (2026-11-30 integration, CAT 106): Surya Tunnel 1.7 .sa files.
    # Byte-identical format to the .st V3 files (SPN1 + 0x03 + salt +
    # nonce + AES-256-GCM, same key); only the suffix is new, so the
    # existing Surya file_decoder.py is reused with no new crypto.
    # Unlike .st there is no collision: .sa has no C0 route and no
    # other app claims it, so no content dispatch is needed here.
    "sa": ("decoders/Python/apps/Surya_Tunnel/file_decoder.py", "Surya Tunnel 1.7"),
    "reese": ("decoders/Python/apps/REESE_TUNNEL/reese_tunnel.py", "REESE TUNNEL 3.23.28"),
    # C8 (2026-11-28 integration): SNI Tunnel 1.3.7 (.v2rc sealed links)
    # and V2Ray Injector 1.4.2 (.v2k / Xray JSON). Both engines are thin
    # file_decoder.py adapters over the batch decoders (stdin password
    # for v2rc, exit 3 PASSWORD_REQUIRED / AUTH_FAILED).
    "v2rc": ("decoders/Python/apps/SNI_Tunnel/file_decoder.py", "SNI Tunnel 1.3.7"),
    "v2k": ("decoders/Python/apps/V2Ray_Injector/file_decoder.py", "V2Ray Injector 1.4.2"),
    # C8 (2026-11-28 integration): Ultra Custom 15.7 subscription files
    # (.ucs, CSS1 signed documents). .ua files keep their bridge route
    # (ultra_custom_bridge.py, now on the 15.7 codec); .ucs files run
    # the app-dir adapter, which passes the password through to locked
    # member profiles (per-member profile_error, never file-level
    # PASSWORD_REQUIRED).
    "ucs": ("decoders/Python/apps/Ultra_Custom/file_decoder.py", "Ultra Custom 15.7"),
    # C8 (2026-11-28 integration): DGM Tunnel 15.11.2026 share files.
    # .eyj / .dgm hold the raw DGMTUNNEL_SHARE v2 envelope JSON (same
    # bytes, only the extension changes); .json / .txt are generic and
    # are deliberately NOT registered. The adapter also parses plain
    # links / JSON profiles / Base64 subscriptions in those files.
    "eyj": ("decoders/Python/apps/DGM_Tunnel/file_decoder.py", "DGM Tunnel 15.11.2026"),
    "dgm": ("decoders/Python/apps/DGM_Tunnel/file_decoder.py", "DGM Tunnel 15.11.2026"),
    # C8 (2026-11-28 integration): Custom 1.4 .cst files (AES-256-GCM,
    # static master key, no password flow). NOTE: the "custom" suffix
    # is already taken by Rev Hunter 48 (Hunter_VPN) above and is NOT
    # touched; only the .cst extension is registered here. .ovpn /
    # .json / .txt are generic and are deliberately NOT registered.
    # No credentials are ever accepted for "cst" (decode_file() leaves
    # it out of the allowed-credentials set on purpose).
    "cst": ("decoders/Python/apps/Custom/file_decoder.py", "Custom 1.4"),
    # C8 (2026-12-06 integration, CAT 107; label 2.8 CAT 152): CreebTunnel .cret files
    # (one Z5 layer + optional watermark strip; plain JSON accepted)
    # and LONGX2 VPN 4.1 .fj files (Fuji envelope FJF1, MAC verified
    # before decryption; 3 real .fj verified).
    "cret": ("decoders/Python/apps/Creeb_Tunnel/Creeb_Tunnel_archivos.py", "CreebTunnel 2.8"),
    "fj": ("decoders/Python/apps/LONGX2_VPN/file_decoder.py", "LONGX2 VPN 4.1"),
    # C8 (2026-12-07 integration, CAT 108): Amber V2Ray 1.8.0
    # .amberv2ray files (locked JSON, AES-256-GCM, fixed app key,
    # tag verified before decryption; 2 real files verified). File-only,
    # no live catalog (the GitHub repo the app polls returned 404/403),
    # no text scheme (amberv2ray:// does not exist).
    "amberv2ray": ("decoders/Python/apps/Amber_V2Ray/file_decoder.py", "Amber V2Ray 1.8.9"),
    # C8 (2026-12-09 wiring, CAT 111): CONTINENT VPN 1.1.6 .cont files,
    # ACE Injector 20261203 .acei files and Geny 1.4.0 .conf files
    # (batch 37). The supplied FILE_ROUTES override the "cont" and
    # "acei" entries in load_runtime_file_engines(); the entries below
    # keep the C0/C8 inventory test (file-formats vs _C8_FILE_ENGINES)
    # consistent. "conf" has no supplied entry: Geny is not a VPN
    # provider (local WireGuard sharing only), so its .conf reader is
    # wired here as a file decoder only, with no catalog card.
    "cont": ("decoders/Python/apps/CONTINENT_VPN/ContinentVPN_archivos.py", "CONTINENT VPN 1.1.6"),
    "acei": ("decoders/Python/apps/ACE_Injector/ace_injector.py", "ACE Injector 20261203"),
    "conf": ("decoders/Python/apps/Geny/geny_wireguard_conf.py", "Geny 1.4.0"),
    # CAT 112 (2026-12-11, batch 39): AMBER CUSTOM 1.2.7 (.rr file only,
    # real .rr verified) + HERODNSTT 7.95 (.hdt file only; real .hdt
    # sealed by exporter password, synthetic round-trip verified).
    "rr": ("decoders/Python/apps/Amber_Custom/amber_custom_archivos.py", "AMBER CUSTOM 1.2.7"),  # RR01 fixed key; RR02 exporter password (stdin, worker_bridge.py); RR03 per-file key from app key server
    "hdt": ("decoders/Python/apps/HERODNSTT/herodnstt_archivos.py", "HERODNSTT 7.95"),
    # CAT 113 (2026-12-12): HANA PRO VPN 5.0 .hana files (NoobDev
    # family, same crypto as AR PRO VPN 2.0; real .hana verified,
    # 35 fields, inner mode-0 Payload decrypted). The supplied
    # FILE_ROUTES override this entry in load_runtime_file_engines();
    # the entry below keeps the C0/C8 inventory test (file-formats vs
    # _C8_FILE_ENGINES) consistent.
    "hana": ("decoders/Python/apps/HANA_PRO_VPN/hana_pro.py", "HANA PRO VPN 5.0"),
    # CAT 114 (2026-12-13): Vex Tunnel 0.0.24. The app has no own file
    # extension; "vextunnel" is the SP-DECODE carrier for a saved
    # vextunnel:// code and for the cloud profile the c35 broker
    # downloads (precedent .tut/.stp). The supplied FILE_ROUTES
    # override this entry in load_runtime_file_engines(); the entry
    # below keeps the C0/C8 inventory test consistent. No catalog
    # card: the live catalog requires Play Integrity.
    "vextunnel": ("decoders/Python/apps/Vex_Tunnel/vex_tunnel.py", "Vex Tunnel 0.0.25"),
    # CAT 115 (2026-12-16): RequestLab X 14.84 .labx and HeXRay 1.0.0
    # .hexray, both file-only (no live catalog, no catalog card; the
    # Telegram bot picks them up from this same runtime map). .labx is
    # a deterministic home-grown cipher, 21 fields complete on 2 real
    # files. .hexray is the HXRV v3 vault (Argon2id + AES-256-GCM +
    # XChaCha20-Poly1305 + HMAC-SHA512), 70 profile fields complete on
    # a real locked file; optional exporter password via the protected
    # route below (stdin, exit 3 PASSWORD_REQUIRED/AUTH_FAILED).
    "labx": ("decoders/Python/apps/RequestLab_X/labx_decoder.py", "RequestLab X 14.84"),
    "hexray": ("decoders/Python/apps/HeXRay/hexray_decoder.py", "HeXRay 1.0.0"),
    # CAT 116 (2026-12-16): Ultra Tunnel 1.0.8.8 complete. The live
    # catalog card/provider already existed (remote v5.53, 42 servers,
    # 900 networks, 4,882 fields, 0 sealed; embedded v3.95, 56/859,
    # 4,513 fields). These overrides replace the frozen C0 ultra.py
    # route (which opened only 11 inner fields and added _vpn_type)
    # with the app-dir decoder: exported framing (remote password +
    # marker letter at index 3), internal framing and plain JSON are
    # accepted, and EVERY inner field blob is decrypted, none removed.
    # No real exported .ultra sample yet: synthetic round-trip only.
    # The C0 route stays as fallback (see _C8_GENERIC_FALLBACK).
    "ultra": ("decoders/Python/apps/Ultra_Tunnel/file_decoder.py", "Ultra Tunnel 1.0.8.8"),
    "ut": ("decoders/Python/apps/Ultra_Tunnel/file_decoder.py", "Ultra Tunnel 1.0.8.8"),
    "ultratunnel": ("decoders/Python/apps/Ultra_Tunnel/file_decoder.py", "Ultra Tunnel 1.0.8.8"),
    # CAT 164 (2026-12-20, same tanda, not deployed): MD PROXY VPN
    # v1.0.8.8/code 29 exact repeat (base.apk byte-identical to the
    # integrated build 29). The manifest declares .mdproxy
    # (application/x-mdproxy) and the suffix was already registered,
    # but it still routed to the frozen C0 ultra.py engine. Same
    # authenticated envelope as Ultra (only UA/name differ), so route
    # it to the app-dir decoder that opens EVERY field fail-closed
    # and adds no synthetic field. No real .mdproxy sample yet.
    "mdproxy": ("decoders/Python/apps/MD_Proxy_VPN/file_decoder.py", "MD PROXY VPN v1.0.8.8"),
    # CAT 163 (2026-12-20): OneSSH 3.1.31/code 131 update. Exports
    # are now OSX2 (fmt=2): content key wrapped to the registered
    # device RSA key (/api/device + /api/wrap), ECDSA-signed, honest
    # partial offline (real sample: signature valid, flags 0, 0
    # wrapped entries, cfg sealed). OSX1/open still complete.
    # CAT 117 (2026-12-17): OneSSH 3.0 .onessh file/text decoder, no
    # live catalog and no catalog card (the app has no server list;
    # the Telegram bot picks it up from this same runtime map).
    # onessh:// / onex:// open links are base64url JSON; onessh-lock://
    # is OSX1 AES-256-GCM with HKDF over the APK-embedded master32, so
    # passwordless locked configs open complete (22 cfg fields);
    # optional exporter password via the protected route below
    # (stdin, exit 3 PASSWORD_REQUIRED/AUTH_FAILED). Cloud codes are
    # not fetched (may be one-import-only). Synthetic vectors only;
    # no real .onessh sample yet.
    "onessh": ("decoders/Python/apps/OneSSH/onessh_decoder.py", "OneSSH 3.1.31"),
    # SSH Tunnel 4.7 (com.coldplay.sshtunnel) .sshtun file-only
    # decoder, no live catalog and no catalog card (the app has no
    # server list; profiles are user-created and shared as encrypted
    # files or one-time cloud links; the Telegram bot picks it up
    # from this same runtime map). SSHT v2 envelope: Argon2id
    # (65536 KiB, t=6, p=2) over the exporter's passphrase +
    # AES-256-GCM, complete {v,name,locked,expires,created,fields}
    # JSON. Passphrase via the protected route below (stdin, exit 3
    # PASSWORD_REQUIRED/AUTH_FAILED); device-bound SSHD wrap returns
    # UNSUPPORTED_VARIANT. Cloud links are not fetched (single
    # redeem, optional hardware attestation). Real .sshtun sample
    # verified envelope-only: its passphrase was not supplied;
    # synthetic round-trip complete.
    "sshtun": ("decoders/Python/apps/SSH_Tunnel/sshtun_decoder.py", "SSH Tunnel 4.7"),
    # CAT 132 (2026-12-18): DRX TUNNEL 1.1 .drx file/text decoder, no
    # live catalog and no catalog card (user-imported Option 1
    # profiles only; the Telegram bot picks it up from this same
    # runtime map). DRX4:/DRX2:/SKYVPN1: are exporter-passphrase
    # envelopes (PBKDF2 + AES-256-GCM + gzip JSON, complete profile);
    # DRX1: (installation KeyStore key) and DRX3: (paired-phone RSA
    # wrap) return an honest sealed result, 0 fields. Real DRX4
    # sample verified envelope-only: its passphrase was not supplied.
    "drx": ("decoders/Python/apps/DRX_Tunnel/drx_tunnel.py", "DRX TUNNEL 1.1"),
    # C8 (CAT 135, 2026-12-18): BC Net Lite build 15 adds the .bcnet
    # export suffix alongside .bccnet (formats 319->320). The supplied
    # FILE_ROUTES override this entry in load_runtime_file_engines();
    # the entry keeps the C0/C8 inventory test consistent. Velmora VPN
    # .vel needs no _C8 entry: its supplied FILE_ROUTES override renames
    # the frozen C0 ultra.py route (kept as fallback below).
    "bcnet": ("decoders/Python/apps/JetRoi/JetRoi_archivos.py", "BC Net Lite v1.11.27.1"),
    # C8 (2026-12-18): FLY NET VPN FlynetV4 (co.strongteam.civ3udp code
    # 112) real export suffix is .fly (application/x-fly), not registered
    # before; .flynet/.flynetvpn were already frozen C0 ultra.py routes
    # with the same keys. The supplied FILE_ROUTES override these entries
    # in load_runtime_file_engines(); this entry keeps the C0/C8
    # inventory test consistent. Live card: GET /api/flynet/v1/ with
    # User-Agent "FLY NET VPN", Version 2.19, 15/232, 699/699 fields.
    "fly": ("decoders/Python/apps/FlyNet_VPN/FlyNet_VPN_archivos.py", "FLY NET VPN FlynetV4"),
    # C8 (2026-12-18): RY Tunnel Lite v1.11.27.1 (co.strongteam.pokz
    # code 25) NEW app, real export suffix .rylite
    # (application/x-rylite), not registered before (formats
    # 321->322, supplied 96->97). The supplied FILE_ROUTES override
    # this entry in load_runtime_file_engines(); this entry keeps the
    # C0/C8 inventory test consistent. Live card: POST
    # /api/rytunnelnew/ hash=xsandokUpdatex, Version 1.26, 15/500,
    # 130/130 fields open, 0 sealed.
    "rylite": ("decoders/Python/apps/RY_Tunnel_Lite/RY_Tunnel_Lite_archivos.py", "RY Tunnel Lite v1.11.27.1"),
    # C8 (CAT 138, 2026-12-18): SNY Tunnel v1.11.27.1 (civ.snipher.ssh
    # code 44) NEW app, real export suffix .sny (application/x-sny),
    # not registered before (formats 322->323, supplied 97->99 with
    # Fix Tunnel VPN). Supplied FILE_ROUTES override this entry; it
    # keeps the C0/C8 inventory test consistent. Live: POST
    # /api/snytunnelnew/, Version 3.69, 5/715, 41/41 fields, 0 sealed.
    "sny": ("decoders/Python/apps/SNY_Tunnel/SNY_Tunnel_archivos.py", "SNY Tunnel v1.11.27.1"),
    # C8 (CAT 139, 2026-12-18): PTI PROXY VPN v18 (co.strongteam.pokzudp
    # code 18) NEW app, real export suffix .pti (application/x-pti),
    # not registered before (formats 323->324, supplied 99->100).
    # Supplied FILE_ROUTES override this entry; it keeps the C0/C8
    # inventory test consistent. Live: GET /api/pti/v1/, Version 1.72,
    # 19/242, 1749/1749 fields, 0 sealed.
    "pti": ("decoders/Python/apps/PTI_Proxy_VPN/PTI_Proxy_VPN_archivos.py", "PTI PROXY VPN v18"),
    # C8 (CAT 140, 2026-12-18): StrongHold VPN Dark v1.11.23.1
    # (co.strongteam.dark code 50) NEW app, suffix .strong
    # (formats 324->326 with .htv, supplied 100->103). Live: POST
    # /api/strongholdvpndark/, Version 10.43, 23/420, 240/240, 0 sealed.
    "strong": ("decoders/Python/apps/StrongHold_VPN_Dark/StrongHold_VPN_Dark_archivos.py", "StrongHold VPN Dark v1.11.23.1"),
    # C8 (CAT 140): Hassi Tunnel VPN Hassi v4 (co.strongteam.jimztahudp
    # code 34) NEW app, suffix .htv. Live: GET /api/hassi/hassi2.txt,
    # Version 11.4, 2/65, 302/302, 0 sealed. MT V2ray PRO .mtv2ray/
    # .mtv2raypro already registered C0; supplied override renames them.
    "htv": ("decoders/Python/apps/Hassi_Tunnel_VPN/Hassi_Tunnel_VPN_archivos.py", "Hassi Tunnel VPN Hassi v4"),
    # C8 (CAT 141, 2026-12-18): Big Boss VPN BigBoss_3 (co.strongteam.jimztah
    # code 32) NEW app FILE_ONLY, suffix .big (formats 326->328 with .bottle,
    # supplied 103->106). Live GET /api/bigboss/?appcode= answers HTTP 404
    # verified; asset Version 1.26, 1/9, 72/72 fields, 0 sealed. No live card.
    "big": ("decoders/Python/apps/Big_Boss_VPN/Big_Boss_VPN_archivos.py", "Big Boss VPN BigBoss_3"),
    # C8 (CAT 141): Bottle Tunnel VIP v1.7 (co.strongteam.sshempire code 19)
    # NEW app FILE_ONLY partial honest, suffix .bottle. Live GET
    # /api/bottletunnel/btv1.txt answers HTTP 404 verified; asset Version
    # 1.01, 1/659, 10/10 fields, 0 sealed. No live card until it answers 200.
    # TSM King PRO .tsm already registered C0; supplied override renames it
    # and "tsm" joins _C8_GENERIC_FALLBACK below.
    "bottle": ("decoders/Python/apps/Bottle_Tunnel_VIP/Bottle_Tunnel_VIP_archivos.py", "Bottle Tunnel VIP v1.7"),
    # C8 (CAT 143 staging, 2026-12-18): 90NET VPN 3.0
    # (com.ninetynetvpn.org code 30) NEW app CONNECTED, suffix .90net
    # (formats 328->329, supplied 106->107). Live GET raw.githubusercontent
    # 90netold.js 200 verified twice: Version 4.0.64, 37 Servers/115
    # Tweaks, 1820/1820 fields, 0 sealed; asset 1/1, 29/29. .90net =
    # NoobCrypt mode 1 CBC + mode 0 GCM inner; real sample still missing.
    # 90net:// cloud reference not registered (Firebase object id).
    "90net": ("decoders/Python/apps/NinetyNet_VPN/NinetyNet_VPN_archivos.py", "90NET VPN 3.0"),
    # CAT 146 (2026-12-18): Cloud Custom 2.0.0
    # (org.cloudcustom.com code 2) NEW app CONNECTED, suffix .cld
    # (CAT 146 coordinated: formats 329->332, supplied 108->110 with Safe Tunnel). Distinct from Custom
    # (xyz.arjienx.custom .cst) and HTTP Custom. Live catalog = two
    # private GitHub repos (custom-codes1/public 11 public configs +
    # custom-codes1/servers 10 servers), 16/16 entries complete,
    # 0 sealed; broker expands both listings with the operator token
    # env SPDECODE_CLOUD_CUSTOM_GITHUB_TOKEN. .cld = Base64 TCC3
    # AES-256-GCM (bound + optional sealed password part); cld. text
    # code offline; gh-/dp-/jsonblob cloud IDs not connected (no
    # real ID sample). Real .cld sample still missing.
    "cld": ("decoders/Python/apps/Cloud_Custom/Cloud_Custom_archivos.py", "Cloud Custom 2.0.0"),
    # CAT 164 same tanda: Ayaz Private VPN 1.0.1026/1026 NEW supplied
    # FILE_ONLY (formats 349->351 with .bagrani, supplied 139->141 with
    # CREEB; apps 216, text 152). .ayaz/.bagrani same AYAZ_CFG_V1
    # container, real sample 35 leaves 0 sealed; .vpn generic not
    # registered. No text/cloud/live catalog, no token/env.
    "bagrani": ("decoders/Python/apps/Ayaz_Private_VPN/ayaz_private_vpn.py", "Ayaz Private VPN 1.0.1026"),
    "ayaz": ("decoders/Python/apps/Ayaz_Private_VPN/ayaz_private_vpn.py", "Ayaz Private VPN 1.0.1026"),
    # CAT 167 (2026-12-22): Good Tunnel VPN 1.0/1 + Omega Tunnel 1.0/1
    # NEW apps CONNECTED sharing .opdr (manifest import intent) and
    # .arewrssdfsd (actual export suffix; seres:// cloud object too).
    # Same AES-256-GCM container shape, different key/plaintext prefix
    # per app: supplied_bridge tries Omega then Good on plain decode
    # failure (Good password gate errors propagate). The supplied
    # FILE_ROUTES override these entries in load_runtime_file_engines();
    # they keep the C0/C8 inventory test (file-formats vs
    # _C8_FILE_ENGINES) consistent. Live: Good 5.1.4 8/25 400/400 and
    # Omega v2.1.1 3/16, both 0 sealed.
    "opdr": ("decoders/Python/apps/Omega_Tunnel/omega_tunnel.py", "Good Tunnel VPN / Omega Tunnel 1.0"),
    "arewrssdfsd": ("decoders/Python/apps/Omega_Tunnel/omega_tunnel.py", "Good Tunnel VPN / Omega Tunnel 1.0"),
    # CAT 167 (2026-12-22): Kumasi VPN 205.0.0/205 NEW app CONNECTED,
    # suffix .kmv (formats 352->355 with opdr/arewrssdfsd, supplied
    # 144->148, apps 219->223). Live GitHub raw km.js XXTEA + XOR
    # fields, v1.7 12/152, 0 sealed; .kmv synthetic, real sample and
    # Firebase cloud key still missing.
    "kmv": ("decoders/Python/apps/Kumasi_VPN/kumasi_vpn.py", "Kumasi VPN 205.0.0"),
    # CAT 167 same tanda: TECHPLUG VPN 1.0.3/4 NEW app CONNECTED,
    # carrier .tpp shared with generic AES-GCM/PBKDF2 (formats 355, supplied 148->149, apps
    # 223->224, text 154->155 techplug:// cloud). No file export:
    # activation-code account, broker bundle opened offline.
    "tpp": ("decoders/Python/apps/TechPlug_VPN/techplug_vpn.py", "TECHPLUG VPN 1.0.3"),
    # CAT 169: TAMJ Connect 5.0.18 NEW supplied FILE_ONLY (formats
    # 356->357 with .noc, supplied 152->158, text 158->160 with
    # tamjconnect:// + opencfg://; apps/cards 227->232, TAMJ has no
    # card/live/cloud). Plain .noc/text complete synthetic, locked
    # locked v3/v4 complete (native KEK recovered statically),
    # legacy v2 password-locked honest partial, real sample missing.
    "noc": ("decoders/Python/apps/TAMJ_Connect/tamj_connect.py", "TAMJ Connect 5.0.18"),
    # CAT 169 same tanda: NPV Tunnel 124.0.37/577 repeat update
    # (formats 358->359 with .npvtsub, apps/cards 232, supplied 158,
    # text 161, CATALOG_VERSION stays 169). .npvtsub = NPVTSUB1
    # legacy whitebox container, same parser as NPVT1 in the APK;
    # NPVTUNNEL.py opens every payload/field for this header
    # (version + Config list + LockConfig), synthetic-verified,
    # real sample missing. npvtunnel://join is the retired creator
    # service (app itself rejects it) and sealed: is an internal
    # config identity marker; neither is registered.
    "npvtsub": ("decoders/Python/NPVTUNNEL.py", "NPV Tunnel subscription"),
    # CAT 170 same tanda: SombraHN VPN 1.0.0/1 NEW supplied FILE_ONLY
    # (formats 359->360 with .shn, supplied 158->159, apps/cards 232,
    # text 162, CATALOG_VERSION stays 170). Custom-config client, no
    # live catalog/cloud. .shn SNX2 invisible AES-256-GCM (optional
    # file password and/or device HWID gates) + legacy invisible
    # AES-CBC, both complete synthetic, real sample missing.
    "shn": ("decoders/Python/apps/SombraHN_VPN/sombrahn_vpn.py", "SombraHN VPN 1.0.0"),
    # CAT 171: N4 VPN 1.0.11/13 NEW supplied FILE_ONLY (formats 360
    # with .n4 already registered, supplied 159->160, text 162->163
    # n4://, apps/cards 232, CATALOG_VERSION 170->171). Live catalog
    # raw-s-x/core config.json/version.json HTTP 404, VIP is account
    # login only, so no card. .n4/n4:// alg none + AES-256-GCM/
    # PBKDF2-HmacSHA256 120000 user password, complete synthetic,
    # password-required honest, real sample missing.
    "n4": ("decoders/Python/apps/N4_VPN/n4_vpn.py", "N4 VPN 1.0.11"),
    # CAT 173: Net Spark 1.0.28/34 + FalconDNS 1.0/1 (text only) +
    # MR VPN TUNNEL 1.0.597/597 NEW supplied FILE_ONLY (formats
    # 360->362 .smok/.ml, supplied 161->164, text 164->167
    # muslimtunnel://+falcon://+MRVPN://, apps/cards 233,
    # CATALOG_VERSION 172->173). No cloud/live catalog, no cards.
    # .smok unlocked+locked complete (native constants recovered); .ml MVCP v3
    # no-password complete, password PBKDF2 with credentialFields.
    "smok": ("decoders/Python/apps/NetSpark/netspark.py", "Net Spark 1.0.28"),
    "ml": ("decoders/Python/apps/MR_VPN_Tunnel/mr_vpn_tunnel.py", "MR VPN TUNNEL 1.0.597"),
    # CAT 174: VENOM VPN + VMX VPN PLUS 1.1 (H4X template), shared
    # .h4x; supplied FILE_ROUTES primary is VMX (last), engine
    # retries VENOM on plain decode failure. Formats 362->363,
    # supplied 164->166, apps/cards 233->235, text 167,
    # CATALOG_VERSION 173->174. Live complete 0 sealed both;
    # .h4x v1/legacy complete, v2 dynamic honest partial.
    "h4x": ("decoders/Python/apps/VMX_VPN_PLUS/vmx_vpn_plus.py", "VMX VPN PLUS 1.1"),
    # CAT 176: Net Spark x Smoker (NetSpark-SocksIP) 15.14.11/131 NEW
    # supplied CONNECTED complete (formats 363->364 .spark new, .sip
    # already registered/shared with SocksIP Tunnel, supplied
    # 167->168, apps/cards 236->237, text 167, CATALOG_VERSION
    # 175->176). .spark/.sip VER8 complete (real sample 0 sealed,
    # exact round-trip, Fpassword decrypted only, VER7 honest
    # UNSUPPORTED_VERSION); live 8 free servers complete via the
    # dedicated keep-alive broker. The supplied FILE_ROUTES override
    # .spark/.sip in load_runtime_file_engines(); .sip is in
    # _C8_GENERIC_FALLBACK so historic SocksIP Tunnel .sip files retry
    # the frozen C0 reader on plain decode failure only.
    "spark": ("decoders/Python/apps/NetSpark_Smoker/netspark_smoker.py", "Net Spark × Smoker 15.14.11"),
    # CAT 167 same tanda: LAGOS VPN 4.0/4 NEW app CONNECTED sharing
    # .sup with Click Tunnel (formats 355, supplied 149->150, apps
    # 224->225, text 155->157 with sup:// + xfsd:// cloud). Same
    # AES-256-GCM container shape, different key/header per app:
    # supplied_bridge tries Lagos then Click on plain decode
    # failure. The supplied FILE_ROUTES override this entry in
    # load_runtime_file_engines(); it keeps the C0/C8 inventory test
    # (file-formats vs _C8_FILE_ENGINES) consistent. Live v2.2.2
    # 3/17, 248 fields, 0 sealed; Click live revalidated v5.2.2
    # 7/21, 0 sealed (already counted, only xfsd:// cloud added).
}

def load_runtime_file_engines() -> dict[str, dict[str, str]]:
    result = load_file_engines()
    for suffix, (relative, name) in _C8_FILE_ENGINES.items():
        source = (ROOT / relative).resolve()
        if not source.is_relative_to(DECODERS) or not source.is_file():
            raise RuntimeError("C8 engine unavailable")
        result[suffix] = {
            "source": str(source),
            "runtime": "python",
            "name": name,
            "phase": "C8",
        }
    from cloud.workers.python.supplied_bridge import FILE_ROUTES, BY_ID
    for suffix, provider in FILE_ROUTES.items():
        item = BY_ID[provider]
        result[suffix] = {"source": str(ROOT / "decoders/Python/apps" / item["appDir"] / item["fileModule"]),
                          "runtime": "python", "name": item["name"]+" "+str(item["versionName"] or item["versionCode"] or ""), "phase": "C8"}
    return result


# C8 / supplied overrides whose frozen C0 family engine stays as a fallback:
# if the specific decoder fails with a plain decode error (never a credential,
# version or protection error), decode_file retries once with the C0 engine.
# "fnf" is a supplied override (FNF VPN Pro, CAT 110) over the frozen C0
# xor_family.py route; non-FNF .fnf files still open via the retry.
_C8_GENERIC_FALLBACK = frozenset({"sip", "maya", "mina", "ar", "bee", "bshield", "eut", "flynet", "flynetvpn", "fnf", "hsome", "letsvpngo", "mtv2ray", "mtv2raypro", "noypivpn", "osp", "ost", "safetunnel", "t20", "tcx", "tsm", "ultra", "ultratunnel", "ut", "mdproxy", "v2box", "vel", "wyr", "xui"})


def _child_limits(cpu_budget: int = TIMEOUT_SECONDS, output_bytes: int = MAX_OUTPUT_BYTES) -> None:
    """POSIX resource caps on untrusted decoder subprocesses."""
    resource.setrlimit(resource.RLIMIT_CPU, (cpu_budget + 2, cpu_budget + 3))
    resource.setrlimit(resource.RLIMIT_FSIZE, (output_bytes + 1, output_bytes + 1))
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def _child_env(private_dir: str) -> dict[str, str]:
    # Never leak worker token or web/db secrets to individual decoder engines.
    return {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "PYTHONPATH": str(ROOT),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "HOME": private_dir,
        "TMPDIR": private_dir,
        "PYTHONDONTWRITEBYTECODE": "1",
        "NODE_ENV": "production",
    }


def _vtunnel_child_env(private_dir: str) -> dict[str, str]:
    # CAT 164: the SSH T PROJECT offline-share text key reaches only
    # vt://vtunnel:// decoder children (ZR CONECTA key is app-embedded
    # and tried second). Absent value stays absent; plain-JSON and ZR
    # blobs still open, SSH blobs fail closed.
    env = _child_env(private_dir)
    value = os.environ.get("SPDECODE_SSHTPROJECT_TEXT_KEY_B64", "")
    if value:
        env["SPDECODE_SSHTPROJECT_TEXT_KEY_B64"] = value
    return env


def _kays_child_env(private_dir: str) -> dict[str, str]:
    # CAT 161 Kays VPN: local/boot secrets reach only Kays decoder
    # children (file/text/catalog), never other engines. Values come
    # from the decoder-worker env; absent values stay absent and the
    # codec reports an explicit partial instead of inventing keys.
    env = _child_env(private_dir)
    for name in ("SPDECODE_KAYS_LOCAL_SECRET", "SPDECODE_KAYS_BOOT_KEYS"):
        value = os.environ.get(name, "")
        if value:
            env[name] = value
    return env


def _is_legacy_roy(contents: bytes) -> bool:
    """Old nibble alphabet is disjoint from Royal 7.0's ASCII Base64 wire.

    Dispatch by format, never retry a failed modern decoder with old crypto.
    This keeps the frozen source route usable without coupling the new codec.
    """
    try:
        text = "".join(contents.decode("utf-8-sig").split())
    except UnicodeError:
        return False
    return bool(text) and all(char in "¹²³⁴⁵⁶⁷⁸⁹⁰·,‽:'′" for char in text)


def _is_legacy_aro(contents: bytes) -> bool:
    """Recognize the old complete byte+18 JSON envelope before choosing a codec.

    Both formats use Base64. A valid legacy CONFIG document, rather than an
    AES-GCM failure, selects the frozen route. Never retry a failed GCM codec.
    Translation uses a fixed 256-byte table and input remains worker-bounded.
    """
    try:
        raw = base64.b64decode(b"".join(contents.split()), validate=True)
        shifted = raw.translate(bytes((i + 18) & 255 for i in range(256)))
        value = json.loads(shifted)
        return isinstance(value, dict) and isinstance(value.get("CONFIG"), dict)
    except (ValueError, UnicodeError, RecursionError):
        return False


def _unsupported_npvs_protection(contents: bytes) -> bool:
    """Classify unknown compact versions/methods without rejecting known routes.

    Header inspection does not decrypt data, invent credentials, or infer that
    unrelated corrupt files are protected by a private/public key. Passphrase
    and recipient framing now reach the authenticated NPVS reader.
    """
    if len(contents)<62 or contents[:4]!=b"NPVS" or contents[4] not in (5,6):
        return False
    size=int.from_bytes(contents[5:9],"big")
    if not 135<=size<=262144 or 9+size+80>len(contents):
        return False
    header=contents[9:9+size]
    return header[0]!=1 or header[50] not in (0,1,2)



def _xhypher_export_in_renamed_file(suffix: str, contents: bytes) -> bool:
    """Recognize an intact Xhypher export in the two observed wrong suffixes.

    This is carrier validation, NOT crypto authentication. Only an exact
    vendor prefix and a complete CBC-length Base64 envelope may change the
    selected engine. The Xhypher decoder must still decrypt and parse JSON.
    Short xhypher:// references are never resolved or fetched here.
    """
    if suffix not in ("hat", "bdnet"):
        return False
    try:
        raw = contents.decode("utf-8-sig").strip()
        marker, separator, body = raw.partition("://")
        if not separator or marker.lower() not in ("xhyphertunnelpro", "xhypher"):
            return False
        carrier = "".join(body.split()).encode("ascii")
    except (UnicodeError, ValueError):
        return False
    if len(carrier) < 64 or len(carrier) % 4:
        return False
    try:
        binary = base64.b64decode(carrier, validate=True)
    except (ValueError, base64.binascii.Error):
        return False
    return len(binary) >= 32 and len(binary) % 16 == 0


def _is_hex_custom_v3(contents: bytes) -> bool:
    """Hex Custom HXS3 v3 container: literal magic plus version byte 3.

    Old Hex Tunnel files are Base64 text; 0x03 is not a Base64 byte, so a
    valid old file can never satisfy both checks. A future container
    version would need its version byte added here.
    """
    return len(contents) >= 74 and contents[:4] == b"HXS3" and contents[4] == 3


def _is_vc_tgv(contents: bytes) -> bool:
    """VC VPN .tgv files are text starting with STGCM2.VC. / STGCM3.VC.

    TunelGuard .tgv files are Base64 text, and '.' is not a Base64 byte,
    so they can never carry this prefix.
    """
    try:
        text = contents.decode("utf-8-sig").strip()
    except UnicodeError:
        return False
    return text.startswith("STGCM2.VC.") or text.startswith("STGCM3.VC.")


def _is_generic_aes_gcm(contents: bytes) -> bool:
    """Generic AES-GCM/PBKDF2 envelope (decoders/Python/generic_aes.py):
    exactly three dot-separated standard-Base64 segments
    (salt.nonce.ciphertext+tag). STLRAY TVC .gv files are raw binary
    bytes or a single base64url token (no dots), so they can never
    satisfy this shape except by chance in random bytes.
    """
    try:
        parts = contents.strip().split(b".")
        if len(parts) != 3 or not all(parts):
            return False
        for part in parts:
            base64.b64decode(part, validate=True)
        return True
    except (binascii.Error, ValueError):
        return False


def _is_surya_st(contents: bytes) -> bool:
    """Surya Tunnel 1.7 .st files start with the literal SPN1 (v2/v3)
    or SPW1 (password-protected) magic. A Sentinel Tunnel 4.0.0 .st
    file can never start with those bytes: its first bytes are the
    XOR-masked STCF header (ST_KEY + 32-byte block reversal), whose
    unmasked payload is JSON text, so bytes 12-15 of the plaintext
    (which select the raw first four bytes) can never be the control
    bytes SPN1/SPW1 would require. Surya V1 legacy files carry no
    magic and stay on the Sentinel route (known gap, no regression:
    the current app writes V3 and the real sample is V3).
    """
    if len(contents) < 5:
        return False
    if contents[:4] == b"SPW1":
        return len(contents) > 48
    return contents[:4] == b"SPN1" and contents[4] in (2, 3)


def _is_shield_ost(contents: bytes) -> bool:
    """Shield Tunnel .ost files are UTF-8 text: a Base64 envelope of at
    least 44 bytes (salt 16 + nonce 12 + ciphertext + GCM tag 16), or a
    plain JSON document. OUSS .ost files are raw DES-ECB ciphertext bytes,
    which are not valid UTF-8 Base64 text.
    """
    try:
        text = contents.decode("utf-8-sig").strip()
    except UnicodeError:
        return False
    if text.startswith("{"):
        try:
            return isinstance(json.loads(text), dict)
        except ValueError:
            return False
    compact = re.sub(r"[ \t\r\n]", "", text)
    if not compact or len(compact) % 4 == 1:
        return False
    if not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", compact):
        return False
    try:
        blob = base64.b64decode(compact + "=" * (-len(compact) % 4), validate=True)
    except (ValueError, binascii.Error):
        return False
    return len(blob) >= 44


def _compact_text(contents: bytes) -> str | None:
    """UTF-8 text with all whitespace removed, or None if not UTF-8 text."""
    try:
        text = contents.decode("utf-8-sig")
    except UnicodeError:
        return None
    return "".join(text.split())


def _b64decode_strict(text: str) -> bytes | None:
    """Strict standard-Base64 decode of one token, or None."""
    if not text or len(text) % 4 == 1:
        return None
    if not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", text):
        return None
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4), validate=True)
    except (ValueError, binascii.Error):
        return None


def _is_beevpn_bee(contents: bytes) -> bool:
    """New BeeVPN export shape: Base64 text whose compact length is 1
    (mod 4), whose char at index 3 is an ASCII letter, and which becomes
    a valid >=44-byte envelope when that one letter is removed. The
    exporter inserts one random ASCII letter at Base64 index 3; anything
    else keeps the historic BEE TUNNEL (ultra.py) route. Known gap: a
    marker-less new envelope is indistinguishable by bytes alone.
    """
    compact = _compact_text(contents)
    if compact is None or len(compact) < 5 or len(compact) % 4 != 1:
        return False
    if compact[3] not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ":
        return False
    blob = _b64decode_strict(compact[:3] + compact[4:])
    return blob is not None and len(blob) >= 44


# Public format constant, transmitted in clear in the second field of every
# new-format .eut blob. NOT a key: the key is a separate literal; this IV
# alone decrypts nothing.
EUT_SZA_IV = bytes(
    [
        0x59, 0x48, 0x4C, 0x56, 0x38, 0x56, 0x58, 0x2F,
        0x2B, 0x54, 0x6D, 0x33, 0x40, 0x4E, 0x3C, 0x79,
    ]
)


def _is_eut_payload(contents: bytes) -> bool:
    """True for a new EUT eut-payload:// v1 link (any case)."""
    try:
        text = contents.decode("utf-8-sig").strip()
    except UnicodeError:
        return False
    return text.lower().startswith("eut-payload://")


def _is_eut_new_sza(contents: bytes) -> bool:
    """True for a new EUT sza blob: optional eut:// or eut-settings://
    prefix, then exactly one ':', both fields strict Base64, the
    ciphertext a non-empty multiple of 16 bytes, and the second field
    decoding to the fixed 16-byte format IV. Historic blobs carry a
    per-file IV in the same field, so they do not match (a random
    collision is 2**-128)."""
    compact = _compact_text(contents)
    if compact is None:
        return False
    lowered = compact.lower()
    for prefix in ("eut-settings://", "eut://"):
        if lowered.startswith(prefix):
            compact = compact[len(prefix):]
            break
    if compact.count(":") != 1:
        return False
    ct_b64, iv_b64 = compact.split(":")
    ct = _b64decode_strict(ct_b64)
    iv = _b64decode_strict(iv_b64)
    if ct is None or iv is None:
        return False
    return len(ct) >= 16 and len(ct) % 16 == 0 and iv == EUT_SZA_IV


def _run_decoder_once(source: str, runtime: str, input_file: Path, output_file: Path, *, folder: str, credentials: dict | None, timeout: int, env: dict | None = None) -> tuple[int, bytes]:
    """Run one decoder subprocess; returns (returncode, raw stdout).

    Raises ENGINE_TIMEOUT / ENGINE_UNAVAILABLE / OUTPUT_TOO_LARGE directly:
    those are resource errors, never a reason to try another engine.
    """
    with output_file.open("wb") as output:
        try:
            proc = subprocess.Popen(
                [runtime, source, str(input_file)],
                cwd=ROOT,
                env=env if env is not None else _child_env(folder),
                stdin=subprocess.PIPE if credentials is not None else subprocess.DEVNULL,
                stdout=output,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                start_new_session=True,
                preexec_fn=_child_limits,
            )
        except OSError as error:
            raise DecodeFailure("ENGINE_UNAVAILABLE") from error
        try:
            if credentials is not None:
                proc.communicate(input=json.dumps(credentials).encode("utf-8"), timeout=timeout)
                returncode = proc.returncode
            else:
                returncode = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired as error:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
            raise DecodeFailure("ENGINE_TIMEOUT") from error
    with output_file.open("rb") as stream:
        raw = stream.read(MAX_OUTPUT_BYTES + 1)
    if len(raw) > MAX_OUTPUT_BYTES:
        raise DecodeFailure("OUTPUT_TOO_LARGE")
    return returncode, raw


def decode_file(suffix: str, contents: bytes, *, timeout: int = TIMEOUT_SECONDS, credentials: dict | None = None, full_hat: bool = False, compatible_export: dict | None = None) -> dict:
    """Execute one canonical file engine. The caller must authenticate first."""
    if compatible_export is not None:
        from exports.job import validate_options
        try: validate_options(compatible_export)
        except ValueError: raise DecodeFailure("INVALID_REQUEST") from None
    if not isinstance(suffix, str) or suffix not in load_runtime_file_engines():
        raise DecodeFailure("UNSUPPORTED_FORMAT")
    if not isinstance(contents, bytes) or not contents:
        raise DecodeFailure("INVALID_INPUT")
    if len(contents) > MAX_INPUT_BYTES:
        raise DecodeFailure("INPUT_TOO_LARGE")
    if not isinstance(timeout, int) or timeout < 1 or timeout > TIMEOUT_SECONDS:
        raise DecodeFailure("INVALID_REQUEST")
    if suffix=="npvs" and _unsupported_npvs_protection(contents):
        raise DecodeFailure("NPVS_PROTECTION_UNSUPPORTED")
    engine = load_runtime_file_engines()[suffix]
    # The .hat and .bdnet cases supplied by the owner are complete Xhypher
    # text exports renamed without changing their content. Do not reinterpret
    # genuine HA Tunnel/BD NET files or guess unrelated encryption keys.
    input_suffix = suffix
    if _xhypher_export_in_renamed_file(suffix, contents):
        input_suffix = "xhypher"
        engine = load_runtime_file_engines()["xhypher"]
    if suffix == "sks":
        # Historical SocksIP exports use a JSON d/v envelope. Fenix imports
        # dot-separated GCM or raw DES. Choose before decryption, never retry
        # after a failed authentication tag in the Fenix reader.
        try:
            historical = json.loads(contents.decode("utf-8-sig"))
            legacy_sks = (isinstance(historical, dict) and
                          isinstance(historical.get("d"), str) and
                          isinstance(historical.get("v"), (str, int)))
        except (ValueError, UnicodeError, RecursionError):
            legacy_sks = False
        if legacy_sks:
            engine = load_file_engines()["sks"]
    if suffix == "hat" and (full_hat or compatible_export is not None) and input_suffix == "hat":
        # Cloud UI requires the complete document. Preserve the original
        # legacy route for frozen C2 reference output parity.
        # Historical hat.js flattens and drops nested configuration fields.
        # The full-result bridge decrypts the same envelope, preserves every
        # original JSON section and decodes known profilev5 values.
        engine = {**engine, "runtime": "python",
                  "source": "decoders/Python/apps/HA_Tunnel_Plus/hat_decoder.py"}
    if suffix == "aro" and _is_legacy_aro(contents):
        engine = load_file_engines()["aro"]
    # The APK exports prefixed .actun; keep historical raw RENZ .actun inputs.
    if suffix == "actun":
        try:
            modern = contents.decode("utf-8-sig").strip().startswith("actunnelvpn://")
        except UnicodeError:
            modern = False
        if not modern:
            engine = load_file_engines()["actun"]
    if suffix == "roy" and _is_legacy_roy(contents):
        engine = load_file_engines()["roy"]
    # Content dispatch for suffixes shared by two different formats.
    # Predicates inspect bytes only; they never decrypt or guess keys.
    # - .hexcm starting with the HXS3 v3 container is Hex Custom 10.6.7
    #   (password arrives on stdin, see hex_custom_bridge.py); anything
    #   else keeps the existing Hex Tunnel 1.7.3 route.
    # - .tgv starting with STGCM2.VC./STGCM3.VC. is VC VPN 8.0 (bridge:
    #   that script takes --file, not a positional path); anything else
    #   keeps the TunelGuard 12.8 route.
    # - .ost that is not a Shield envelope keeps the frozen OUSS route;
    #   the C8 entry already points at Shield Tunnel.
    # - .bee with the export marker letter (len 1 mod 4, letter at index 3)
    #   is BeeVPN 1.10.11.2; anything else keeps BEE TUNNEL (ultra.py).
    # - .eut with the eut-payload:// prefix or the fixed format IV in the
    #   second field is EUT VPN 2.4.1; anything else keeps EUT Tunnel.
    # - .gv with a generic 3-segment AES-GCM envelope keeps the frozen
    #   C0 Generic AES-GCM/PBKDF2 route; anything else is STLRAY 1.1.36
    #   (TVC codec: raw bytes or a single base64url token, no dots).
    # - .st starting with SPN1 (v2/v3) or SPW1 is Surya Tunnel 1.7
    #   (file_decoder.py adapter; stdin password, exit 3
    #   PASSWORD_REQUIRED); anything else keeps the Sentinel Tunnel
    #   4.0.0 route, including Surya V1 legacy files (no magic).
    is_hex_custom = suffix == "hexcm" and _is_hex_custom_v3(contents)
    is_vc_tgv = suffix == "tgv" and _is_vc_tgv(contents)
    is_beevpn_bee = suffix == "bee" and _is_beevpn_bee(contents)
    is_eut_new = suffix == "eut" and (_is_eut_payload(contents) or _is_eut_new_sza(contents))
    if is_hex_custom:
        engine = {
            "source": str(Path(__file__).with_name("hex_custom_bridge.py")),
            "runtime": "python",
            "name": "Hex Custom 10.6.7",
            "phase": "C8",
        }
    elif is_vc_tgv:
        engine = {
            "source": str(Path(__file__).with_name("vc_tgv_bridge.py")),
            "runtime": "python",
            "name": "VC VPN 8.0",
            "phase": "C8",
        }
    elif suffix == "ost" and not _is_shield_ost(contents):
        engine = load_file_engines()["ost"]
    elif suffix == "bee" and not is_beevpn_bee:
        engine = load_file_engines()["bee"]
    elif suffix == "eut" and not is_eut_new:
        engine = load_file_engines()["eut"]
    elif suffix == "gv" and _is_generic_aes_gcm(contents):
        engine = load_file_engines()["gv"]
    elif suffix == "st" and _is_surya_st(contents):
        engine = {
            "source": str(ROOT / "decoders/Python/apps/Surya_Tunnel/file_decoder.py"),
            "runtime": "python",
            "name": "Surya Tunnel 1.7",
            "phase": "C8",
        }
    if credentials is not None:
        allowed = {"password", "hwid"} if suffix in ("hc", "sn", "nad", "rt", "reese", "shn") else {"password", "publicKey", "recipientKey"} if suffix == "npvs" else {"password"} if suffix in ("tut", "ua", "ucs", "1ftnl", "1ftnb", "v2box", "xveon", "xvn", "tpc", "pulse", "st", "sa", "v2rc", "eyj", "dgm", "acei", "hdt", "vextunnel", "hexray", "onessh", "sshtun", "rr", "drx", "asl", "tour", "gtk", "kvpn", "lnk", "n4", "ml") or is_hex_custom else None
        if allowed is None or not isinstance(credentials, dict) or set(credentials) - allowed:
            raise DecodeFailure("CREDENTIALS_NOT_ALLOWED")
        for name, maximum in (("password", 4096), ("hwid", 128), ("publicKey", 128), ("recipientKey", 16384)):
            value = credentials.get(name)
            if value is not None and (not isinstance(value, str) or not 0 < len(value) <= maximum):
                raise DecodeFailure("INVALID_CREDENTIALS")
            if suffix in ("1ftnl", "1ftnb", "npvs") and value is not None:
                try:
                    if len(value.encode("utf-8")) > maximum:
                        raise DecodeFailure("INVALID_CREDENTIALS")
                except UnicodeError as error:
                    raise DecodeFailure("INVALID_CREDENTIALS") from error
    # Protected formats receive credentials on stdin, never argv/env/logs.
    protected_hc = suffix == "hc"
    protected_tut = suffix == "tut"
    protected_ua = suffix == "ua"
    protected_onef = suffix in ("1ftnl", "1ftnb")
    protected_npvs = suffix == "npvs"
    protected_v2box = suffix == "v2box"
    protected_pulse = suffix == "pulse"
    protected_v2rc = suffix == "v2rc"
    protected_ucs = suffix == "ucs"
    protected_dgm = suffix in ("eyj", "dgm")
    protected_hdt = suffix == "hdt"
    protected_hexray = suffix == "hexray"
    protected_onessh = suffix == "onessh"
    protected_sshtun = suffix == "sshtun"
    protected_rr = suffix == "rr"
    protected_drx = suffix == "drx"
    protected_asl = suffix == "asl"
    protected_gtk = suffix == "gtk"
    protected_st = suffix == "st"
    protected_sa = suffix == "sa"
    protected_rt = suffix in ("rt", "reese")
    from cloud.workers.python.supplied_bridge import FILE_ROUTES
    supplied_file = suffix in FILE_ROUTES
    if suffix == "v2box":
        try:
            v2box_document = json.loads(contents)
            supplied_file = isinstance(v2box_document, dict) and "version" in v2box_document
        except (ValueError, UnicodeError):
            supplied_file = False
    if suffix == "bee":
        # Marker-shaped files go to the supplied BeeVPN reader; everything
        # else stays on the frozen ultra.py route selected above.
        supplied_file = is_beevpn_bee
    if suffix == "eut":
        # New-format blobs go to the supplied EUT reader; everything else
        # stays on the frozen eut.py route selected above.
        supplied_file = is_eut_new
    credential_input = supplied_file or protected_gtk or protected_asl or protected_hc or protected_tut or protected_ua or protected_ucs or protected_onef or protected_npvs or protected_v2box or protected_pulse or protected_st or protected_sa or protected_rt or protected_v2rc or protected_dgm or protected_hdt or protected_hexray or protected_onessh or protected_sshtun or protected_rr or protected_drx or is_hex_custom
    source = engine["source"]
    if suffix == "dark":
        source = str(Path(__file__).with_name("dark_bridge.py"))
    elif protected_hc:
        source = str(Path(__file__).with_name("hc_bridge.py"))
    elif protected_tut or protected_hdt or protected_hexray or protected_onessh or protected_sshtun or protected_rr or protected_drx or (protected_onef and not supplied_file):
        source = str(Path(source).with_name("worker_bridge.py"))
    elif protected_ua:
        source = str(Path(__file__).with_name("ultra_custom_bridge.py"))
    elif protected_npvs:
        source = str(Path(__file__).with_name("npvs_bridge.py"))
    elif protected_v2box and not supplied_file:
        source = str(Path(__file__).with_name("v2box_bridge.py"))
    if supplied_file:
        source = str(Path(__file__).with_name("supplied_bridge.py"))
    runtime = sys.executable if credential_input or engine["runtime"] == "python" else shutil.which(engine["runtime"])
    if not runtime:
        raise DecodeFailure("ENGINE_UNAVAILABLE")
    # Primary attempt plus, for C8 family overrides, one retry with the
    # frozen C0 family engine (see _C8_GENERIC_FALLBACK).
    attempts = [(engine, source, runtime, credential_input, credentials if credential_input else None)]
    if suffix in _C8_GENERIC_FALLBACK:
        canonical = load_file_engines().get(suffix)
        if canonical is not None and canonical["source"] != source:
            fallback_runtime = sys.executable if canonical["runtime"] == "python" else shutil.which(canonical["runtime"])
            if fallback_runtime:
                attempts.append((canonical, canonical["source"], fallback_runtime, False, None))
    if suffix == "rj":
        # Shared .rj: ExoticFast VIP owns the suffix; Exotic Tunnel
        # Plus 1.8 update files use the same generic suffix with a
        # RENZ modo-0 envelope. Retry its reader only on plain
        # decode failure (attempt loop never retries credential,
        # version or protection errors). ExoticFast files that open
        # keep their exact route/result.
        attempts.append(({"source": "decoders/Python/apps/Exotic_Tunnel_Plus/Exotic_Tunnel_Plus_archivos.py",
                          "runtime": "python", "name": "Exotic Tunnel Plus 1.8",
                          "phase": "C8"},
                         str(ROOT / "decoders/Python/apps/Exotic_Tunnel_Plus/Exotic_Tunnel_Plus_archivos.py"),
                         sys.executable, False, None))

    if suffix == "rj":
        # Home Tunnel VPN 1.7 (CAT 172): shared .rj offline update,
        # block-glyph envelope; retry after ExoticFast/Exotic Plus.
        attempts.append(({"source": "decoders/Python/apps/Home_Tunnel_VPN/home_tunnel_vpn.py",
                          "runtime": "python", "name": "Home Tunnel VPN 1.7",
                          "phase": "C8"},
                         str(ROOT / "decoders/Python/apps/Home_Tunnel_VPN/home_tunnel_vpn.py"),
                         sys.executable, False, None))
    if suffix == "h4x":
        # VENOM VPN 1.1 (CAT 174): shared .h4x with VMX VPN PLUS,
        # same H4X envelope, different app keys; retry VENOM reader
        # only on plain decode failure.
        attempts.append(({"source": "decoders/Python/apps/VENOM_VPN/venom_vpn.py",
                          "runtime": "python", "name": "VENOM VPN 1.1",
                          "phase": "C8"},
                         str(ROOT / "decoders/Python/apps/VENOM_VPN/venom_vpn.py"),
                         sys.executable, False, None))
    with tempfile.TemporaryDirectory(prefix="spdecode-c2-") as folder:
        input_file = Path(folder) / ("input." + input_suffix)
        output_file = Path(folder) / "stdout"
        input_file.write_bytes(contents)
        input_file.chmod(0o600)
        raw = b""
        for index, (attempt_engine, attempt_source, attempt_runtime, attempt_cred_in, attempt_creds) in enumerate(attempts):
            engine = attempt_engine
            returncode, raw = _run_decoder_once(
                attempt_source, attempt_runtime, input_file, output_file,
                folder=folder,
                credentials=(attempt_creds if attempt_creds is not None else {}) if attempt_cred_in else None,
                timeout=timeout,
                env=_kays_child_env(folder) if suffix == "kvpn" else None,
            )
            last = index == len(attempts) - 1
            if returncode != 0:
                if attempt_cred_in and returncode == 3:
                    try:
                        code = json.loads(raw.decode("utf-8")).get("workerError")
                    except (UnicodeError, ValueError, AttributeError):
                        code = None
                    if code in ("PASSWORD_REQUIRED", "HWID_REQUIRED", "HWID_PASSWORD_REQUIRED", "AUTH_FAILED",
                                "PRIVATE_KEY_REQUIRED", "RECIPIENT_MISMATCH", "INVALID_CREDENTIALS",
                                "INVALID_INPUT", "UNSUPPORTED_VERSION", "UNSUPPORTED_METHOD",
                                "UNSUPPORTED_VARIANT", "NPVS_PROTECTION_UNSUPPORTED",
                                "NPVS_APPKEY_AUTH_FAILED"):
                        # The NPVS decoder authenticates its signed envelope before
                        # opening app-key. A failed recognized app-key is ambiguous:
                        # unsupported exporter/key variant OR altered signed input,
                        # never proof that an ECDH recipient private key is needed.
                        # Android 1.1.19 already has a localized variant notice.
                        if suffix == "npvs" and code == "NPVS_APPKEY_AUTH_FAILED":
                            raise DecodeFailure("UNSUPPORTED_VARIANT")
                        raise DecodeFailure(code)
                if last:
                    raise DecodeFailure("DECODE_FAILED")
                continue
            if not raw.strip():
                if last:
                    raise DecodeFailure("DECODE_FAILED")
                continue
            break
        else:
            raise DecodeFailure("DECODE_FAILED")
        try:
            raw_text = raw.decode("utf-8")
        except UnicodeDecodeError as error:
            raise DecodeFailure("OUTPUT_INVALID_UTF8") from error
        structured = None
        try:
            structured = json.loads(raw_text)
        except ValueError:
            pass
        hc_unresolved = suffix == "hc" and isinstance(structured, dict) and bool(structured.get("UnresolvedFields"))
        # CAT 163: any file whose document proves sealed fields remain
        # is marked partial (awg/osp/letsvpngo/noypivpn/cld/maya/xtun/
        # mina/mega/sa/st/1ftnl/kvpn before, plus onessh/flex/tcx and
        # every other format when its document proves it).
        structured, raw_text = _normalize_partial_document(structured, raw_text)
        file_unresolved = _honest_partial_document(structured)
        result = {
            "apiVersion": "v1",
            "status": "success",
            "format": suffix,
            "decoder": {
                "engine": engine["runtime"],
                "name": engine["name"],
                "phase": engine["phase"],
                "exporterCertified": False,
            },
            # Keep output including trailing newline; no truncation or masking.
            "rawText": raw_text,
            "structuredJson": structured,
            "isPartial": hc_unresolved or file_unresolved,
            "warnings": ["HC_UNRESOLVED_FIELDS"] if hc_unresolved else (["ENCRYPTED_FIELDS_PENDING"] if file_unresolved else []),
        }
        if compatible_export is not None:
            from exports.job import prepare
            result["compatibleExport"] = prepare(suffix, contents, credentials, compatible_export, result)
        return result


def decode_provider_catalog(provider_id: str, contents: bytes) -> dict:
    """One fixed provider codec, child-isolated; broker performs all network I/O."""
    from cloud.workers.python.supplied_bridge import BY_ID as supplied_providers
    if provider_id not in ("thailand-vpn", "kham-vpn", "opentunnel-ssh", "md-proxy-vpn", "xxpicore-tunnel", "catnet-vpn", "litron-vpn", "litron-pro-vpn", "speigo-vpn-configs", "speigo-vpn-ssh", "genis-vpn", "speicers-turbo-vpn", "http-conexion", "namo-vpn", "fnf-tunnel-bd", "alsaher-vip", "halcon-r-net", "ha-tunnel-plus", "ultra-tunnel", "zig-tunnel", "enaa-tunnel", "alfaisal-tunnel-plus", "izph-vpn-pro", "vip-snipher-pro", "netcol-vpn", "wolf-custom-vpn", "jyfast-vpn-ultra", "tunneldoom-vpn", "mtm-tunnel-lite", "mnr-tunnel-plus", "bd-net-vpn", "aura-net-vpn", "apna-vpn", "any-vpn", "speicers-pro-vpn", "tx-tunnel", "mm-tunnel", "creeb-vpn", "abowaged-vpn", "7net-vpn", "xhypher-tunnel-pro", "ut-loop-pro-vpn", "turbomx-vpn", "superflash-vpn", "rmp-tunnel-pro", "rmp-tunnel-lite", "rjc-tunnel-pro", "proneet-vpn", "onspace-vpn", "mx-tunnel-pro", "megatunnel", "http-internet-infinito", "24clan-green", "hx-tunnel", "mkk-hyper", "my-tunnel-proxy", "robust-tunnel", "royal-tunnel", "trv-tunnel", "4u-tunnel-lite", "ac-tunnel-vpn", "austroplus-vpn", "http-fenixvpn", "http-jireh", "http-socketclay", "http-wakko", "v2ray-tunnel-plus", "eut-vpn", "focus-vpn-cloud", "freedom-vpn", "tunelguard-vpn", "tunneltweak", "ksh-vpn", "dtunnel-mod", "gcp-vpn", "netflux-vpn", "maya-tun-pro", "pm-tunnel-lite", "am-tunnel-lite", "winzap-vpn", "bshield-net", "ways-tunnel", "msy-vpn", "alsaherfree", "pulse-tunnel", "irfan-vpn", "katiba-vpn", "dtunnel-vpn", "conecta-http", "trymos", "stlray-vpn", "thaivpn-connect", "exoticfast-vpn", "asl-tunnel", "sentinel-tunnel", "v2ray-injector", "dgm-tunnel", "custom", "tss-tunnel", "creeb-tunnel", "teamhz-plus", "crissenhz-servers", "gtk-vpn"):
        if provider_id not in supplied_providers:
            raise DecodeFailure("UNSUPPORTED_FORMAT")
    if not isinstance(contents, bytes) or not contents:
        raise DecodeFailure("INVALID_INPUT")
    # MKK source bundle carries four separately encrypted fixed-origin replies
    # encoded in Base64; its envelope may exceed one provider response.
    limit = MAX_MKK_BUNDLE_BYTES if provider_id == "mkk-hyper" else 8 * 1024 * 1024
    if len(contents) > limit:
        raise DecodeFailure("INPUT_TOO_LARGE")
    bridge=Path(__file__).with_name("catalog_vpn_bridge.py")
    with tempfile.TemporaryDirectory(prefix="spdecode-c8-catalog-") as folder:
        child_env=_kays_child_env(folder) if provider_id=="kays-vpn" else _child_env(folder)
        if provider_id=="halcon-r-net":
            # Content key only; request signing material never reaches a decoder.
            key=os.environ.get("SPDECODE_HALCON_CATALOG_PASSWORD", "")
            if not key:
                raise DecodeFailure("REMOTE_NOT_CONFIGURED")
            child_env["SPDECODE_HALCON_CATALOG_PASSWORD"]=key
        source=Path(folder)/"catalog.enc"
        target=Path(folder)/"stdout"
        source.write_bytes(contents)
        source.chmod(0o600)
        try:
            with target.open("wb") as output:
                proc=subprocess.Popen(
                    [sys.executable,str(bridge),provider_id,str(source)],
                    cwd=ROOT,env=child_env,stdin=subprocess.DEVNULL,
                    stdout=output,stderr=subprocess.DEVNULL,close_fds=True,
                    start_new_session=True,preexec_fn=partial(_child_limits,CATALOG_TIMEOUT_SECONDS,
                                                MAX_MKK_OUTPUT_BYTES if provider_id=="mkk-hyper"
                                                else MAX_OUTPUT_BYTES),
                )
                try:
                    rc=proc.wait(timeout=CATALOG_TIMEOUT_SECONDS)
                except subprocess.TimeoutExpired as error:
                    os.killpg(proc.pid,signal.SIGKILL)
                    proc.wait()
                    raise DecodeFailure("ENGINE_TIMEOUT") from error
        except OSError as error:
            raise DecodeFailure("ENGINE_UNAVAILABLE") from error
        if rc!=0:
            if provider_id=="mkk-hyper" and rc==3:
                try:
                    marker=json.loads(target.read_bytes()[:256])
                    if marker.get("workerError")=="OUTPUT_TOO_LARGE":
                        raise DecodeFailure("OUTPUT_TOO_LARGE")
                except (ValueError, UnicodeError, AttributeError):
                    pass
            raise DecodeFailure("DECODE_FAILED")
        output_limit=MAX_MKK_OUTPUT_BYTES if provider_id=="mkk-hyper" else MAX_OUTPUT_BYTES
        with target.open("rb") as result:
            raw=result.read(output_limit+1)
        if len(raw)>output_limit:
            raise DecodeFailure("OUTPUT_TOO_LARGE")
        try:
            raw_text=raw.decode("utf-8")
            structured=json.loads(raw_text)
            if not isinstance(structured,(dict,list)) or not structured:
                raise ValueError("invalid")
        except (ValueError,UnicodeError) as error:
            raise DecodeFailure("OUTPUT_INVALID") from error
        structured, raw_text = _normalize_partial_document(structured, raw_text)
        supplied_partial = provider_id != "mkk-hyper" and _honest_partial_document(
            structured, provider_id, catalog=True)
        return {
            "apiVersion":"v1","status":"success","kind":"vpn_catalog",
            "providerId":provider_id,"rawText":raw_text,
            "structuredJson":structured,
            "isPartial":supplied_partial or (provider_id=="mkk-hyper" and isinstance(structured,dict) and structured.get("complete") is False),
            "warnings":["ENCRYPTED_FIELDS_PENDING"] if supplied_partial else (["PARTIAL_SOURCE_FAILURE"] if provider_id=="mkk-hyper" and isinstance(structured,dict) and structured.get("complete") is False else (_opentunnel_warnings(structured) if provider_id=="opentunnel-ssh" else [])),
            "exporterCertified":False,
        }

def _opentunnel_warnings(structured):
    """Variant B (2026-11-19): the broker merges per-user sshUser/sshPass
    into the catalog BEFORE the worker. The old unconditional warning
    would lie once credentials are present, so it depends on the document
    the worker actually received. isPartial stays False (the gateway
    requires it for opentunnel-ssh); a partial result is signalled with
    the warning plus credentialsMissing per server."""
    current = ["El listado público de OpenTunnel contiene hosts SSH; el usuario y la contraseña se generan por cuenta en la aplicación oficial."]
    if not isinstance(structured, dict):
        return current
    servers = structured.get("servers")
    if not isinstance(servers, list) or not servers:
        return current
    with_creds = [s for s in servers if isinstance(s, dict)
                  and isinstance(s.get("sshUser"), str) and s.get("sshUser")
                  and isinstance(s.get("sshPass"), str) and s.get("sshPass")]
    if len(with_creds) == len(servers):
        return []
    if with_creds:
        return ["Algunos servidores de OpenTunnel no trajeron usuario y contraseña; los demás sí los incluyen."]
    return current


def decode_b64(suffix: str, encoded: str) -> dict:
    """Base64 strictly decoded; no unrelated extension/key fallback."""
    if not isinstance(encoded, str) or len(encoded) > ((MAX_INPUT_BYTES + 2) // 3) * 4:
        raise DecodeFailure("INPUT_TOO_LARGE")
    try:
        payload = base64.b64decode(encoded, validate=True)
    except (ValueError, base64.binascii.Error) as error:
        raise DecodeFailure("INVALID_BASE64") from error
    return decode_file(suffix, payload)


def decode_text(text: str, *, timeout: int = TIMEOUT_SECONDS, credentials: dict | None = None) -> dict:
    """Run the dedicated source-derived text bridge in its own limited process."""
    if not isinstance(text, str) or not text.strip() or len(text) > 250_000:
        raise DecodeFailure("INVALID_INPUT")
    if not isinstance(timeout, int) or timeout < 1 or timeout > TIMEOUT_SECONDS:
        raise DecodeFailure("INVALID_REQUEST")
    if credentials is not None:
        if (not isinstance(credentials, dict) or set(credentials) != {"password"} or
                not (text.strip().lower().startswith(("ua://", "v2box://", "1ftunnel://", "xveontunnel://", "xveon://", "xvn://", "nad://sec2:", "nad://pw2:", "nad://", "v2rc://", "svpn3:", "svpn4:", "dgmtunnel://share/", "vextunnel://", "onessh-lock://", "drx4:", "drx2:", "skyvpn1:", "kvpn1:", "n4://")) or text.strip().startswith(
                    ("1FTnl.", "1FT1.", "1FTlb.", "1FTC:", "1FTNL:", "1ftunnel://1FTnl/", "1ftunnel://1FT1/")) or
                    any(text.strip().lower().startswith(prefix) and
                        len(text.strip()) > len(prefix) for prefix in
                        ("npvt://", "npvt-ssh://", "npvt-vless://", "npvt-vmess://", "npv://"))) or
                not isinstance(credentials["password"], str) or
                not 0 < len(credentials["password"].encode("utf-8")) <= 4096):
            raise DecodeFailure("INVALID_CREDENTIALS")
    bridge = Path(__file__).with_name("text_bridge.py")
    if not bridge.is_file():
        raise DecodeFailure("ENGINE_UNAVAILABLE")
    with tempfile.TemporaryDirectory(prefix="spdecode-c2-text-") as folder:
        input_path = Path(folder) / "input.txt"
        output_path = Path(folder) / "stdout"
        input_path.write_text(text, encoding="utf-8")
        input_path.chmod(0o600)
        with output_path.open("wb") as output:
            try:
                proc = subprocess.Popen(
                    [sys.executable, str(bridge), str(input_path)],
                    cwd=ROOT,
                    env=_kays_child_env(folder) if text.strip().lower().startswith("kvpn1:") else
                    _vtunnel_child_env(folder) if text.strip().lower().startswith(("vt://", "vtunnel://")) else
                    _child_env(folder),
                    stdin=subprocess.PIPE,
                    stdout=output,
                    stderr=subprocess.DEVNULL,
                    close_fds=True,
                    start_new_session=True,
                    preexec_fn=_child_limits,
                )
            except OSError as error:
                raise DecodeFailure("ENGINE_UNAVAILABLE") from error
            try:
                proc.communicate(input=json.dumps(credentials or {}).encode("utf-8"), timeout=timeout)
                returncode = proc.returncode
            except subprocess.TimeoutExpired as error:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
                raise DecodeFailure("ENGINE_TIMEOUT") from error
        with output_path.open("rb") as stream:
            raw = stream.read(MAX_OUTPUT_BYTES + 1)
        if len(raw) > MAX_OUTPUT_BYTES:
            raise DecodeFailure("OUTPUT_TOO_LARGE")
        if returncode == 3:
            try:
                code = json.loads(raw.decode("utf-8")).get("workerError")
            except (UnicodeError, ValueError, AttributeError):
                code = None
            if code in ("PASSWORD_REQUIRED", "AUTH_FAILED", "PRIVATE_KEY_REQUIRED",
                        "RECIPIENT_MISMATCH", "INVALID_CREDENTIALS", "INVALID_INPUT",
                        "UNSUPPORTED_VERSION", "UNSUPPORTED_METHOD", "UNSUPPORTED_VARIANT",
                        "NPVS_PROTECTION_UNSUPPORTED"):
                raise DecodeFailure(code)
        if returncode != 0 or not raw.strip():
            raise DecodeFailure("DECODE_FAILED")
        try:
            raw_text = raw.decode("utf-8")
        except UnicodeDecodeError as error:
            raise DecodeFailure("OUTPUT_INVALID_UTF8") from error
        try:
            structured = json.loads(raw_text)
        except ValueError:
            structured = None
        # Honest-partial reporting for text, same contract as file:
        # a structured document proving sealed fields remain (e.g.
        # Dark Tunnel VLESS split-blob) is delivered marked isPartial
        # instead of failing closed at the gateway. isPartial must
        # always be present: the gateway rejects results without it.
        structured, raw_text = _normalize_partial_document(structured, raw_text)
        text_unresolved = _honest_partial_document(structured)
        return {
            "apiVersion": "v1",
            "status": "success",
            "kind": "text",
            "rawText": raw_text,
            "structuredJson": structured,
            "isPartial": bool(text_unresolved),
            "warnings": ["ENCRYPTED_FIELDS_PENDING"] if text_unresolved else [],
            "exporterCertified": False,
        }


def decode_catalog(contents: bytes, *, timeout: int = CATALOG_TIMEOUT_SECONDS) -> dict:
    """NUR server catalog: authenticated input bytes, no URL fetching."""
    if not isinstance(contents, bytes) or not contents:
        raise DecodeFailure("INVALID_INPUT")
    if len(contents) > MAX_INPUT_BYTES:
        raise DecodeFailure("INPUT_TOO_LARGE")
    if not isinstance(timeout,int) or not 1 <= timeout <= CATALOG_TIMEOUT_SECONDS:
        raise DecodeFailure("INVALID_REQUEST")
    bridge = Path(__file__).with_name("catalog_bridge.py")
    if not bridge.is_file():
        raise DecodeFailure("ENGINE_UNAVAILABLE")
    with tempfile.TemporaryDirectory(prefix="spdecode-c2-catalog-") as folder:
        source = Path(folder) / "catalog.enc"
        output_file = Path(folder) / "stdout"
        source.write_bytes(contents)
        source.chmod(0o600)
        with output_file.open("wb") as output:
            try:
                proc = subprocess.Popen(
                    [sys.executable, str(bridge), str(source)],
                    cwd=ROOT, env=_child_env(folder), stdin=subprocess.DEVNULL,
                    stdout=output, stderr=subprocess.DEVNULL,
                    close_fds=True, start_new_session=True, preexec_fn=partial(_child_limits,CATALOG_TIMEOUT_SECONDS),
                )
            except OSError as error:
                raise DecodeFailure("ENGINE_UNAVAILABLE") from error
            try:
                rc = proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired as error:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
                raise DecodeFailure("ENGINE_TIMEOUT") from error
        if rc != 0:
            raise DecodeFailure("DECODE_FAILED")
        with output_file.open("rb") as stream:
            raw = stream.read(MAX_OUTPUT_BYTES + 1)
        if len(raw) > MAX_OUTPUT_BYTES:
            raise DecodeFailure("OUTPUT_TOO_LARGE")
        try:
            text = raw.decode("utf-8")
            structured = json.loads(text)
        except (ValueError, UnicodeError) as error:
            raise DecodeFailure("OUTPUT_INVALID") from error
        structured, text = _normalize_partial_document(structured, text)
        nur_partial = _honest_partial_document(structured, catalog=True)
        return {
            "apiVersion": "v1", "status": "success", "kind": "nur_catalog",
            "rawText": text, "structuredJson": structured,
            "isPartial": nur_partial,
            "warnings": ["ENCRYPTED_FIELDS_PENDING"] if nur_partial else [],
        }
