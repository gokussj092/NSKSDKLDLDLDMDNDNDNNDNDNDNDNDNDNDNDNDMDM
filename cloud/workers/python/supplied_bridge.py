#!/usr/bin/env python3
"""Offline adapters for the owner's supplied codecs, never their network/CLI APIs.

One child process loads one fixed codec. Original scripts stay unchanged.
"""
from __future__ import annotations
import base64
import binascii
from contextlib import contextmanager
import importlib.util
import inspect
import json
import socket
import sys
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
INVENTORY = ROOT / "cloud/web/content/supplied-integrations.json"
ITEMS = json.loads(INVENTORY.read_text())["apps"]
BY_ID = {item["id"]: item for item in ITEMS}
# Generic .js/.rj files are intentionally not guessed by extension.
FILE_ROUTES = {suffix: item["id"] for item in ITEMS if item["fileModule"]
               for suffix in item["extensions"] if suffix not in {"js", "rj", "hxt", "hexcm", "tgv"}}
TEXT_ROUTES = sorted([(prefix.lower(), item["id"]) for item in ITEMS if item["fileModule"]
                     for prefix in item["textPrefixes"] if not prefix.startswith(("http://", "https://"))],
                    key=lambda pair: -len(pair[0]))


# Content discriminators for suffixes shared by two formats (bytes only,
# never decryption). Adapted from the design in
# ~/workspace/repo-integration/discriminators/ (predicates.py).
# .hs: JK is strict Base64 with a 40-byte Tink header and segment geometry;
# RH is a SabDev:// / shanS:// share link (default: every other .hs form
# the RH reader accepts — plain JSON, sab-blob, bare XXTEA — is RH).
import re as _re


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
    if not _re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", text):
        return None
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4), validate=True)
    except (ValueError, binascii.Error):
        return None


_JK_HEADER_SIZE = 40
_JK_FIRST_CT_SEGMENT = 4096 - _JK_HEADER_SIZE  # 4056
_JK_CT_SEGMENT = 4096


def _hs_segment_fit(body: bytes) -> bool:
    """True iff `body` slices like a Tink Streaming AEAD body: first
    segment <= 4056 bytes, then 4096-byte segments, last segment 17..4096."""
    if len(body) < 17:
        return False
    rest = body[_JK_FIRST_CT_SEGMENT:]
    while len(rest) > _JK_CT_SEGMENT:
        rest = rest[_JK_CT_SEGMENT:]
    return True if not rest else 17 <= len(rest) <= _JK_CT_SEGMENT


def _is_jk_hs(contents: bytes) -> bool:
    """True for a JK VPN .hs: strict Base64 text, length 0 (mod 4),
    raw length >= 56, raw[0] == 40, and Tink segment geometry fits."""
    compact = _compact_text(contents)
    if compact is None:
        return False
    blob = _b64decode_strict(compact)
    if blob is None or len(blob) < _JK_HEADER_SIZE + 16:
        return False
    if blob[0] != _JK_HEADER_SIZE:
        return False
    return _hs_segment_fit(blob[_JK_HEADER_SIZE:])


def _is_rh_hs(contents: bytes) -> bool:
    """True for an RH Tunnel Lite exported .hs: text starting with the
    SabDev:// (server) or shanS:// (network) share-link prefix."""
    try:
        text = contents.decode("utf-8-sig").strip()
    except UnicodeError:
        return False
    return text.startswith(("SabDev://", "shanS://"))


class IntegrationError(ValueError):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def load(item, role="catalogModule"):
    folder = ROOT / "decoders/Python/apps" / item["appDir"]
    path = folder / item[role]
    if not path.is_file() or path.parent != folder or not folder.is_relative_to(ROOT / "decoders/Python/apps"):
        raise IntegrationError("ENGINE_UNAVAILABLE")
    name = "_supplied_" + item["appDir"] + "_" + role
    if name in sys.modules:
        return sys.modules[name]
    sys.path.insert(0, str(folder))  # Owner scripts import their existing siblings.
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    # These supplied standalone scripts have a pure Python RFC-9106 backend.
    # Use the repository's already pinned argon2-cffi for the SAME primitive
    # in the server adapter; keep vendor source files byte-identical. Extra
    # Argon2 secret/AD variants keep their original implementation.
    if hasattr(module, "_argon2id"):
        from argon2.low_level import hash_secret_raw, Type
        original = module._argon2id
        def argon2id(password, salt, time_cost, memory_kib, parallelism, tag_len,
                     secret=b"", ad=b"", version=0x13):
            if secret or ad:
                return original(password, salt, time_cost, memory_kib, parallelism,
                                tag_len, secret, ad, version)
            return hash_secret_raw(password, salt, time_cost, memory_kib, parallelism,
                                   tag_len, Type.ID, version)
        argon2id.__wrapped__ = original
        module._argon2id = argon2id
    return module


def deny_network(*args, **kwargs):
    raise IntegrationError("REMOTE_NETWORK_DENIED")


@contextmanager
def offline():
    # Defense in depth: a misselected vendor run() must never download anything.
    previous=(socket.socket.connect,socket.socket.connect_ex,socket.create_connection,socket.getaddrinfo)
    socket.socket.connect=socket.socket.connect_ex=socket.create_connection=socket.getaddrinfo=deny_network
    try:
        yield
    finally:
        socket.socket.connect,socket.socket.connect_ex,socket.create_connection,socket.getaddrinfo=previous


def document(value):
    if isinstance(value, bytes):
        value = value.decode("utf-8")
    if isinstance(value, str):
        value = json.loads(value)
    if not isinstance(value, (dict, list)) or not value:
        raise IntegrationError("DECODE_FAILED")
    if isinstance(value, dict) and value.get("status") == "error":
        code = value.get("code", "DECODE_FAILED")
        raise IntegrationError(code if code in {"PASSWORD_REQUIRED", "HWID_REQUIRED", "UNSUPPORTED_VERSION"} else "DECODE_FAILED")
    return value


def decode_one(item, raw):
    module = load(item)
    app = item["appDir"]
    if app in {"APNA_Tunnel_Lite", "UDP_Thunder_VPN"}:
        return document(module.decode_json_bytes(raw))
    if app == "IP_Tunnel":
        return document(module.decode_blob_text(raw.decode("utf-8")))
    if app == "CATNET_VPN":
        return document(module.run(raw))
    if app == "Hum_Tunnel_Plus":
        # Hum Tunnel Plus 2.0 (CAT 153): private GitHub catalog body
        # AAK3: (token only via server env, never in git);
        # decode_catalog returns (clean doc, stats) with the generic
        # recursive AAK2:/AAK3: scan; sealed fields stay explicit.
        doc, stats = module.decode_catalog(raw)
        if stats["sealed"] and isinstance(doc, dict):
            doc = dict(doc)
            doc["decryptionStatus"] = {"complete": False,
                                       "sealedFields": stats["sealed"]}
        return document(doc)
    if app == "Free_Acess":
        # CAT 166 same tanda: live secure-main AES-256-GCM envelope
        # (panel origin + online access key only in web env, never
        # in git/bundle); decode_catalog opens it with the synthetic
        # device_key and parses cachedSettingsJson per profile
        # (live 4 groups/14 profiles, 448 fields, 0 sealed). An
        # invalid key already degraded upstream as HTTP 404.
        doc, stats = module.decode_catalog(raw)
        if stats["sealed"] and isinstance(doc, dict):
            doc = dict(doc)
            doc["decryptionStatus"] = {"complete": False,
                                       "sealedFields": stats["sealed"]}
        return document(doc)
    if app == "Solid_Tunnel_VPN":
        # CAT 164: Solid Tunnel VPN v1.0.8.8 live catalog (Version
        # 5.54, 40/900, 20294 leaves, 4862 envelopes, 0 sealed);
        # decode_catalog generic-scans every nested envelope in
        # parallel and reports sealed fields explicitly.
        doc, stats = module.decode_catalog(raw)
        if stats["sealed"] and isinstance(doc, dict):
            doc = dict(doc)
            doc["decryptionStatus"] = {"complete": False,
                                       "sealedFields": stats["sealed"]}
        return document(doc)
    if app in {"RH_Secure_VPN", "RH_Secure_Lite"}:
        # CAT 154: RH SECURE VPN Rk1 (unauthenticated live catalog)
        # and RH SECURE LITE 2.0.1 (private GitHub catalog, token
        # only via server env SPDECODE_RHSECURELITE_GITHUB_TOKEN,
        # never in git); decode_catalog returns (clean doc, stats)
        # with the generic recursive XXTEA scan; sealed explicit.
        # Zynet_VPN has requests [] (Play Integrity) and never
        # reaches this catalog path.
        doc, stats = module.decode_catalog(raw)
        if stats["sealed"] and isinstance(doc, dict):
            doc = dict(doc)
            doc["decryptionStatus"] = {"complete": False,
                                       "sealedFields": stats["sealed"]}
        return document(doc)
    # Catalog entry points of the 2026-11-15 batch: these verified scripts
    # do not expose decode(), so dispatch to each script's real reader.
    # Every branch returns the catalog with all fields decrypted and no
    # download APIs in the result (owner rule 2026-11-15).
    if app == "PPH_GOOD_VPN":
        plain = module.decrypt_envelope(raw)
        if plain is None:
            raise IntegrationError("DECODE_FAILED")
        return document(module.decrypt_catalog_fields(json.loads(plain.decode("utf-8"))))
    if app == "CHN_Tunnel_Lite":
        readable, _fails = module.readable_catalog(module.decrypt_catalog_body(raw.decode("utf-8-sig")))
        return document(readable)
    if app == "ZIVPN":
        return document(module.decode_catalog(raw.decode("utf-8-sig")))
    if app == "FMT_VPN":
        return document(module.clean_catalog(module.decrypt_catalog_blob(raw.decode("utf-8-sig"))))
    if app == "HTTP_Tweak":
        # Public plain JSON (servers + tweaks); decode_catalog keeps
        # every field, generic-scans nested envelopes and reports
        # sealed ones. Tweaks is legitimately {} today, which
        # document() would reject as empty.
        result = module.decode_catalog(raw)
        return result if result else {}
    if app == "RH_Tunnel_Lite":
        return document(module.parse_catalog(raw.decode("utf-8-sig")))
    if app == "JK_VPN":
        return document(module.limpiar_catalogo(module.descifrar_hs_b64(raw)))
    if app == "M_Light":
        # Catalogo baybayin -> Base64 -> AES-CBC; decode_catalog
        # devuelve el dict del catalogo (solo datos, sin APIs).
        # DecodeError no es ValueError: convertirlo al contrato.
        try:
            return document(module.decode_catalog(raw.decode("utf-8-sig")))
        except Exception as exc:
            raise IntegrationError("DECODE_FAILED") from exc
    if app == "DeepTune_VPN":
        # deep3.txt: descarta el byte 3 y descifra el sobre; luego
        # descifra los campos. Reporta los campos sin abrir con
        # decryptionStatus (patron Bee/MM Tunnel).
        # Regla PRECISA (verificada en vivo v3.12, 2026-11-17): solo
        # SlowDNSHost/SlowDNSKey/V2rayUUID cuyo valor tras descifrar
        # sigue siendo un sobre base64 (>=40 caracteres, >=44 bytes
        # decodificados) -> exactamente los 12 parciales reales.
        # La heuristica generica sobre SERVER_FIELDS/NETWORK_FIELDS
        # marca 34 falsos positivos y NO se usa.
        try:
            data = json.loads(module.decrypt_file_text(raw.decode("utf-8-sig")))
        except Exception as exc:
            raise IntegrationError("DECODE_FAILED") from exc
        result = module.decrypt_catalog(data)
        failed = []
        for _i, _srv in enumerate(result.get("Servers") or []):
            for _f in ("SlowDNSHost", "SlowDNSKey", "V2rayUUID"):
                _v = _srv.get(_f)
                if isinstance(_v, str) and len(_v) >= 40:
                    try:
                        _raw = base64.b64decode(_v.strip())
                    except Exception:
                        continue
                    if len(_raw) >= 44 and module.decrypt_field(_v) == _v:
                        failed.append("Servers[%d].%s" % (_i, _f))
        for _j, _net in enumerate(result.get("Networks") or []):
            for _f in ("SlowDNSHost", "SlowDNSKey", "V2rayUUID"):
                _v = _net.get(_f)
                if isinstance(_v, str) and len(_v) >= 40:
                    try:
                        _raw = base64.b64decode(_v.strip())
                    except Exception:
                        continue
                    if len(_raw) >= 44 and module.decrypt_field(_v) == _v:
                        failed.append("Networks[%d].%s" % (_j, _f))
        if failed:
            result["decryptionStatus"] = {"complete": False,
                                          "unresolvedFields": len(failed),
                                          "locations": failed}
        return document(result)
    if app == "AR_PRO_VPN":
        # AR PRO VPN 2.0 (2026-11-25): arpro.py exposes decode_catalog()
        # (returns (doc, stats)) instead of decode(); the v1 reader
        # AR_PRO_VPN.py stays in the tree for the frozen C0 engine.
        # stats["unresolved"] is a heuristic (it counts long plaintext
        # too), so it is NOT attached as decryptionStatus.
        doc, _stats = module.decode_catalog(raw)
        return document(doc)
    if app == "HANA_PRO_VPN":
        # HANA PRO VPN 5.0 (CAT 113): hana_pro.py decode_catalog()
        # returns (doc, stats) like AR PRO; catalog_output() drops the
        # download APIs (DefUpdateURL/updater/cardLink) and ad IDs, so
        # the result JSON carries only decrypted catalog data.
        doc, _stats = module.decode_catalog(raw)
        return document(module.catalog_output(doc))
    if app == "MavenX_Shield":
        # CAT 167: live KDE invent snippet body is Base64
        # AES-256-CBC (outer) with per-server AES-256-CBC fields;
        # decode_catalog opens both layers (live Version 1.0.99,
        # 124 servers, 1181 leaves, 0 sealed). A field that does
        # not open stays explicit via decryptionStatus (partial).
        doc, stats = module.decode_catalog(raw)
        if stats["sealed"] and isinstance(doc, dict):
            doc = dict(doc)
            doc["decryptionStatus"] = {"complete": False,
                                       "sealedFields": stats["sealed"]}
        return document(doc)
    if app == "Singapore_Plus_VPN":
        # Singapore Plus VPN 65.8 (CAT 169): broker bundle with the
        # 18 free granted configs opened in Node; 304 premium stay
        # metadata-only, sealed explicit in decryptionStatus.
        doc, stats = module.decode_catalog(raw)
        return document(doc)
    if app in {"FastCrypt_VPN", "Bolt_Shield", "Nitro_VPN", "Home_Tunnel_VPN", "VENOM_VPN", "VMX_VPN_PLUS", "Chido_Tunnel", "NetSpark_Smoker"}:
        # CAT 169 complete live catalogs: decode_catalog returns
        # (doc, stats); sealed fields stay explicit (0 live today).
        doc, stats = module.decode_catalog(raw)
        if stats.get("sealed") and isinstance(doc, dict) and \
                "decryptionStatus" not in doc:
            doc = dict(doc)
            doc["decryptionStatus"] = {"complete": False,
                                       "sealedFields": stats["sealed"]}
        return document(doc)
    if app in {"Litron_VPN", "Shield_VPN"}:
        # CAT 169 LTZ3: decode() takes raw bytes (LTZ3 envelope or
        # legacy carrier); generic utf-8 str would break the check.
        return document(module.decode(raw))
    if app == "TechPlug_VPN":
        # TECHPLUG VPN 1.0.3 (CAT 167 same tanda): broker bundle
        # {account,profiles,connects} from the activation flow;
        # decode_catalog validates and returns it complete, 0 sealed.
        doc, _stats = module.decode_catalog(raw)
        return document(doc)
    if app == "Omega_Tunnel":
        # Omega Tunnel 1.0 (CAT 167): omega_tunnel.py decode_catalog()
        # returns (doc, stats); catalog_output() drops the download
        # APIs (DefUpdateURL/updater/cardLink) and ad IDs, so the
        # result JSON carries only decrypted catalog data (live v2.1.1,
        # 3 servers/16 tweaks, 0 sealed).
        doc, _stats = module.decode_catalog(raw)
        return document(module.catalog_output(doc))
    if app == "Looktow_VPN":
        # Looktow VPN 1.0.9 (CAT 114): broker POSTs the app params to
        # update.php; decode_catalog() opens the AES-256-CBC config
        # envelope offline and catalog_output() drops the App update
        # link / any download APIs, so the result JSON carries only
        # decrypted catalog data (11 servers, 17 networks, 0 sealed).
        try:
            return document(module.catalog_output(module.decode_catalog(raw)))
        except Exception as exc:
            raise IntegrationError("DECODE_FAILED") from exc
    if app == "Lagos_VPN":
        # LAGOS VPN 4.0 (CAT 167 same tanda): decode_catalog()
        # returns (doc, stats); catalog_output() drops DefUpdateURL/
        # updater/cardLink and ad IDs (live v2.2.2, 3 servers/17
        # tweaks, 248 fields, 0 sealed).
        doc, stats = module.decode_catalog(raw)
        doc = module.catalog_output(doc)
        if stats["sealed"] and isinstance(doc, dict):
            doc = dict(doc)
            doc["decryptionStatus"] = {"complete": False,
                                       "sealedFields": stats["sealed"]}
        return document(doc)
    if app == "Click_Tunnel":
        # decode() devuelve el documento CON DefUpdateURL/updater;
        # solo main() las quita. Sin esta rama el resultado llevaria
        # las APIs de descarga (regla del catalogo, 2026-11-15).
        result = module.decode(raw.decode("utf-8-sig"))
        if isinstance(result, dict):
            result.pop("DefUpdateURL", None)
            result.pop("updater", None)
        return document(result)
    if app == "MinaProNet":
        # Public-servers catalog: plain JSON list (v2ray-verified.json).
        # decode_public_servers() returns entries/online/countries/
        # protocols/servers with no download URL (owner rule 2026-11-15).
        # MinaConfig stays unwired: the vendor updater is 404 and the
        # site answers update_required.
        return document(module.decode_public_servers(raw))
    if app == "CONTINENT_VPN":
        # Live catalog: the broker downloads the pinned freeNNN.json file;
        # decrypt the obfuscated .cont text (offline, AES-CBC).
        return document(module.decrypt_catalog_text(raw.decode("utf-8-sig")))
    if app == "ACE_Injector":
        # Live catalog arrives in clear text (Supabase rows); return the
        # rows as the catalog document (no download APIs in the result).
        return document(json.loads(raw.decode("utf-8-sig")))
    if app == "S_Tunnel":
        # MSY VPN Tunnel 11.4.7: binary AES-128-GCM catalog body;
        # decode() takes bytes (generic utf-8 path cannot). Raw keys
        # preserved, decryptionStatus from the generic scan.
        return document(module.decode(raw))
    if app == "Zam_VIP_NET":
        # CAT 164 revalidation (same 42.0/code 42): decode_catalog
        # returns (doc, stats) with exact sealed candidates and a
        # generic second scan; sealed fields stay explicit instead
        # of silently becoming nulls (live 2026-12-20: 0 sealed).
        doc, stats = module.decode_catalog(raw.decode("utf-8-sig"))
        if stats["sealed"] and isinstance(doc, dict):
            doc = dict(doc)
            doc["decryptionStatus"] = {"complete": False,
                                       "sealedFields": stats["sealed"],
                                       "locations": stats["sealedLocations"]}
        return document(doc)
    result = module.decode(raw.decode("utf-8-sig"))
    if app == "MM_Tunnel":
        result,stats=module.decode_fields(result,workers=2,strict=False)
        if stats["failed"]:
            result["decryptionStatus"]={"complete":False,"unresolvedFields":stats["failed"],
                                       "locations":stats["failed_fields"]}
    elif app in {"Marvs_V2Ray", "Bee_VPN", "VLX_Tunnel_VPN", "MehafVPN",
                 "Velmora_VPN", "Marvs_SSH", "REG_Tunnel_VPN", "JetRoi",
                 "FlyNet_VPN", "Shield_Tunnel",
                 "RY_Tunnel_Lite", "Fix_Tunnel_VPN",
                 "SNY_Tunnel", "PTI_Proxy_VPN", "MT_V2ray_PRO", "StrongHold_VPN_Dark", "Hassi_Tunnel_VPN", "Bottle_Tunnel_VIP", "TSM_King_PRO"}:
        # The catalog envelope opens with decode(); the protected field
        # envelopes need decode_fields (same pattern as MM_Tunnel, but
        # workers=4: 1,496 / 328 (Bee v1.11.27.1, Argon2id m=1024) / 4,518 / 2,003 envelopes; workers=2
        # measured 85 s / 129 s / 154 s end-to-end on a 1.5-CPU sandbox,
        # over the 120 s catalog budget — the 6-vCore worker has room
        # for 4. Marvs_SSH fields measured 46.7 s at workers=4 on the
        # same sandbox, 2026-12-17. REG_Tunnel_VPN/JetRoi: only 175/130
        # field envelopes at Argon2id memory=1024 KiB, seconds at
        # workers=4; REG Networks[0] keeps 3 unresolved fields, reported
        # through decryptionStatus below instead of hiding them). Shield_Tunnel
        # build 82: 1,829 envelopes at m=1024, 2 sealed reported the same way;
        # its decode() no longer opens fields internally (Bee-style split).
        result,stats=module.decode_fields(result,workers=4,strict=False)
        if stats["failed"]:
            result["decryptionStatus"]={"complete":False,"unresolvedFields":stats["failed"],
                                       "locations":stats["failed_fields"]}
    elif app == "PUKANG_VPN":
        result = module.decode_fields(result)
    elif app == "PNT_VPN":
        result = module.decrypt_fields(result)
    elif app == "MO_VPN":
        result = module.decrypt_fields(result)
    elif app == "RoVPN":
        result = module.decoded(result)
    return document(result)


def catalog(provider, payload):
    item = BY_ID[provider]
    if item.get("staticCatalog"):
        # Static supplied (CAT 164 Stark): the broker sends only the
        # fixed marker; the catalog is the extracted copy bundled with
        # the decoder. No network, no refresh: manual copy updates only.
        marker = json.loads(payload)
        if marker != {"kind": "spdecode-supplied-static-v1",
                      "providerId": provider}:
            raise IntegrationError("INVALID_INPUT")
        result = load(item).decode_catalog()
        # CAT 169 VPN 1.1.31 static decoder returns the doc directly;
        # older static decoders return the doc too (document() checks).
        return document(result[0] if isinstance(result, tuple) else result)
    if not item["requests"]:
        # FILE_ONLY / text-only supplied entries (e.g. sn-vpn,
        # vex-tunnel) have no catalog to decode: fail with the
        # contract error instead of AttributeError on module.decode.
        raise IntegrationError("UNSUPPORTED_FORMAT")
    if item["appDir"] == "Sibo_VPN":
        # SiboVPN 2.0.7 (CAT 158): the broker performs the proof-signed
        # GET (dynamic x-sibo-* headers, exact HTTP literal) and packs
        # {deviceId, nonce, body}; the ENV2 envelope only opens with
        # that request context. No network in this offline worker.
        bundle = json.loads(payload)
        if (set(bundle) != {"kind", "deviceId", "nonce", "body"} or
                bundle["kind"] != "spdecode-sibo-catalog-v1" or
                not isinstance(bundle["deviceId"], str) or not bundle["deviceId"] or
                not isinstance(bundle["nonce"], str) or not bundle["nonce"]):
            raise IntegrationError("INVALID_INPUT")
        module = load(item)
        doc, stats = module.decode_catalog(
            base64.b64decode(bundle["body"], validate=True),
            bundle["deviceId"], bundle["nonce"])
        if stats["sealed"] and isinstance(doc, dict):
            doc = dict(doc)
            doc["decryptionStatus"] = {"complete": False,
                                       "sealedFields": stats["sealed"]}
        return document(doc)
    if item["appDir"] == "Kays_VPN":
        # Kays VPN 0.1.67 (CAT 161): broker packs catalog + decrypted
        # plug/server payloads + fresh boot keys; requestable entries
        # stay payloadMissing and sealed counts drive the partial mark.
        module = load(item)
        doc, stats = module.decode_catalog(payload)
        if stats["sealed"] and isinstance(doc, dict):
            doc = dict(doc)
            doc["decryptionStatus"] = {"complete": False,
                                       "sealed": stats["sealed"]}
        return document(doc)
    if item["appDir"] == "Cloud_Custom":
        # CAT 146: broker expands the two GitHub directory
        # listings (custom-codes1/public + /servers) and returns one
        # bundle {public:[{name,content}],servers:[...]}; the codec
        # opens every TCC blob, sealed fields in decryptionStatus.
        module = load(item)
        return document(module.decode_catalog(payload))
    # Multi-source catalogs preserve every source; never silently return one.
    if len(item["requests"]) > 1:
        bundle = json.loads(payload)
        expected = {r["name"] for r in item["requests"]}
        if (set(bundle) != {"kind", "providerId", "sources"} or
                bundle["kind"] != "spdecode-supplied-catalog-v1" or bundle["providerId"] != provider or
                not isinstance(bundle["sources"], dict) or set(bundle["sources"]) != expected):
            raise IntegrationError("INVALID_INPUT")
        sources = {k: base64.b64decode(v, validate=True) for k, v in bundle["sources"].items()}
        if item["appDir"] == "SLOW_DNS":
            module = load(item)
            index = module.decode_updater(sources["updater"])
            password = module.k_decrypt(index["ServerPassWD"], module.STAGE1_PASSWORD)
            url = module.k_decrypt(index["ServerLink"], password)
            if url != item["requests"][1]["url"]:
                raise IntegrationError("REMOTE_RESPONSE_INVALID")
            return document(module.decode_catalog_body(sources["servers"], password))
        if item["appDir"] == "PNT_VPN":
            index = json.loads(sources["updater"])
            if index.get("fileUrl") != item["requests"][1]["url"]:
                raise IntegrationError("REMOTE_RESPONSE_INVALID")
            return decode_one(item, sources["servers"])
        if item["appDir"] == "MO_VPN":
            # Replica del precedente PNT_VPN: validar que el indice
            # apunta al fileUrl fijo; si el vendor cambia la URL, falla
            # cerrado con REMOTE_RESPONSE_INVALID en vez de descargar
            # un destino no validado. El pop("tokenKey") es obligatorio:
            # MO_VPN.decode() no elimina el token de GitHub incrustado
            # (solo lo eliminan el CLI main() y el script de archivos);
            # sin este pop, el token llegaria al JSON de resultado.
            index = json.loads(sources["updater"])
            if index.get("fileUrl") != item["requests"][1]["url"]:
                raise IntegrationError("REMOTE_RESPONSE_INVALID")
            result = decode_one(item, sources["servers"])
            if isinstance(result, dict):
                result.pop("tokenKey", None)
            return document(result)
        if item["appDir"] == "EDOZ_Tunnel_Pro":
            # CAT 126 (audit 2026-12-17): the live VIP source does not
            # decrypt with the catalog passphrase (documented
            # VIP_DECRYPT_FAILED in the decoder) and the generic
            # multi-source path let that one source kill the whole
            # catalog (catalog-worker-failure DECODE_FAILED in prod
            # logs). Servers decode complete; VIP stays explicit as a
            # failed source, never invented and never silently dropped.
            catalogs = {"servers": decode_one(item, sources["servers"])}
            try:
                catalogs["vip"] = decode_one(item, sources["vip"])
                complete = True
            except Exception:
                catalogs["vip"] = {"status": "VIP_DECRYPT_FAILED"}
                complete = False
            return {"provider": provider, "complete": complete,
                    "catalogs": catalogs}
        catalogs = {name: decode_one(item, data) for name, data in sources.items()}
        complete = not any(isinstance(c, dict) and
                           c.get("decryptionStatus", {}).get("complete") is False
                           for c in catalogs.values())
        return {"provider": provider, "complete": complete,
                "catalogs": catalogs}
    return decode_one(item, payload)


def _parse_v2ray_link(text):
    """Parse a standard v2ray link (vless/vmess/trojan/ss/hy2) into a dict.

    Same field shape as the v2rayNG parser in Tx_Tunnel/txtunnel.py
    (uuid/user, address, port, params, name); kept local so MehafVPN
    never imports another app's module.
    """
    try:
        parsed = urllib.parse.urlparse(text)
        scheme = parsed.scheme.lower()
        if scheme == "vmess":
            padded = parsed.netloc + "=" * (-len(parsed.netloc) % 4)
            doc = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
            if not isinstance(doc, dict):
                raise ValueError("vmess payload is not an object")
            return doc
        if scheme not in ("vless", "trojan", "ss", "hy2"):
            raise ValueError("unsupported v2ray scheme")
        query = dict(urllib.parse.parse_qsl(parsed.query))
        return {
            "protocol": scheme + "://",
            "uuid": urllib.parse.unquote(parsed.username or ""),
            "address": parsed.hostname or "",
            "port": parsed.port,
            "params": query,
            "name": urllib.parse.unquote(parsed.fragment or ""),
        }
    except (ValueError, TypeError, UnicodeError) as exc:
        raise IntegrationError("DECODE_FAILED") from exc


def file_decode(provider, raw, credentials=None):
    item = BY_ID[provider]
    module = load(item, "fileModule")
    app = item["appDir"]
    if app == "LinkLayer":
        # LinkLayer VPN 3.12.3 (CAT 164 same tanda): .lnk VER6 plain
        # plus the PROTECTED user-password layer (AES-256-CFB128,
        # key SHA256(password)); credentialFields ["password"] like
        # SSH Tunnel .sshtun. Without the password the whole config
        # stays sealed: PASSWORD_REQUIRED so the UI asks, never a
        # fake empty partial; a wrong password is AUTH_FAILED.
        password = (credentials or {}).get("password")
        try:
            return document(module.decode(raw, password=password))
        except module.PasswordRequiredError as exc:
            raise IntegrationError(
                "AUTH_FAILED" if password else "PASSWORD_REQUIRED") from exc
        except Exception as exc:
            raise IntegrationError("DECODE_FAILED") from exc
    if app == "24clan_VPN_Lite":
        # .green profile (CAT 164 revalidation of 7.5/71): same
        # modified-XXTEA format as 24clan VPN Green; suffix green was
        # already registered, Lite now routes through supplied too.
        try:
            return document(module.decode_profile(raw))
        except Exception as exc:
            raise IntegrationError("DECODE_FAILED") from exc
    if app == "SSH_T_PROJECT":
        # CAT 164: shared VTunnel vt://vtunnel:// text route (also ZR
        # CONECTA VPN, whose key is tried second); decode_text returns
        # the stripped document dict.
        try:
            return document(module.decode_text(raw.decode("utf-8-sig")))
        except Exception as exc:
            raise IntegrationError("DECODE_FAILED") from exc
    if app == "Zam_VIP_NET":
        # .zvn file / zamvipnet:// text (CAT 164): exact sealed stats.
        doc, stats = module.decode_text_with_stats(raw.decode("utf-8-sig"))
        if stats["sealed"] and isinstance(doc, dict):
            doc = dict(doc)
            doc["decryptionStatus"] = {"complete": False,
                                       "sealedFields": stats["sealed"],
                                       "locations": stats["sealedLocations"]}
        return document(doc)
    if app in {"Binke_Volt", "OSP_Tunnel"}:
        return document(module.decode_text(raw.decode("utf-8-sig")))
    if app == "Hum_Tunnel_Plus":
        # Exported .json (AAK3:) has no registrable suffix, so this
        # branch serves the clipboard text route AAK3:/AAK2: (and any
        # future carrier); decode_text returns (clean doc, stats).
        doc, stats = module.decode_text(raw.decode("utf-8-sig"))
        if stats["sealed"] and isinstance(doc, dict):
            doc = dict(doc)
            doc["decryptionStatus"] = {"complete": False,
                                       "sealedFields": stats["sealed"]}
        return document(doc)
    if app == "Zynet_VPN":
        # .zynet file = zynet-server://v1|v2 text; text routes
        # zynet-server:// + zynet-payload:// (CAT 154). The file
        # module only exposes run(); decode via the catalog module
        # sibling for the (doc, stats) contract.
        from decoders.Python.apps.Zynet_VPN.Zynet_VPN import decode_blob_bytes
        doc, stats = decode_blob_bytes(raw)
        if stats["sealed"] and isinstance(doc, dict):
            doc = dict(doc)
            doc["decryptionStatus"] = {"complete": False,
                                       "sealedFields": stats["sealed"]}
        return document(doc)
    if app == "Solid_Tunnel_VPN":
        # CAT 164 file: .solid profile shared with NUR TUNNEL VPN
        # (same envelope/schema); decode_file generic-scans nested
        # envelopes and reports sealed fields explicitly.
        doc, stats = module.decode_file(raw)
        if stats["sealed"] and isinstance(doc, dict):
            doc = dict(doc)
            doc["decryptionStatus"] = {"complete": False,
                                       "sealedFields": stats["sealed"]}
        return document(doc)
    if app in {"RH_Secure_VPN", "RH_Secure_Lite"}:
        # CAT 154 file/text: RH .rj/.js offline document (generic
        # suffixes, not guessed by extension) and RH Secure Lite
        # .hs/SabDev/shanS family forms (shared routes stay with
        # RH Tunnel Lite); decode_text returns (clean doc, stats).
        doc, stats = module.decode_text(raw.decode("utf-8-sig"))
        if stats["sealed"] and isinstance(doc, dict):
            doc = dict(doc)
            doc["decryptionStatus"] = {"complete": False,
                                       "sealedFields": stats["sealed"]}
        return document(doc)
    if app == "LuLu_V2Ray_VPN":
        # LU LU V2RAY VPN 1.0.12 (CAT 158): .luluv2ray RBV2UX1:/RBV2UX1P:
        # (password via credentials stdin) and luluv2raytweak:// text;
        # decode() returns the data-only dict, sealed fields explicit
        # in decryptionStatus. Catalog route uses the generic decode().
        try:
            return document(module.decode(
                raw, password=(credentials or {}).get("password")))
        except Exception as exc:
            code = getattr(exc, "code", None)
            raise IntegrationError(
                code if code in {"PASSWORD_REQUIRED", "AUTH_FAILED"}
                else "DECODE_FAILED") from exc
    if app == "Sibo_VPN":
        # SiboVPN 2.0.7 (CAT 158): .sv file and SIBOVPN_SV3/SV2/SV1::
        # clipboard text via decode() -> (doc, stats). The cloud link
        # sibovpn://cloud/SVCLD-<32hex> is a SINGLE-redeem online
        # reference: this offline worker never redeems/burns it
        # (v2rcloud precedent); it reports the reference honestly.
        text = raw.decode("utf-8-sig").strip()
        if text.lower().startswith("sibovpn://cloud/"):
            ref = text[len("sibovpn://cloud/"):]
            if not _re.fullmatch(r"SVCLD-[0-9a-fA-F]{32}", ref):
                raise IntegrationError("DECODE_FAILED")
            return document({
                "cloudReference": ref,
                "profileDownloaded": False,
                "decryptionStatus": {
                    "complete": False,
                    "reason": "single-redeem cloud link not redeemed "
                              "by the offline worker",
                },
            })
        doc, stats = module.decode(raw)
        if stats["sealed"] and isinstance(doc, dict):
            doc = dict(doc)
            doc["decryptionStatus"] = {"complete": False,
                                       "sealedFields": stats["sealed"]}
        return document(doc)
    if app == "Kays_VPN":
        # Kays VPN 0.1.67 (CAT 161): .kvpn v2/v1/KVP3 file and kvpn1:
        # sealed text via decode() -> (doc, stats); locked/unknown-epoch
        # files are explicit partials, KVP3 password via credentials.
        try:
            doc, stats = module.decode(
                raw, password=(credentials or {}).get("password"))
        except Exception as exc:
            code = getattr(exc, "code", None)
            raise IntegrationError(
                code if code in {"PASSWORD_REQUIRED", "AUTH_FAILED",
                                 "UNSUPPORTED_VERSION"}
                else "DECODE_FAILED") from exc
        if stats["sealed"] and isinstance(doc, dict):
            doc = dict(doc)
            status = dict(doc.get("decryptionStatus") or {})
            status.update({"complete": False, "sealed": stats["sealed"]})
            doc["decryptionStatus"] = status
        return document(doc)
    if app == "OneFTunnel":
        if raw.startswith((b"1FTnl.",b"1FT1.",b"1ftunnel://1FTnl/",b"1ftunnel://1FT1/")):
            from decoders.Python.apps.OneFTunnel.file_decoder import run
            return document(run(raw,password=(credentials or {}).get("password")))
        return document(module.run(raw, password=(credentials or {}).get("password")))
    if app == "MM_Tunnel":
        # Existing .mmt imports already decrypt their nested fields. The
        # supplied standalone file reader opens only the outer envelope;
        # retain the complete compatible file codec and its historical route.
        from decoders.Python.apps.MM_Tunnel.file_decoder import run
        return document(run(raw))
    if app == "V2Box":
        text = raw.decode("utf-8-sig").strip()
        if text.lower().startswith("v2box://"):
            text = text[len("v2box://"):]
            if text.startswith("locked="):
                text = text[len("locked="):]
            if not text.startswith("{"):
                text = base64.b64decode(text + "=" * (-len(text) % 4), validate=True).decode("utf-8")
            raw = text.encode("utf-8")
        envelope = json.loads(raw)
        if "version" not in envelope:
            from cloud.workers.python.v2box_bridge import process
            code, result = process(raw, credentials or {})
            if code != "OK":
                raise IntegrationError(code)
            return document(result)
        return document(module.decode_file(raw, password=(credentials or {}).get("password")))
    # File entry points of the 2026-11-15 batch: these verified scripts do
    # not expose decode(), so dispatch to each script's real reader.
    if app == "RH_Tunnel_Lite":
        # .hs export is the SabDev:// / shanS:// share link (or plain JSON /
        # sab-blob); decode_text returns (kind, obj).
        _kind, obj = module.decode_text(raw.decode("utf-8-sig"))
        return document(obj)
    if app == "JK_VPN":
        # .hs is a Base64 Tink Streaming AEAD byte string; the catalog
        # module (imported by the file script) decrypts and cleans it.
        return document(module.limpiar_catalogo(module.descifrar_hs_b64(raw)))
    if app == "WyrVPN":
        # No decode(): open_binary covers raw WVE1, raw v01 and wyrvpn:// text.
        try:
            profiles, _variant = module.open_binary(raw, password=(credentials or {}).get("password"))
        except ValueError as exc:
            code = getattr(exc, "code", None)
            if code in {"PASSWORD_REQUIRED", "HWID_REQUIRED", "HWID_PASSWORD_REQUIRED",
                        "WRONG_PASSWORD", "AUTH_FAILED"}:
                raise IntegrationError(code)
            # Plain decode failure: the historic C0 wyrvpn reader owns the
            # old-key v01 envelopes (same _C8_GENERIC_FALLBACK semantics as
            # .wyr files; this also keeps old wyrvpn:// text links working).
            from decoders.Python import wyrvpn as _legacy_wyrvpn
            legacy = _legacy_wyrvpn.run(raw)
            if legacy is None:
                raise IntegrationError("DECODE_FAILED")
            return document(legacy)
        return document(profiles)
    if app == "TCx_Tunnel":
        # No decode(): decrypt_text opens tcxtunnelplus:// text or a bare cipher.
        try:
            return document(module.decrypt_text(raw.decode("utf-8-sig")))
        except ValueError:
            # Plain failure: the historic RENZ reader owns the old-key
            # tcxtunnelplus:// envelopes (same fallback semantics as .tcx files).
            from decoders.Python import renz as _legacy_renz
            legacy = _legacy_renz.decode_text(raw.decode("utf-8-sig"))
            if legacy is None:
                raise IntegrationError("DECODE_FAILED")
            return document(legacy)
    if app == "CHN_Tunnel_Lite":
        # No decode(): a chntunnellite:// link opens with open_link, which
        # returns (network, state, detail). PIN-protected networks report
        # PASSWORD_REQUIRED; the engine/text password gates do not forward a
        # PIN for this prefix yet (pending decision, see report).
        network, state, _detail = module.open_link(
            raw.decode("utf-8-sig").strip(), pin=(credentials or {}).get("password"))
        if state == "OK":
            return document(network)
        if state == "PIN_REQUIRED":
            raise IntegrationError("PASSWORD_REQUIRED")
        raise IntegrationError("DECODE_FAILED")
    if app == "EUT_VPN":
        # No decode(): import_text returns (kind, obj); obj is None when the
        # blob does not open with the new key. Historic blobs never reach
        # this branch: engine.py routes them to the frozen C0 reader.
        _kind, obj = module.import_text(raw.decode("utf-8-sig"))
        if obj is None:
            raise IntegrationError("DECODE_FAILED")
        return document(obj)
    if app == "M_Light":
        # Bytes de un .pausa, o un enlace pausa:// pasado como texto
        # (text_decode llega aqui). decrypt_link es case-sensitive
        # con el prefijo; TEXT_ROUTES ya hizo match insensible.
        text = raw.decode("utf-8-sig").strip()
        if text.lower().startswith(("pausa://", "pausa:")):
            try:
                return document(module.decrypt_link(text))
            except Exception as exc:
                raise IntegrationError("DECODE_FAILED") from exc
        try:
            return document(module.decrypt_file_text(text))
        except Exception as exc:
            raise IntegrationError("DECODE_FAILED") from exc
    if app == "DeepTune_VPN":
        # Sin sufijo propio: configfile.json / deep3.txt / JSON plano.
        try:
            return document(module.decrypt_catalog(
                module.decode_file(raw.decode("utf-8-sig"))))
        except ValueError as exc:
            raise IntegrationError("DECODE_FAILED") from exc
    if app == "AR_PRO_VPN":
        # .ar 2.0: Base64(IV + AES-256-CBC("AR PRO VPN"+JSON, key32)).
        # decode_ar accepts str or bytes and raises DecodeError on v1
        # files; the engine's _C8_GENERIC_FALLBACK then retries the
        # frozen C0 AR_PRO_VPN_archivos.py engine for those.
        return document(module.decode_ar(raw))
    if app == "HANA_PRO_VPN":
        # .hana files: Base64(IV + AES-256-CBC mode 1 of
        # "HANA PRO VPN" + profile JSON); decode_hana also decrypts
        # inner mode-0 fields (Payload in the real sample) and
        # de-obfuscates NOOB_ UUIDs. Verified against a real exported
        # .hana (35 fields, 0 sealed).
        return document(module.decode_hana(raw))
    if app == "TechPlug_VPN":
        # .tpp carrier: broker bundle from the techplug:// cloud
        # activation flow (no vendor file export exists).
        try:
            doc, _stats = module.decode_bundle(raw)
            return document(doc)
        except Exception as exc:
            raise IntegrationError("DECODE_FAILED") from exc
    if app == "Lagos_VPN":
        # .sup file / sup:// cloud object (CAT 167 same tanda):
        # Base64(nonce + AES-256-GCM of "LAGOS VPN" + profile JSON).
        # Synthetic exact; a real exported sample is still missing.
        # Shared suffix with Click Tunnel: plain failure retries
        # Click in main().
        try:
            return document(module.decode_file(raw))
        except Exception as exc:
            raise IntegrationError("DECODE_FAILED") from exc
    if app == "Omega_Tunnel":
        # .opdr (manifest intent) / .arewrssdfsd (actual export suffix
        # of this build, also the seres:// cloud object): Base64(nonce
        # + AES-256-GCM of "Omega Tunnel" + profile JSON); decode_omega
        # also opens the inner GCM fields. Synthetic exact; a real
        # exported sample is still missing. Shared suffix with Good
        # Tunnel VPN: plain failure retries Good in main().
        try:
            return document(module.decode_omega(raw))
        except Exception as exc:
            raise IntegrationError("DECODE_FAILED") from exc
    if app == "Good_Tunnel_VPN":
        # .arewrssdfsd (export) / .opdr (import intent), shared with
        # Omega Tunnel: Base64(nonce + AES-256-GCM of "Good Tunnel VPN"
        # + profile JSON) with inner GCM fields and a real password
        # gate (isPassON/MyPass inside the envelope). Synthetic exact;
        # a real exported sample is still missing.
        password=(credentials or {}).get("password") or None
        try:
            return document(module.decode(raw, password=password))
        except Exception as exc:
            code=getattr(exc,"code",None)
            if code in ("PASSWORD_REQUIRED","AUTH_FAILED"):
                raise IntegrationError(code) from exc
            raise IntegrationError("DECODE_FAILED") from exc
    if app == "Vex_Tunnel":
        # Vex Tunnel 0.0.24 (CAT 114): vextunnel:// text (variants
        # 2/3 fixed secret, 4 share password) and the .vextunnel
        # carrier (saved code, cloud wrapper {ok,data} from the c35
        # broker, or bare profile). Variant 3 verified against real
        # codes; it is not device-bound. No live catalog (Play
        # Integrity), so this branch is text/file only.
        password = (credentials or {}).get("password")
        try:
            return document(module.decode_profile_bytes(raw, password))
        except module.PasswordRequired as exc:
            raise IntegrationError("PASSWORD_REQUIRED") from exc
        except Exception as exc:
            raise IntegrationError(
                "AUTH_FAILED" if password else "DECODE_FAILED") from exc
    if app == "MehafVPN":
        # .mehaf Form A (parseConfig transport) / Form B (DO profile)
        # via MehafVPN_archivos.decode; legacy plain vless/JSON and the
        # bundled configfile.json blob remain as fallbacks only.
        try:
            return document(module.decode(raw))
        except Exception:
            pass
        text = raw.decode("utf-8-sig").strip()
        if text.startswith(("vless://", "vmess://", "trojan://", "ss://", "hy2://")):
            return document(_parse_v2ray_link(text))
        try:
            doc = json.loads(text)
        except ValueError:
            doc = None
        if isinstance(doc, dict):
            return document(doc)
        try:
            from decoders.Python.apps.MehafVPN import mehafvpn as _legacy_mehaf
            return document(_legacy_mehaf.decrypt_full_catalog(_legacy_mehaf.decrypt_catalog(text)))
        except Exception as exc:
            raise IntegrationError("DECODE_FAILED") from exc
    if app == "SN_VPN":
        # .sn files: SNX1 (5.4.5) via the new decoder; old SNX2 files fall
        # back to the frozen 5.0.7 reader (same pattern as WyrVPN/TCx).
        password = (credentials or {}).get("password", "") or ""
        device = (credentials or {}).get("hwid", "") or ""
        try:
            buf = module.load_envelope(raw)
        except Exception:
            buf = None
        if buf is not None and buf[:4] == b"SNX1":
            try:
                parsed = module.parse(buf)
            except Exception as exc:
                raise IntegrationError("DECODE_FAILED") from exc
            if parsed["flags"] & module.FLAG_PASSWORD and not password:
                raise IntegrationError("PASSWORD_REQUIRED")
            if parsed["flags"] & module.FLAG_DEVICE and not device:
                raise IntegrationError("HWID_REQUIRED")
            try:
                return document(module.open_offline(buf, password, device))
            except Exception as exc:
                raise IntegrationError("AUTH_FAILED") from exc
        from decoders.Python.apps.SN_VPN.SN_VPN_archivos import decode as _legacy_sn_decode
        try:
            return document(_legacy_sn_decode(raw, password=password, hwid=device or None))
        except Exception as exc:
            code = getattr(exc, "code", None) or (exc.args[0] if exc.args else None)
            mapping = {"PASSWORD_REQUIRED": "PASSWORD_REQUIRED", "HWID_REQUIRED": "HWID_REQUIRED",
                       "WRONG_PASSWORD": "AUTH_FAILED", "WRONG_HWID": "AUTH_FAILED",
                       "UNSUPPORTED_VERSION": "UNSUPPORTED_VERSION"}
            raise IntegrationError(mapping.get(code, "DECODE_FAILED")) from exc
    if app == "CONTINENT_VPN":
        # .cont files: obfuscated text -> catalog dict (offline, AES-CBC).
        try:
            return document(module.decode_cont(raw.decode("utf-8-sig")))
        except Exception as exc:
            raise IntegrationError("DECODE_FAILED") from exc
    if app == "ACE_Injector":
        # .acei files: decode_file() needs a path; the bridge only has bytes.
        import tempfile
        password = (credentials or {}).get("password")
        with tempfile.NamedTemporaryFile(suffix=".acei", delete=True) as tmp:
            tmp.write(raw)
            tmp.flush()
            try:
                return document(module.decode_file(tmp.name, password))
            except ValueError as exc:
                msg = str(exc)
                if "password required" in msg.lower():
                    raise IntegrationError("PASSWORD_REQUIRED") from exc
                if "MAC check failed" in msg:
                    raise IntegrationError("AUTH_FAILED") from exc
                raise IntegrationError("DECODE_FAILED") from exc
    if app == "NetSpark_Smoker":
        # CAT 176: .spark/.sip VER8 complete (real sample, 0 sealed,
        # Fpassword exposed decrypted only); legacy VER7 without a
        # sample is honest UNSUPPORTED_VERSION and never falls
        # through to the frozen C0 .sip reader.
        try:
            return document(module.decode(raw))
        except Exception as exc:
            code = getattr(exc, "code", None)
            raise IntegrationError(
                code if code in {"UNSUPPORTED_VERSION", "DECODE_FAILED"}
                else "DECODE_FAILED") from exc
    # CAT 173 NetSpark/FalconDNS/MR_VPN_Tunnel use this generic
    # decode(raw[, password]) contract; MR raises DecodeError
    # with PASSWORD_REQUIRED/AUTH_FAILED codes for .ml.
    fn = module.decode
    allowed = inspect.signature(fn).parameters
    kwargs = {key: value for key, value in (credentials or {}).items() if key in allowed}
    if app == "SNI_Tunnel":
        raw = raw.decode("utf-8-sig")
    result=document(fn(raw, **kwargs))
    return result


def text_decode(text, password=None):
    for prefix, provider in TEXT_ROUTES:
        if text.lower().startswith(prefix):
            value=file_decode(provider,text.encode("utf-8"),{"password":password} if password else {})
            if prefix in {"osp://","osptunnel://","letsvpngo://","hamaratnl://"}:
                # Preserve the existing protocol envelope and deeper legacy
                # HAMARA SNI transform, while using the supplied OSP/Lets codec
                # for its complete decoded configuration.
                import importlib
                for name in ("decoders.Python.renz","decoders.Python.xor_family"):
                    try:
                        legacy=importlib.import_module(name).decode_text(text)
                        if not legacy:
                            continue
                        legacy=document(legacy)
                        if prefix=="hamaratnl://":
                            value=legacy
                        elif isinstance(legacy,dict) and set(legacy)=={"application","protocol","config"}:
                            value={**legacy,"config":value}
                        break
                    except (ValueError,TypeError):
                        continue
            return json.dumps(value,ensure_ascii=False,indent=2)
    return None


@offline()
def main():
    if len(sys.argv) != 2:
        return 2
    try:
        path = Path(sys.argv[1])
        provider = FILE_ROUTES.get(path.suffix[1:])
        if provider is None:
            raise IntegrationError("UNSUPPORTED_FORMAT")
        raw_credentials = sys.stdin.buffer.read(8193)
        if len(raw_credentials) > 8192:
            raise IntegrationError("INVALID_CREDENTIALS")
        credentials = json.loads(raw_credentials) if raw_credentials else {}
        raw = path.read_bytes()
        if path.suffix[1:] == "sup":
            # Shared suffix (CAT 167 same tanda): LAGOS VPN and Click
            # Tunnel export the same AES-256-GCM container shape with
            # different keys/headers, so the GCM tag decides. Try
            # Lagos first; on plain DECODE_FAILED only, try Click.
            try:
                result = file_decode("lagos-vpn", raw, credentials)
            except IntegrationError as exc:
                if exc.code != "DECODE_FAILED":
                    raise
                result = file_decode("click-tunnel", raw, credentials)
        elif path.suffix[1:] in ("opdr", "arewrssdfsd"):
            # Shared suffix (CAT 167): Good Tunnel VPN and Omega Tunnel
            # export the same AES-256-GCM container shape with different
            # keys, so the GCM tag decides. Try Omega (no password gate)
            # first; on plain DECODE_FAILED only, try Good, whose
            # PASSWORD_REQUIRED/AUTH_FAILED propagate so the UI can ask.
            try:
                result = file_decode("omega-tunnel", raw, credentials)
            except IntegrationError as exc:
                if exc.code != "DECODE_FAILED":
                    raise
                result = file_decode("good-tunnel-vpn", raw, credentials)
        elif path.suffix[1:] == "hs":
            # Shared suffix: JK by content (40-byte Tink header + segment
            # geometry), RH by default (links, plain JSON, sab-blob, bare
            # XXTEA are all RH). On a plain DECODE_FAILED only, try the
            # other provider once (covers the ~0.4% bare-XXTEA collision
            # and undocumented RH wrappers); never retry credential,
            # version or protection errors.
            provider = "jk-vpn" if _is_jk_hs(raw) else "rh-tunnel-lite"
            try:
                result = file_decode(provider, raw, credentials)
            except IntegrationError as exc:
                if exc.code != "DECODE_FAILED":
                    raise
                other = "rh-tunnel-lite" if provider == "jk-vpn" else "jk-vpn"
                result = file_decode(other, raw, credentials)
        else:
            result = file_decode(provider, raw, credentials)
        sys.stdout.write(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    except Exception as exc:
        code = getattr(exc, "code", "DECODE_FAILED")
        aliases = {"WRONG_PASSWORD": "AUTH_FAILED", "BAD_PASSWORD": "AUTH_FAILED", "DEVICE_KEY_REQUIRED": "PRIVATE_KEY_REQUIRED"}
        code = aliases.get(code, code)
        if code not in {"PASSWORD_REQUIRED", "HWID_REQUIRED", "HWID_PASSWORD_REQUIRED", "AUTH_FAILED",
                        "PRIVATE_KEY_REQUIRED", "UNSUPPORTED_VERSION", "INVALID_CREDENTIALS", "UNSUPPORTED_FORMAT"}:
            code = "DECODE_FAILED"
        sys.stdout.write(json.dumps({"workerError": code}))
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
