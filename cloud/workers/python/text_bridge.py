#!/usr/bin/env python3
"""C2 dedicated text dispatcher, separate from Telegram decorated handlers.

This accepts *only* source-recognized protocols. No guessed keys, no network,
no generic brute force or user-provided module names.
"""
from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path

MAX_TEXT_CHARS = 250_000
NPV_TEXT_PREFIXES = ("npvt://", "npvt-ssh://", "npvt-vless://", "npvt-vmess://", "npv://", "npvtunnel://join")

def is_npv_text(value: str) -> bool:
    return any(value.lower().startswith(prefix) and len(value) > len(prefix)
               for prefix in NPV_TEXT_PREFIXES)

# Explicit modules: a protocol prefix never selects a shell command or path.
HANDLERS = (
    ("decoders.Python.text_structured_protocols", "decode_text"),
    ("decoders.Python.text_legacy_protocols", "decode_text"),
    ("decoders.Python.renz", "decode_text"),
    ("decoders.Python.xor_family", "decode_text"),
    ("decoders.Python.falcon_links", "decode_text"),
    ("decoders.Python.npvt_links", "decode_text"),
    # HAPP RSA links: decode_text matches the HANDLERS contract (str -> str|None)
    # and is a no-op without SPDECODE_HAPP_KEYS_JSON configured locally.
    ("decoders.Python.happ_links", "decode_text"),
)

def dispatch(text: str, *, password: str | None = None) -> str | None:
    if not isinstance(text, str) or not text.strip() or len(text) > MAX_TEXT_CHARS:
        return None
    value = text.strip()
    lowered = value.lower()
    # CAT 173: muslimtunnel://, falcon:// (FalconDNS, distinct from
    # falcontunnel://import/ Falcon Tunnel) and MRVPN:// route via
    # supplied TEXT_ROUTES, sorted by prefix length descending.
    from cloud.workers.python.supplied_bridge import text_decode
    supplied = text_decode(value, password=password)
    if supplied is not None:
        return supplied
    # CreebTunnel 2.8 network share link (CAT 152): shanP:// is the
    # Base64 XXTEA-"shan" profile JSON; shanS:// stays with the RH
    # Tunnel Lite supplied route (same family/key, already registered).
    if value.startswith("shanP://"):
        module = importlib.import_module(
            "decoders.Python.apps.Creeb_Tunnel.Creeb_Tunnel_archivos")
        try:
            return json.dumps(module.decode_text(value),
                              ensure_ascii=False, indent=2)
        except Exception:
            return None
    from decoders.Python.apps.MNR_TUNNEL_PLUS.codec import is_profile_text
    if is_profile_text(value):
        from decoders.Python.apps.MNR_TUNNEL_PLUS.file_decoder import run
        return run(value.encode('utf-8'))
    # Exact modern NPV handler owns five schemes. Preserve historical
    # dns:// and standalone npvs1: without retrying failed NPVS auth.
    if is_npv_text(value):
        from decoders.Python.apps.NPV_Tunnel.text_decoder import decode_text
        return decode_text(value, password=password)
    if value.startswith(("1FTnl.", "1FT1.", "1ftunnel://1FTnl/", "1ftunnel://1FT1/")):
        from decoders.Python.apps.OneFTunnel.file_decoder import run
        return run(value.encode("utf-8"), password=password)
    if lowered.startswith(("dark://", "darktunnel://", "dt://", "dtunnel://")):
        # Dark Tunnel text (2026-12-19): mirror the bot file route
        # (dark_bridge.py) instead of failing closed in the app. The
        # VLESS split-blob variant only opens partially (the
        # V2RayConfig.EncryptedConfig tail stays sealed); the bot
        # delivers that partial, so cloud text returns the structured
        # document with decryptionStatus.complete=false and the worker
        # marks isPartial, never a generic unavailable error. The open
        # JSON variant (no encryptedLockedConfig) uses the same
        # exports.dark selection as dark_bridge.py.
        import base64 as _b64
        token = value.split("://", 1)[-1]
        outer = None
        try:
            outer = json.loads(_b64.urlsafe_b64decode(
                token + "=" * (-len(token) % 4)))
        except (ValueError, UnicodeError):
            outer = None
        if isinstance(outer, dict) and not outer.get("encryptedLockedConfig"):
            from cloud.workers.python.exports.dark import decode as _dark_decode
            document = _dark_decode(value.encode("utf-8"))
            return json.dumps(document.outer, ensure_ascii=False, indent=2)
        module = importlib.import_module("decoders.Python.DARKTUNNEL")
        structured = module.DTDecryptor.decode_structured(
            value.encode("utf-8"))
        if structured is None:
            return None

        def _jsonable(item):
            if isinstance(item, dict):
                return {key: _jsonable(val) for key, val in item.items()
                        if key != "Password"}
            if isinstance(item, (list, tuple)):
                return [_jsonable(val) for val in item]
            if isinstance(item, (bytes, bytearray)):
                raw = bytes(item)
                try:
                    text = raw.decode("utf-8")
                except UnicodeDecodeError:
                    return list(raw)
                return text if all(ord(ch) >= 32 or ch in "\r\n\t"
                                   for ch in text) else list(raw)
            return item

        structured = _jsonable(structured)
        sealed = []

        def _collect(item, path):
            if isinstance(item, dict):
                if item.get("status") == "partial":
                    sealed.append(path)
                for key, val in item.items():
                    _collect(val, f"{path}.{key}" if path else key)
            elif isinstance(item, list):
                for index, val in enumerate(item):
                    _collect(val, f"{path}[{index}]")

        _collect(structured, "")
        structured["decryptionStatus"] = {
            "complete": not sealed,
            "unresolvedFields": len(sealed),
            "sealedFields": sealed,
        }
        return json.dumps(structured, ensure_ascii=False, indent=2)
    # File/text twin formats: same vetted legacy algorithm, no unrelated fallback.
    direct = {
        "tls://": "decoders.Python.TLS",
        "ssc://": "decoders.Python.SSCCUSTOM",
    }
    for prefix, module_name in direct.items():
        if lowered.startswith(prefix):
            from_module = importlib.import_module(module_name)
            return from_module.run(value.encode("utf-8"))
    if lowered.startswith("dgmtunnel://"):
        # DGM Tunnel 15.11.2026: explicit dispatch to the file decoder
        # (dgmtunnel:// Base64-JSON TunnelConfig / DarkTunnel node form,
        # or dgmtunnel://share/ sealed DGMTUNNEL_SHARE v2 envelope).
        # darktunnel:// is NOT wired here: the direct dict above already
        # routes it to the Dark Tunnel handler, which decodes the same
        # node form. The scheme is unambiguous: a None result is final,
        # never a fallback to another format. A protected share without
        # a password raises PASSWORD_REQUIRED (exit 3); a wrong password
        # raises AUTH_FAILED.
        module = importlib.import_module("decoders.Python.apps.DGM_Tunnel.file_decoder")
        return module.decode_text(value, password=password)
    # The Ultra Custom scheme has an explicit codec, including UAP1 password
    # wrappers. Preserve the exact error instead of silently returning None.
    if lowered.startswith("ua://"):
        from decoders.Python.apps.Ultra_Custom import ultra_custom as ultra
        normalized = "ua://" + value[5:]
        return json.dumps(ultra.decode(normalized, password=password), ensure_ascii=False, indent=2)
    if lowered.startswith("v2rc://"):
        # SNI Tunnel 1.3.7: explicit dispatch to the file decoder
        # (v2rc:// sealed link; device record first, else the app-open
        # record; password layer via PBKDF2 + ChaCha20-Poly1305). The
        # scheme is unambiguous: a None result is final, never a
        # fallback to another format. v2rcloud:// is NOT wired here:
        # claiming a cloud link needs network. A sealed config without
        # a password raises PASSWORD_REQUIRED (exit 3); a wrong password
        # raises AUTH_FAILED.
        module = importlib.import_module("decoders.Python.apps.SNI_Tunnel.file_decoder")
        return module.decode_text(value, password=password)
    # AC's verified export has a Name field; older generic RENZ vectors retain
    # their original wrapper/engine. A corrupt modern profile never falls back.
    if lowered.startswith("actunnelvpn://"):
        module = importlib.import_module("decoders.Python.apps.AC_TUNNEL_VPN.file_decoder")
        result = module.decode_text(value)
        if result is not None:
            return result
    # Secondary text schemes wired from existing repo codecs only; no new
    # decryption logic. A malformed payload is an undecodable link (None),
    # never a fallback to another format.
    if lowered.startswith("httptweak://"):
        # Payload is the bare Base64 .ht blob; config_prefix is confirmed in
        # the decrypted config, but no real httptweak:// link has been seen
        # yet, so the payload shape is the repo's encode_text round-trip.
        module = importlib.import_module("decoders.Python.apps.HTTP_Tweak.HTTP_Tweak_archivos")
        try:
            # decode_link = data-only result (base/api/source/github
            # stripped, generic scan, sealed in decryptionStatus);
            # decode_text alone returned the raw config with APIs.
            result = module.decode_link(value)
        except Exception:
            return None
        return json.dumps(result, ensure_ascii=False, indent=2) if isinstance(result, (dict, list)) else result
    if lowered.startswith("eut://"):
        # sza blob; EUT_VPN_archivos.import_text strips the eut:// prefix
        # itself (sza_decrypt) and falls back from eut-payload:// to sza.
        module = importlib.import_module("decoders.Python.apps.EUT_VPN.EUT_VPN_archivos")
        _kind, obj = module.import_text(value)
        if obj is not None:
            return json.dumps(obj, ensure_ascii=False, indent=2) if isinstance(obj, (dict, list)) else obj
        return None
    if lowered.startswith("acvpn://"):
        # Decodes only the cloud reference identifier offline; the profile
        # itself is not downloaded (profileDownloaded is False by design).
        module = importlib.import_module("decoders.Python.apps.AC_TUNNEL_VPN.file_decoder")
        try:
            return module.render(module.cloud_reference(value.encode("utf-8")))
        except Exception:
            return None
    if lowered.startswith(("bshieldnet://", "bshield://")):
        # B SHIELD NET 2.9: explicit dispatch to the app file decoder
        # (generic recursive RENZ mode 0/1/2 scan, sealed fields in
        # decryptionStatus). The schemes are unambiguous: a None
        # result is final, never a fallback to the generic RENZ route.
        module = importlib.import_module("decoders.Python.apps.BShieldNet.file_decoder")
        return module.decode_text(value)
    if lowered.startswith("mega-tun://"):
        # MegaTunnel 1.17.1: explicit dispatch to the app file decoder
        # (AES-256-GCM profile JSON, xSaved* double-Base64 opened).
        # The scheme is unambiguous: no fallback to generic routes.
        module = importlib.import_module(
            "decoders.Python.apps.MegaTunnel.MegaTunnel_archivos")
        return json.dumps(module.decode_text(value),
                          ensure_ascii=False, indent=2)
    if lowered.startswith("noypivpn://"):
        # NOYPI VPN 1.8: explicit dispatch to the app file decoder
        # (generic recursive RENZ mode 0/1/2 scan, sealed fields in
        # decryptionStatus). noypivpn:// is the scheme the app
        # shares/imports by paste. None is final, never a fallback
        # to the generic RENZ route.
        module = importlib.import_module(
            "decoders.Python.apps.NOYPI_VPN.NOYPI_VPN_archivos")
        return module.decode_text(value)
    if lowered.startswith(("safetunnelvpn://", "safetunnel://", "rlb://")):
        # Safe Tunnel Vpn 1.5: explicit dispatch to the app file
        # decoder (generic recursive RENZ mode 0/1/2 scan plus the
        # invisible U+200B/U+200C/U+200D carrier, sealed fields in
        # decryptionStatus). safetunnelvpn:// is the scheme the app
        # shares/imports; safetunnel:// is the historical renz.py
        # alias and rlb:// the imported .rlb file content. None is
        # final, never a fallback to the generic RENZ route.
        module = importlib.import_module(
            "decoders.Python.apps.Safe_Tunnel_VPN.Safe_Tunnel_VPN_archivos")
        return module.decode_text(value)
    if lowered.startswith("tourtweak://"):
        # Tour VPN 1.4: explicit dispatch to the app file decoder
        # (Base64url JSON setup link; generic XXTEA field scan,
        # sealed fields in decryptionStatus). The scheme is
        # unambiguous: a None result is final, never a fallback.
        module = importlib.import_module(
            "decoders.Python.apps.Tour_VPN.Tour_VPN_archivos")
        return json.dumps(module.decode_text(value),
                          ensure_ascii=False, indent=2)
    if lowered.startswith(("mkconfig::", "xtun::")):
        # MK Tunnel VPN 1.0.25: explicit dispatch to the app file
        # decoder (MKCONFIG:: Base64 JSON opens complete; XTUN::
        # is server-locked, honest sealed envelope). The prefixes
        # are unambiguous: a None result is final, never a fallback.
        module = importlib.import_module(
            "decoders.Python.apps.MK_Tunnel_VPN.MK_Tunnel_VPN_archivos")
        return json.dumps(module.decode_text(value),
                          ensure_ascii=False, indent=2)
    if lowered.startswith("netfluxvpn://"):
        # NetFlux VPN 1.1: explicit dispatch to the shared RENZ 'gcpvpn'
        # profile (same key material, same live catalog). No 'netflux'
        # profile is registered in renz.py, so the canonical RENZ route
        # cannot serve this scheme. The scheme is unambiguous: a None
        # result is final, never a fallback to renz.
        module = importlib.import_module("decoders.Python.apps.NETFLUX_VPN.file_decoder")
        return module.decode_text(value)
    if lowered.startswith("maya://"):
        # MAYA TUN PRO 43.0: explicit dispatch to codec.decode_text.
        # Mode 3 is ChaCha20-Poly1305 over the .maya file bytes (same
        # "maya" key); the decrypted bytes open through the existing
        # repo file route (_noobcrypt.decrypt_profile). No real maya://
        # link has been supplied, so this route is VERIFIED_SYNTHETIC.
        # The scheme is unambiguous: a None result is final, never a
        # fallback to another format.
        module = importlib.import_module("decoders.Python.apps.Maya_Tun_Pro.codec")
        return module.decode_text(value)
    if lowered.startswith("pmtunnellite://"):
        # PM Tunnel Lite 1.0: standalone codec (own key material, no
        # renz.py profile, so the canonical RENZ route cannot serve
        # this scheme). The scheme is unambiguous: a None result is
        # final, never a fallback to renz.
        module = importlib.import_module("decoders.Python.apps.PM_Tunnel_Lite.file_decoder")
        return module.decode_text(value)
    if lowered.startswith("rmplite://"):
        # RMP TUNNEL LITE RMP-4: explicit dispatch to the Lite file
        # decoder (.rmplite hex + XOR key + JNI modified UTF-8 tweak).
        # The scheme is unambiguous: a None result is final, never a
        # fallback to another format.
        module = importlib.import_module("decoders.Python.apps.RMP_Tunnel_Lite.file_decoder")
        return module.decode_text(value)
    if lowered.startswith(("xveontunnel://", "xveon://", "xvn://")):
        # XVEON Tunnel Pro 8.1: explicit dispatch to the file decoder
        # (PBKDF2-HMAC-SHA256 + AES-256-GCM, no catalog). The supplied
        # TEXT_ROUTES serve these schemes first; this block is the
        # explicit fallback, matching the netflux/maya/pmtunnel/rmplite
        # pattern. The scheme is unambiguous: a None result is final,
        # never a fallback to another format.
        module = importlib.import_module("decoders.Python.apps.XVEON_Tunnel_Pro.file_decoder")
        return module.decode_text(value, password=password)
    if lowered.startswith(("nad://sec2:", "nad://pw2:", "nad://")):
        # NadiaVPN 1.4.6: explicit dispatch to the file decoder
        # (PBKDF2-HMAC-SHA256 + AES-256-CBC + HMAC-SHA256, no catalog,
        # FILE_ONLY). The supplied TEXT_ROUTES serve these schemes
        # first; this block is the explicit fallback, matching the
        # netflux/maya/pmtunnel/rmplite/xveon pattern. The scheme is
        # unambiguous: a None result is final, never a fallback to
        # another format. VERIFIED_REAL for nad://sec2: (real sample
        # opens, HMAC verifies); nad://pw2: is VERIFIED_SYNTHETIC
        # (no real sample with a password has been supplied yet).
        module = importlib.import_module("decoders.Python.apps.NadiaVPN.file_decoder")
        return module.decode_text(value, password=password)
    if lowered.startswith(("svpn1:", "svpn2:", "svpn3:", "svpn4:")):
        # Surya Tunnel 1.7: explicit dispatch to the file decoder
        # (SVPN1: profile JSON, SVPN2: SPN1 binary, SVPN3:/SVPN4:
        # encrypted shares). The prefixes are unambiguous (no other
        # format uses them) and the dispatch uses the original case:
        # the Base64 payloads are case-sensitive. Bare Base64 / bare
        # JSON is deliberately NOT wired: it would redirect texts of
        # other methods. A protected SVPN3:/SVPN4: share without a
        # password raises PASSWORD_REQUIRED (exit 3).
        # VERIFIED_SYNTHETIC: no real SVPN text sample has been
        # supplied yet (round-trips only, plus the real .st V3 file).
        module = importlib.import_module("decoders.Python.apps.Surya_Tunnel.file_decoder")
        return module.decode_text(value, password=password)
    if lowered.startswith(("arjienx://", "custom://", "dnstt://", "slipstream://")):
        # Custom 1.4: explicit dispatch to the file decoder
        # (obfuscated JSON: Base64url + XOR level digit + raw
        # DEFLATE; all four schemes share the one format). The
        # schemes are unambiguous: a None result is final, never a
        # fallback to another format. No password layer exists on
        # these links (the .cst master key is static), so no
        # PASSWORD_REQUIRED case. VERIFIED_REAL: the real .cst
        # sample link and all 7 live catalog links decode.
        module = importlib.import_module("decoders.Python.apps.Custom.file_decoder")
        return module.decode_text(value, password=password)
    if lowered.startswith(("sray://", "tvc://", "uv://", "gv://", "gpx://",
                            "insan://", "opq://", "test://", "hyb://")):
        # STLRAY 1.1.36: explicit dispatch to the file decoder (TVC
        # codec: per-scheme keys, hyb:// reuses the sray:// key; no
        # password). The scheme is unambiguous: a None result is
        # final, never a fallback to another format.
        # VERIFIED_SYNTHETIC: no real STLRAY link has been supplied
        # yet (round-trip over a real catalog profile only).
        module = importlib.import_module("decoders.Python.apps.STLRAY.file_decoder")
        return module.decode_text(value)
    if lowered.startswith("wyst://"):
        # Ways Tunnel 18.1: explicit dispatch to the text decoder
        # (AES-256-CBC / zero IV, key from tweakdam0n; same pattern as
        # netflux/maya/pmtunnel/rmplite/xveon). The scheme is
        # unambiguous: a None result is final, never a fallback to
        # another format. VERIFIED_SYNTHETIC: no real wyst:// sample
        # has been supplied yet.
        module = importlib.import_module("decoders.Python.apps.Ways_Tunnel.text_decoder")
        return module.decode_text(value, password=password)
    if lowered.startswith("vextunnel://"):
        # Vex Tunnel 0.0.24 (CAT 114): vextunnel://2:|3:|4: codes.
        # The supplied TEXT_ROUTES serve this scheme first; this block
        # is the explicit fallback, matching the xveon/nad pattern.
        # vextunnel://cloud/<code> never reaches the worker: the c3
        # gateway broker resolves it (network stays out of the
        # worker). Variant 4 without/with wrong password keeps the
        # PASSWORD_REQUIRED / AUTH_FAILED contract.
        module = importlib.import_module("decoders.Python.apps.Vex_Tunnel.vex_tunnel")
        try:
            result = module.decode_vextunnel_code(value, password)
        except module.PasswordRequired:
            raise
        except Exception as exc:
            if password:
                err = ValueError("AUTH_FAILED")
                err.code = "AUTH_FAILED"
                raise err from exc
            return None
        return json.dumps(result, ensure_ascii=False, indent=2)
    if lowered.startswith(("onessh://", "onex://", "onessh-lock://")):
        # OneSSH 3.1.31 (CAT 117/163): open links are base64url JSON;
        # onessh-lock:// OSX1 is AES-256-GCM (HKDF over the embedded
        # master32, complete); OSX2 (3.1.31) is device-key wrapped
        # and returns the honest partial from the decoder. Optional
        # exporter password with the
        # PASSWORD_REQUIRED / AUTH_FAILED contract. Cloud codes are
        # never fetched (may be one-import-only). The schemes are
        # unambiguous: a None result is final.
        module = importlib.import_module("decoders.Python.apps.OneSSH.onessh_decoder")
        try:
            return module.decode_text(value, password)
        except module.PasswordRequired:
            err = ValueError("PASSWORD_REQUIRED")
            err.code = "PASSWORD_REQUIRED"
            raise err
        except module.DecodeError as exc:
            if password:
                err = ValueError("AUTH_FAILED")
                err.code = "AUTH_FAILED"
                raise err from exc
            return None
    if value.startswith(("DRX4:", "DRX2:", "SKYVPN1:", "DRX1:", "DRX3:")):
        # DRX TUNNEL 1.1 (CAT 132): DRX4:/DRX2:/SKYVPN1: are
        # exporter-passphrase envelopes (PBKDF2 + AES-256-GCM + gzip
        # JSON) with the PASSWORD_REQUIRED / AUTH_FAILED contract;
        # DRX1:/DRX3: are sealed to one installation/phone and return
        # the honest sealed result. The prefixes are unambiguous: a
        # failure is final, never another format's fallback.
        module = importlib.import_module(
            "decoders.Python.apps.DRX_Tunnel.drx_tunnel")
        try:
            return module.decode_text(value, password)
        except module.PasswordRequired:
            err = ValueError("PASSWORD_REQUIRED")
            err.code = "PASSWORD_REQUIRED"
            raise err
        except module.AuthFailed:
            err = ValueError("AUTH_FAILED")
            err.code = "AUTH_FAILED"
            raise err
        except module.DecodeError:
            return None
    if lowered.startswith("v2rayng://"):
        # Tx Tunnel v1.10.11.3: explicit dispatch to the v2rayNG link
        # parser (install-config / install-sub, plus the direct
        # vmess/vless/trojan/ss/hy2 links it carries). The scheme is
        # unambiguous: a None result is final, never a fallback to
        # another format. VERIFIED_SYNTHETIC: no real v2rayng:// link
        # has been supplied yet.
        module = importlib.import_module("decoders.Python.apps.Tx_Tunnel.txtunnel")
        try:
            result = module.parse_v2rayng_link(value)
        except ValueError:
            return None
        return json.dumps(result, ensure_ascii=False, indent=2)
    if lowered.startswith("xtravpn://"):
        # XtraVPN 1.0.36: explicit dispatch to the catalog decoder.
        # XtravpnMainActivity.x() strips the 10-char "xtravpn://" prefix
        # and decrypts the blob with the single catalog key
        # "Pitingo2089" (decode() returns the decoded catalog dict).
        # No manifest deep link exists; the scheme is paste-only. The
        # scheme is unambiguous: a None result is final, never a
        # fallback to another format. VERIFIED_SYNTHETIC: no real
        # xtravpn:// link has been supplied yet (--text verified
        # against the asset blob only).
        module = importlib.import_module("decoders.Python.apps.XtraVPN.XtraVPN")
        try:
            result = module.decode(value[len("xtravpn://"):])
        except ValueError:
            return None
        return json.dumps(result, ensure_ascii=False, indent=2)
    if lowered.startswith("hexsecure://"):
        # TeamHz Plus 16.1: explicit dispatch to the text decoder
        # (ChaCha20-Poly1305 IETF, nonce 12 + tag 16, Base64url body;
        # key = 32-byte blob at libhexsecure.so 0x17e5e). The scheme is
        # unambiguous: a None result is final, never a fallback to
        # another format. No password layer exists on these links.
        # VERIFIED_SYNTHETIC (codec): all 6 embedded sample links in
        # libhexsecure.so decode; no real link sample from the app yet.
        module = importlib.import_module("decoders.Python.apps.TeamHz_Plus.text_decoder")
        return module.decode_text(value)
    if lowered.startswith("longx2://"):
        # LONGX2 VPN 4.1: explicit dispatch to the file decoder
        # (Fuji envelope FJC1: SHA-256 KDF iterated 16000x, MAC
        # verified before decryption, SHA-256 counter keystream).
        # The scheme is unambiguous: a None result is final, never a
        # fallback to another format. No password layer exists on
        # these links. VERIFIED_REAL: a real link supplied by the
        # owner decodes, MAC verifies (SSH profile APPLE-GREEN).
        module = importlib.import_module("decoders.Python.apps.LONGX2_VPN.file_decoder")
        return module.decode_text(value)
    # C8 isolated original application codecs. These prefixes are unambiguous.
    c8_links = (
        ("bdnet://", "decoders.Python.apps.BD_NET_VPN.file_decoder"),
        ("apnavpn://", "decoders.Python.apps.APNA_VPN.file_decoder"),
        ("mkk://", "decoders.Python.apps.MKK_Hyper_VPN.MKK_Hyper_VPN_textos"),
        ("vpn://", "decoders.Python.apps.DTunnel_Mod.dtunnelmod"),
        ("mytunnelproxy://", "decoders.Python.apps.My_Tunnel_Proxy.file_decoder"),
    )
    for prefix, module_name in c8_links:
        if lowered.startswith(prefix):
            module = importlib.import_module(module_name)
            return module.run(value.encode("utf-8"))
    # Special Phase G protocols route to the same independent per-format source.
    byte_handlers = (
        (("izph://", "izphvpnpro://"), "decoders.Python.izph"),
        (("wyrlite://", "wyrvpnlite://", "wyrl://"), "decoders.Python.wyrlite"),
        (("wyrvpn://",), "decoders.Python.wyrvpn"),
        (("intvpn://",), "decoders.Python.intvpn"),
        (("slipnet-enc://",), "decoders.Python.slipnet"),
        (("juanscript://", "mobi://"), "decoders.Python.juanscript"),
        (("eut-settings://",), "decoders.Python.eut"),
    )
    for prefixes, module_name in byte_handlers:
        if lowered.startswith(prefixes):
            module = importlib.import_module(module_name)
            return module.run(value.encode("utf-8"))
    # Source dispatchers perform strict checks of their own protocols.
    # Never try unrelated *file* keys against a text token.
    for module_name, function_name in HANDLERS:
        module = importlib.import_module(module_name)
        result = getattr(module, function_name)(value)
        if result is not None:
            return json.dumps(result, ensure_ascii=False, indent=2) if isinstance(result, (dict, list)) else result
    return None


def main() -> int:
    if len(sys.argv) != 2:
        return 2
    try:
        raw = Path(sys.argv[1]).read_bytes()
        if len(raw) > MAX_TEXT_CHARS * 4:
            return 2
        text = raw.decode("utf-8")
        onef = text.strip().startswith(("1FTnl.", "1FT1.", "1FTlb.", "1FTC:", "1FTNL:")) or text.strip().lower().startswith("1ftunnel://")
        npv = is_npv_text(text.strip())
        credential_limit = 32768 if (onef or npv) else 8192
        incoming = sys.stdin.buffer.read(credential_limit + 1)
        if len(incoming) > credential_limit:
            return 2
        credentials = json.loads(incoming) if incoming else {}
        if not isinstance(credentials, dict) or set(credentials) - {"password"}:
            return 2
        password = credentials.get("password")
        if password is not None and (not isinstance(password, str) or
                not 0 < len(password.encode("utf-8")) <= 4096):
            return 2
        if password is not None and not (text.strip().lower().startswith(("ua://", "v2box://", "xveontunnel://", "xveon://", "xvn://", "nad://sec2:", "nad://pw2:", "nad://", "v2rc://", "svpn3:", "svpn4:", "dgmtunnel://share/", "vextunnel://", "onessh-lock://", "drx4:", "drx2:", "skyvpn1:", "kvpn1:", "n4://")) or
                onef or npv):
            return 2
        output = dispatch(text, password=password)
    except (OSError, UnicodeError, ValueError, ImportError) as error:
        # NPV uses CREDENTIALS_NOT_ALLOWED for passwords on plain JSON links.
        # Expose the existing public INVALID_CREDENTIALS contract, never a
        # misleading generic decode failure.
        code = getattr(error, "code", None)
        if code == "CREDENTIALS_NOT_ALLOWED":
            code = "INVALID_CREDENTIALS"
        if code in ("PASSWORD_REQUIRED", "AUTH_FAILED",
                "PRIVATE_KEY_REQUIRED", "RECIPIENT_MISMATCH",
                "INVALID_CREDENTIALS", "NPVS_PROTECTION_UNSUPPORTED"):
            sys.stdout.write(json.dumps({"workerError": code}))
            return 3
        return 1
    if not isinstance(output, str) or not output:
        return 1
    sys.stdout.write(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
