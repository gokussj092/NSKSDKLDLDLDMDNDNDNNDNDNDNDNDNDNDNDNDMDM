#!/usr/bin/env python3
"""ZR CONECTA VPN 1.1.6/code 456 (app.zrconectavpn) — VTunnel-platform codec (CAT 164).

Live catalog: gRPC com.app.config.ConfigService/GetConfigBundle on grpc-vtunnel.sshtproject.com:443, empty request, x-app-id from the SPDECODE_ZR_CONECTA_VPN_APP_ID server env; plain protobuf ConfigBundleResponse.
Text: vt:// and vtunnel:// + base64 of plain JSON or offline-share blob
(header 0xA0 JSON, 0xA1 raw deflate, 0xA2 raw deflate + preset
dictionary, then nonce12 + AES-256-GCM, AAD "VTUNNEL-OFFLINE-SHARE-V1" +
header byte). The prefix is shared by SSH T PROJECT and ZR CONECTA VPN
with different app keys: decode_text tries the SSH T PROJECT key from
the SPDECODE_SSHTPROJECT_TEXT_KEY_B64 env first, then the ZR CONECTA
app-embedded key. dt:// is Dark Tunnel's prefix and is never claimed.
Bundled asset config_bundle.bin: VTBNDL2\0 + nonce12 + AES-256-GCM,
AAD "VTUNNEL-CONFIG-BUNDLE-V2\0" + package, raw-deflate JSON plaintext.
Result JSON is decrypted data only: checkUserUrl (check-user API) is
stripped recursively, no ad IDs. No registrable file extension and no cloud reference. The vt://vtunnel:// text route is shared with SSH T PROJECT and registered once there (this app's key is the second key tried). PairIP present but the live catalog answers without Play Integrity. Real vt:// sample still missing.
"""
from __future__ import annotations

import base64
import json
import os
import zlib

PACKAGE = "app.zrconectavpn"
DICTIONARY = '{"configs":[{"name":"","description":"","mode":"SSL_PROXY","categoryId":1,"vpnConfig":{"serverHost":"","serverPort":443,"proxyHost":"","proxyPort":443,"payload":"GET / HTTP/1.1[crlf]Host: [cdn_name=front][crlf]Connection: Upgrade[crlf]Upgrade: websocket[crlf][crlf]","sni":"","tlsVersion":"TLSv1.3","hyInsecure":false,"tunnelIpv6":false,"username":"","password":"","uuid":"","sshAuthType":"PASSWORD","sshKey":"","socksliteAuth":false,"dnsServers":["1.1.1.1","1.0.0.1","8.8.8.8","8.8.4.4"],"dns1Ipv6":"2606:4700:4700::1111","dns2Ipv6":"2606:4700:4700::1001","udpServers":["7300","7400"],"vtProtocol":"TCP","vtPort":"22","xrayConfig":"","dnsttKey":"","dnsttNameServer":"","dnsttServer":"","dnsttType":"UDP","dnsttResolvers":[],"dnsttConcurrency":4,"bhttpConfig":{"schemaVersion":1,"mode":"AUTO","capabilityProbe":true,"upload":{"chunkSize":32768,"connections":8,"requestsPerConnection":8,"coalesceMs":5,"maxAttempts":10,"retryBackoffMs":150},"download":{"chunkSize":1350,"connections":24,"requestsPerConnection":1,"responsesPerRequest":1,"maxAttempts":10,"retryBackoffMs":150},"timeouts":{"dnsMs":5000,"connectMs":15000,"readMs":30000,"probeMs":2000,"shutdownMs":5000}},"xhttpConfig":{"path":"/","hostHeader":"","tlsServerName":""}}}]}SSH_DIRECT SSH_PROXY SSL_DIRECT SSH_BHTTP SSH_XHTTP SSH_DNSTT HCR_SSH V2RAY VTUNNEL XHTTP BHTTP QUIC'

CONFIG_FIELDS = {1:"id",2:"appId",3:"categoryId",4:"name",5:"mode",6:"description",7:"iconUrl",8:"sortOrder",9:"status",10:"isCustom",11:"createdAt",12:"serverHost",13:"serverPort",14:"payload",15:"sni",16:"tlsVersion",17:"username",18:"password",19:"uuid",20:"requiresUsername",21:"requiresPassword",22:"requiresUuid",23:"checkUserUrl",24:"vtProtocol",25:"vtPort",26:"dnsttKey",27:"dnsttNameserver",28:"dnsttServer",29:"proxyHost",30:"proxyPort",31:"xrayConfig",32:"bhttpConfig",33:"dns1",34:"dns2",35:"udpPorts",38:"hyInsecure",41:"categoryName",42:"categoryColor",43:"categoryStatus",44:"dnsttType",45:"dnsttResolvers",46:"dnsttConcurrency",47:"tunnelIpv6",48:"dns1V6",49:"dns2V6",50:"socksliteAuth",51:"sshAuthType",52:"sshKey",53:"serverPorts"}
CONFIG_BOOL = {"isCustom","requiresUsername","requiresPassword","requiresUuid","hyInsecure","tunnelIpv6","socksliteAuth"}
CATEGORY_FIELDS = {1:"id",2:"appId",3:"name",4:"color",5:"sortOrder",6:"status",7:"configs"}
ENDPOINT_FIELDS = {1:"id",2:"appId",3:"name",4:"type",5:"value",6:"sortOrder",7:"enabled",8:"priority",9:"protocol",10:"authType",11:"username",12:"password",14:"sshKey",15:"dnsttKey"}
BHTTP_FIELDS = {1:"schemaVersion",2:"mode",3:"capabilityProbe",4:"upload",5:"download",6:"timeouts",10:"uploadMbps",11:"downloadMbps",12:"timeoutMs"}
BHTTP_UP = {1:"chunkSize",2:"connections",3:"requestsPerConnection",4:"coalesceMs",5:"maxAttempts",6:"retryBackoffMs"}
BHTTP_DOWN = {1:"chunkSize",2:"connections",3:"requestsPerConnection",4:"responsesPerRequest",5:"coalesceMs"}
BHTTP_TIMEOUTS = {1:"dnsMs",2:"connectMs",3:"readMs",4:"probeMs",5:"shutdownMs"}

def _varint(data, pos):
    result = shift = 0
    while True:
        b = data[pos]; pos += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, pos
        shift += 7

def _parse_proto(data, field_map, bool_fields=frozenset(), nested=None):
    out, pos = {}, 0
    nested = nested or {}
    while pos < len(data):
        tag, pos = _varint(data, pos)
        num, wire = tag >> 3, tag & 7
        if wire == 0:
            value, pos = _varint(data, pos)
        elif wire == 2:
            length, pos = _varint(data, pos)
            raw = data[pos:pos+length]; pos += length
            if num in nested:
                sub_map, sub_bool, sub_nested = nested[num]
                value = _parse_proto(raw, sub_map, sub_bool, sub_nested)
            else:
                value = raw.decode("utf-8", "replace")
        elif wire == 5:
            value = int.from_bytes(data[pos:pos+4], "little"); pos += 4
        elif wire == 1:
            value = int.from_bytes(data[pos:pos+8], "little"); pos += 8
        else:
            raise ValueError(f"unsupported wire type {wire}")
        name = field_map.get(num, f"field{num}")
        if name in bool_fields:
            value = bool(value)
        if name in out:  # repeated
            if not isinstance(out[name], list):
                out[name] = [out[name]]
            out[name].append(value)
        else:
            out[name] = value
    return out

def _config(raw):
    return _parse_proto(raw, CONFIG_FIELDS, CONFIG_BOOL, {32:(BHTTP_FIELDS, {"capabilityProbe"}, {4:(BHTTP_UP,frozenset(),{}),5:(BHTTP_DOWN,frozenset(),{}),6:(BHTTP_TIMEOUTS,frozenset(),{})})})

def decode_bundle_proto(data: bytes) -> dict:
    """ConfigBundleResponse protobuf (gRPC message body, frame stripped)."""
    # tolerate a full gRPC frame
    if len(data) >= 5 and data[0] == 0 and int.from_bytes(data[1:5], "big") == len(data) - 5:
        data = data[5:]
    configs, categories, endpoints, pos = [], [], [], 0
    result = {}
    while pos < len(data):
        tag, pos = _varint(data, pos)
        num, wire = tag >> 3, tag & 7
        if wire == 0:
            value, pos = _varint(data, pos)
            if num == 5:
                result["timestamp"] = value
            continue
        length, pos = _varint(data, pos)
        raw = data[pos:pos+length]; pos += length
        if num == 1:
            configs.append(_config(raw))
        elif num == 2:
            categories.append(_parse_proto(raw, CATEGORY_FIELDS, nested={7:(CONFIG_FIELDS, CONFIG_BOOL, {})}))
        elif num == 3:
            endpoints.append(_parse_proto(raw, ENDPOINT_FIELDS))
        elif num == 4:
            result["hash"] = raw.decode("utf-8", "replace")
        else:
            result[f"field{num}"] = raw.decode("utf-8", "replace")
    return {"configs": configs, "categories": categories, "endpoints": endpoints, **result}

def _strip_check_urls(obj):
    if isinstance(obj, dict):
        return {k: _strip_check_urls(v) for k, v in obj.items()
                if k not in ("checkUserUrl", "url_check_user")}
    if isinstance(obj, list):
        return [_strip_check_urls(v) for v in obj]
    return obj


def decode_catalog_bytes(data: bytes) -> dict:
    """Live catalog bytes: plain JSON (REST) or ConfigBundleResponse
    protobuf (gRPC frame tolerated). Returns the stripped document."""
    text = data.decode("utf-8-sig", "replace").strip()
    if text.startswith("{"):
        doc = json.loads(text)
        if not isinstance(doc, dict) or not isinstance(doc.get("configs"), list):
            raise ValueError("catalog JSON without configs list")
        return _strip_check_urls(doc)
    doc = decode_bundle_proto(data)
    if not doc.get("configs") and not doc.get("categories"):
        raise ValueError("empty catalog protobuf")
    return _strip_check_urls(doc)


def _text_keys():
    keys = []
    env_key = os.environ.get("SPDECODE_SSHTPROJECT_TEXT_KEY_B64", "")
    if env_key:
        try:
            raw = base64.b64decode(env_key, validate=True)
        except Exception:
            raw = b""
        if len(raw) == 32:
            keys.append(raw)
    keys.append(_ZR_TEXT_KEY)
    return keys


def decode_text(text: str) -> dict:
    s = text.strip()
    lowered = s.lower()
    for prefix in ("vtunnel://", "vt://"):
        if lowered.startswith(prefix):
            s = s[len(prefix):].strip()
            break
    else:
        raise ValueError("unknown text prefix")
    s = "".join(s.split())
    raw = None
    for decoder in (base64.urlsafe_b64decode, base64.b64decode):
        try:
            raw = decoder(s + "=" * (-len(s) % 4))
            break
        except Exception:
            continue
    if not raw:
        raise ValueError("bad base64")
    if not (0xA0 <= raw[0] < 0xB0):
        return _strip_check_urls(json.loads(raw.decode("utf-8")))
    if raw[0] not in (0xA0, 0xA1, 0xA2):
        raise ValueError("unsupported offline-share variant")
    from Crypto.Cipher import AES

    last_error = None
    for key in _text_keys():
        try:
            cipher = AES.new(key, AES.MODE_GCM, nonce=raw[1:13])
            cipher.update(b"VTUNNEL-OFFLINE-SHARE-V1" + bytes([raw[0]]))
            plain = cipher.decrypt_and_verify(raw[13:-16], raw[-16:])
            break
        except ValueError as exc:
            last_error = exc
    else:
        raise ValueError("offline-share blob does not open with either "
                         "VTunnel app key") from last_error
    if raw[0] != 0xA0:
        d = zlib.decompressobj(-15, zdict=DICTIONARY.encode() if raw[0] == 0xA2 else b"")
        plain = d.decompress(plain) + d.flush()
    return _strip_check_urls(json.loads(plain.decode("utf-8")))


def decode_bundle_asset(data: bytes, package: str = PACKAGE) -> dict:
    magic = b"VTBNDL2\x00"
    if not data.startswith(magic):
        raise ValueError("bad bundle magic")
    key = _bundle_key(package)
    if key is None:
        raise ValueError("bundle key not configured for " + package)
    from Crypto.Cipher import AES

    nonce, ct = data[len(magic):len(magic) + 12], data[len(magic) + 12:]
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(b"VTUNNEL-CONFIG-BUNDLE-V2\x00" + package.encode())
    plain = zlib.decompress(cipher.decrypt_and_verify(ct[:-16], ct[-16:]), -15)
    return _strip_check_urls(json.loads(plain.decode("utf-8")))


def _bundle_key(package: str):
    if package == "app.sshtproject.lite":
        env_key = os.environ.get("SPDECODE_SSHTPROJECT_BUNDLE_KEY_B64", "")
        if env_key:
            try:
                raw = base64.b64decode(env_key, validate=True)
            except Exception:
                return None
            return raw if len(raw) == 32 else None
        return None
    if package == "app.zrconectavpn":
        return _ZR_BUNDLE_KEY
    return None


# ZR CONECTA VPN app-embedded material (native libvtbundle XOR arrays and
# offline-share key, extracted from its public APK; same precedent as
# other app-embedded decoder keys). The SSH T PROJECT keys stay in env.
_NATIVE_A = bytes.fromhex("e5e0cfa963c6a6c1ee1799197af82194cc41e59922f91883ed83845c9e8d3aa6")
_NATIVE_B = bytes.fromhex("4e0dcb42d8bb09472ce2cc3a99d6c7f6c10ef14e8e6e6ec2c0deb13ee7147425")
TEXT_KEY = base64.b64decode("0vjnU6/QOmjKVIwX7kgb8e8JcfiBo3r3h10cRvf3RhU=")
_ZR_BUNDLE_KEY = bytes(a ^ b for a, b in zip(_NATIVE_A, _NATIVE_B))
_ZR_TEXT_KEY = TEXT_KEY
