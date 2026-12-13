#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests sinteticos del decodificador Vex Tunnel (round-trip con el
encoder espejo de la app, u32.i). Muestras reales vextunnel://3:
verificadas 2026-12-13 fuera del repo (ver README.md); aqui solo
round-trips sinteticos y el carrier .vextunnel."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from vex_tunnel import (
    PasswordRequired, VexTunnelError, decode_profile_bytes,
    decode_vextunnel_code, encode_vextunnel_code, parse_catalog)

PAYLOAD = {"version": 1, "kind": "payload",
           "data": {"name": "Test", "mode": "SSL Direct",
                    "sni_host": "example.com", "proxy_host": "",
                    "proxy_port": 443, "payload": ""}}
TRANSPORT = {"version": 1, "kind": "transport", "service_type": "SSH",
             "data": {"remarks": "T", "service_type": "SSH",
                      "username": "user1", "password": "pass1",
                      "mode": "Http Payload + Proxy", "sni_host": "",
                      "proxy": "1.2.3.4", "port": 80,
                      "payload": "GET http://x/ HTTP/1.1[crlf][crlf]",
                      "ssh_host": "host.example", "ssh_port": 22,
                      "ovpn_profile_name": "", "ovpn_profile_content": ""}}
XRAY = {"version": 1, "kind": "xray", "config_type": "CUSTOM",
        "allow_reshare": True, "lock_credential": False,
        "lock_config": False,
        "config": {"protocol": "vless", "type": "vless",
                   "transport": "ws", "remarks": "X",
                   "address": "host.example", "port": 443,
                   "id": "11111111-2222-3333-4444-555555555555",
                   "mode": "tls", "sni": "sni.example",
                   "allow_insecure": True, "ws_host": "host.example",
                   "ws_path": "/vless_juan",
                   "shadowsocks_method": "aes-256-gcm"}}
HOME_PRESET = {"version": 1, "kind": "home_preset", "service": "Xray",
               "policy": {"lock_preset_fields": "true"},
               "data": {"id": 0, "name": "Preset", "type": "vless",
                        "address": "[host]", "port": 443, "sni": "a.b"}}
DNS_PAYLOAD = {"version": 2, "kind": "dns_payload",
               "data": {"name": "DNS", "mode": "DNSTT + SSH",
                        "dnstt_udp_resolver": "8.8.8.8:53",
                        "custom_host": "[host]", "transport": "DNSTT"}}


class TestVexTunnelCode(unittest.TestCase):
    def test_v2_roundtrip_all_kinds(self):
        for obj in (PAYLOAD, TRANSPORT, XRAY, HOME_PRESET, DNS_PAYLOAD):
            code = encode_vextunnel_code(obj)
            self.assertTrue(code.startswith("vextunnel://2:"))
            self.assertEqual(decode_vextunnel_code(code), obj)

    def test_v3_device_lock_roundtrip(self):
        code = encode_vextunnel_code(TRANSPORT, device_lock=True)
        self.assertTrue(code.startswith("vextunnel://3:"))
        self.assertEqual(decode_vextunnel_code(code), TRANSPORT)

    def test_v4_password_roundtrip(self):
        code = encode_vextunnel_code(XRAY, password="secreta")
        self.assertTrue(code.startswith("vextunnel://4:"))
        self.assertEqual(decode_vextunnel_code(code, "secreta"), XRAY)
        with self.assertRaises(PasswordRequired):
            decode_vextunnel_code(code)
        with self.assertRaises(VexTunnelError):
            decode_vextunnel_code(code, "otra")

    def test_checksum_and_prefix(self):
        code = encode_vextunnel_code(PAYLOAD)
        bad = code[:-1] + ("0" if code[-1] != "0" else "1")
        with self.assertRaises(VexTunnelError):
            decode_vextunnel_code(bad)
        with self.assertRaises(VexTunnelError):
            decode_vextunnel_code("mobi://2:abc.def")

    def test_parse_catalog_filters_owned_by(self):
        data = {
            "servers": [{"id": 1, "country": "ZA"}],
            "prebuilt_configs": [{"id": 1, "owned_by": 92},
                                 {"id": 2, "owned_by": 7}],
            "prebuilt_hysteria": [],
            "prebuilt_xrays": [{"id": 3, "owned_by": 92}],
            "third_party_configs": [{"id": 4, "owned_by": 92,
                                     "configuration": {"username": "u"}}],
        }
        out = parse_catalog(data)
        self.assertEqual([x["id"] for x in out["prebuilt_configs"]], [1])
        self.assertEqual(out["third_party_configs"][0]["configuration"],
                         {"username": "u"})
        self.assertEqual(len(out["servers"]), 1)


class TestVexCarrier(unittest.TestCase):
    def test_carrier_text_code(self):
        code = encode_vextunnel_code(PAYLOAD, device_lock=True)
        self.assertEqual(decode_profile_bytes(code.encode()), PAYLOAD)

    def test_carrier_cloud_wrapper(self):
        profile = {"mode": "__xray_cloud_v1__", "remarks": "C",
                   "payload": json.dumps({"kind": "xray", "config": {"id": "u"}})}
        raw = json.dumps({"ok": True, "data": profile}).encode()
        out = decode_profile_bytes(raw)
        self.assertEqual(out["payload_json"], {"kind": "xray", "config": {"id": "u"}})
        self.assertEqual(out["payload"], profile["payload"])

    def test_carrier_cloud_error_and_bare_profile(self):
        with self.assertRaises(VexTunnelError):
            decode_profile_bytes(b'{"ok": false, "message": "No saved config"}')
        self.assertEqual(decode_profile_bytes(json.dumps(TRANSPORT).encode()),
                         TRANSPORT)


if __name__ == "__main__":
    unittest.main()
