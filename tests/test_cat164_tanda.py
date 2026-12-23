"""CAT 164 tanda decoders: synthetic envelopes, no vendor network.

VPN LURZAVIC / TRY MOS / THE KING VPN (DTunnel AES-GCM envelope) and
SSH T PROJECT / ZR CONECTA VPN (VTunnel proto/JSON + shared vt:// text).
Live fixtures were verified during integration (5/9/12 profiles,
80/1 configs, 0 sealed); these tests pin the offline contracts and the
check-user API stripping.
"""
import base64
import hashlib
import importlib.util
import json
import os
import sys
import unittest
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def load_decoder(app_dir, module="server_catalog_decoder"):
    folder = ROOT / "decoders/Python/apps" / app_dir
    sys.path.insert(0, str(folder))
    spec = importlib.util.spec_from_file_location(
        f"cat164_{app_dir}_{module}", folder / f"{module}.py")
    mod = importlib.util.module_from_spec(spec)
    mod.__package__ = ""
    spec.loader.exec_module(mod)
    return mod


def dtunnel_envelope(profiles):
    from Crypto.Cipher import AES
    material = b"synthetic-material-1234567890"
    key = hashlib.sha256(material).digest()
    nonce = os.urandom(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ct, tag = cipher.encrypt_and_digest(json.dumps(profiles).encode())
    blob = nonce + tag + ct
    material_b64 = base64.b64encode(material)
    outer = (len(material_b64).to_bytes(4, "big") + material_b64
             + base64.b64encode(blob))
    return base64.b64encode(outer)


class Cat164DtunnelTests(unittest.TestCase):
    def test_envelope_opens_and_strips_url_check_user(self):
        profiles = [{"name": "P1", "mode": "SSH_DIRECT",
                     "url_check_user": "https://check.invalid/",
                     "config_payload": "GET / HTTP/1.1"}]
        for app_dir in ("VPN_LURZAVIC", "TRY_MOS", "THE_KING_VPN", "ANGELONET", "SilkRoad_VPN"):
            with self.subTest(app=app_dir):
                mod = load_decoder(app_dir)
                doc = json.loads(mod.run(dtunnel_envelope(profiles)))
                self.assertEqual(len(doc), 1)
                self.assertEqual(doc[0]["config_payload"], "GET / HTTP/1.1")
                self.assertNotIn("url_check_user", doc[0])

    def test_bad_envelope_fails_closed(self):
        mod = load_decoder("VPN_LURZAVIC")
        with self.assertRaises(Exception):
            mod.run(b"not-base64!!!")


def _varint(n):
    out = b""
    while True:
        b = n & 0x7F
        n >>= 7
        out += bytes([b | (0x80 if n else 0)])
        if not n:
            return out


def _field(num, raw):
    if isinstance(raw, str):
        raw = raw.encode()
    return _varint((num << 3) | 2) + _varint(len(raw)) + raw


def _field_int(num, value):
    return _varint((num << 3) | 0) + _varint(value)


class Cat164VtunnelTests(unittest.TestCase):
    def test_proto_catalog_and_check_url_stripped(self):
        config = (_field_int(1, 7) + _field(4, "PERSONAL")
                  + _field(5, "SSH_DIRECT") + _field(12, "host.example")
                  + _field_int(13, 443)
                  + _field(23, "https://check.invalid/"))
        category = _field_int(1, 1) + _field(3, "CAT")
        payload = (_field(1, config) + _field(2, category)
                   + _field(4, "abc123") + _field_int(5, 1700000000))
        for app_dir in ("SSH_T_PROJECT", "ZR_CONECTA_VPN"):
            with self.subTest(app=app_dir):
                mod = load_decoder(app_dir)
                doc = json.loads(mod.run(payload))
                self.assertEqual(doc["configs"][0]["name"], "PERSONAL")
                self.assertEqual(doc["configs"][0]["serverHost"],
                                 "host.example")
                self.assertNotIn("checkUserUrl", doc["configs"][0])
                self.assertEqual(doc["hash"], "abc123")

    def test_json_catalog_and_check_url_stripped(self):
        mod = load_decoder("SSH_T_PROJECT")
        raw = json.dumps({"configs": [{"name": "A",
                                       "checkUserUrl": "https://x.invalid/"}],
                          "categories": [], "endpoints": []}).encode()
        doc = json.loads(mod.run(raw))
        self.assertNotIn("checkUserUrl", doc["configs"][0])

    def _share_blob(self, key, header, plain, dictionary=False):
        from Crypto.Cipher import AES
        if header == 0xA1:
            comp = zlib.compressobj(9, zlib.DEFLATED, -15)
            plain = comp.compress(plain) + comp.flush()
        elif header == 0xA2:
            codec = load_decoder("SSH_T_PROJECT", "codec")
            comp = zlib.compressobj(9, zlib.DEFLATED, -15,
                                    zdict=codec.DICTIONARY.encode())
            plain = comp.compress(plain) + comp.flush()
        nonce = os.urandom(12)
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        cipher.update(b"VTUNNEL-OFFLINE-SHARE-V1" + bytes([header]))
        ct, tag = cipher.encrypt_and_digest(plain)
        return bytes([header]) + nonce + ct + tag

    def test_shared_text_route_opens_both_app_keys(self):
        codec = load_decoder("SSH_T_PROJECT", "codec")
        plain = json.dumps({"configs": [{"name": "share"}]}).encode()
        # ZR CONECTA app-embedded key, deflate variant.
        blob = self._share_blob(codec._ZR_TEXT_KEY, 0xA1, plain)
        doc = codec.decode_text("vt://" + base64.b64encode(blob).decode())
        self.assertEqual(doc["configs"][0]["name"], "share")
        # SSH T PROJECT env key, plain variant.
        ssh_key = bytes(range(32))
        old = os.environ.get("SPDECODE_SSHTPROJECT_TEXT_KEY_B64")
        os.environ["SPDECODE_SSHTPROJECT_TEXT_KEY_B64"] = \
            base64.b64encode(ssh_key).decode()
        try:
            blob = self._share_blob(ssh_key, 0xA0, plain)
            doc = codec.decode_text(
                "vtunnel://" + base64.b64encode(blob).decode())
            self.assertEqual(doc["configs"][0]["name"], "share")
            # Dictionary variant with the ZR key.
            blob = self._share_blob(codec._ZR_TEXT_KEY, 0xA2, plain)
            doc = codec.decode_text("vt://" + base64.b64encode(blob).decode())
            self.assertEqual(doc["configs"][0]["name"], "share")
        finally:
            if old is None:
                os.environ.pop("SPDECODE_SSHTPROJECT_TEXT_KEY_B64", None)
            else:
                os.environ["SPDECODE_SSHTPROJECT_TEXT_KEY_B64"] = old
        # Plain-JSON share and prefix discipline.
        doc = codec.decode_text("vt://" + base64.b64encode(plain).decode())
        self.assertEqual(doc["configs"][0]["name"], "share")
        with self.assertRaises(ValueError):
            codec.decode_text("dt://" + base64.b64encode(plain).decode())


if __name__ == "__main__":
    unittest.main()


class Cat164SameTandaTests(unittest.TestCase):
    """CrissenHz (paired TeamHz partial) + STM TUNNEL (.stm/stm://)."""

    def test_stm_profile_and_text_round_trip(self):
        mod = load_decoder("STM_TUNNEL", "stm_tunnel")
        profile = {"Server": "synthetic.example", "Payload": "GET / HTTP/1.1",
                   "isPassON": False, "ExpireDate": "2099-01-01"}
        encoded = mod.encode_stm(profile)
        self.assertEqual(mod.decode_profile(encoded)["Server"],
                         "synthetic.example")
        self.assertEqual(mod.decode("stm://" + encoded)["Payload"],
                         "GET / HTTP/1.1")
        self.assertEqual(mod.decode(encoded.encode())["Server"],
                         "synthetic.example")

    def test_stm_catalog_body_opens_and_strips_apis(self):
        mod = load_decoder("STM_TUNNEL", "stm_tunnel")
        doc = {"Servers": [{"Name": "S1"}], "Tweaks": [{"Name": "T1"}],
               "Version": "9.9", "DefUpdateURL": "https://update.invalid/",
               "updater": "https://update.invalid/", "Banner_ID": "x"}
        body = base64.b64encode(
            mod.mode_encrypt(5, json.dumps(doc).encode()))
        out = mod.decode(body)
        self.assertEqual(out["Version"], "9.9")
        self.assertNotIn("DefUpdateURL", out)
        self.assertNotIn("updater", out)
        self.assertNotIn("Banner_ID", out)

    def test_crissenhz_relabels_teamhz_bundle_complete(self):
        # Synthetic paired bundle via the TeamHz container chain is
        # covered by test_teamhz_plus; here pin the wrapper contract
        # with a monkeypatched TeamHz decode (no vendor network).
        folder = ROOT / "decoders/Python/apps/CrissenHz_Servers"
        sys.path.insert(0, str(ROOT))
        spec = importlib.util.spec_from_file_location(
            "cat164_crissenhz", folder / "server_catalog_decoder.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        fake = {"provider": "teamhz-plus", "complete": True,
                "catalogs": {"servers": {"Version": "396",
                                         "Servers": [{"Name": "S"}]},
                             "users": {"Version": "406", "Usuarios": [{}]}},
                "decryptionStatus": {"complete": False,
                                     "unresolvedFields": 98,
                                     "locations": []}}
        mod._teamhz_decode_catalog = lambda data: json.loads(json.dumps(fake))
        out = json.loads(mod.run(b"synthetic-bundle"))
        self.assertEqual(out["provider"], "crissenhz-servers")
        # CAT 168: GenCompat field layer open; a bundle with no sealed
        # values left is complete (98/98 live, see test_cat168_crissenhz).
        self.assertNotIn("decryptionStatus", out)
