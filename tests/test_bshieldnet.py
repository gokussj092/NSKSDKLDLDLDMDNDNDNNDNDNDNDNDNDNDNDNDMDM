"""B SHIELD NET 2.9 cloud catalog: synthetic fixtures through the real worker.

The catalog reuses the shared RENZ route (decoders/Python/renz.py)
with EXPLICIT dispatch to the existing profile ``bshield`` -- the
profile, the ``.bshield`` suffix and the ``bshieldnet://`` /
``bshield://`` schemes were already registered in ``renz.py`` (no
new profile, no new key material). Fixtures are built with the
inverse generator in ``bshieldnet.py`` (``encrypt_profile``), which
is verified byte-identical against the live blob. All values are
fictitious (test.invalid); no live catalog bytes or decrypted
credentials are stored here.

File/text coverage adapts the 8 round-trip tests of the deliverable
(``~/workspace/catalogs/bshieldnet/tests/``): the explicit dispatch
is exercised here through ``file_decoder.run`` /
``file_decoder.decode_text``, the canonical C0 file route
(``decode_file('bshield', ...)``) and the ``text_bridge.dispatch``
end-to-end route.

The live catalog (Version 7.34, 90 servers, 792 networks,
4,891/4,891 inner fields open with the generic recursive scan,
0 sealed) is VERIFIED_REAL, revalidated 2026-12-18 against the
received Play APKS 2.9/code 29 (repetition of the integrated
build, live blob byte-identical to 2026-11-24); files and texts
stay VERIFIED_SYNTHETIC until a real ``.bshield`` export or a
real ``bshieldnet://`` link is supplied.
"""
import base64
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

from decoders.Python.apps.BShieldNet import bshieldnet, codec, file_decoder
from decoders.Python.apps.BShieldNet import server_catalog_decoder as catalog
from decoders.Python import renz
from cloud.workers.python.engine import decode_file, decode_provider_catalog
from cloud.workers.python.text_bridge import dispatch as text_dispatch

ROOT = Path(__file__).resolve().parents[1]
GOLDEN = json.loads((ROOT / "tests/golden/bshieldnet_catalog_vectors.json").read_text())
GOLDEN_RAW = GOLDEN["catalog"].encode("utf-8")
GOLDEN_EXPECTED = GOLDEN["expected"]

# Synthetic profile: fictitious values only (test.invalid / test-user).
TEST_PROFILE = {
    "Version": "7.34",
    "Servers": [{
        "Name": "TEST SERVER",
        "ServerIPHost": "test.invalid",
        "Subname": "Test",
        "OpenVPNTCPPort": "1194",
        "OpenVPNSSLPort": "443",
        "Protocol": 0,
        "flag": "mx",
        "Username": "test-user",
        "Password": "test-pass",
    }],
    "Networks": [{
        "Name": "TEST PAYLOAD",
        "SNIHost": "test.invalid",
        "Payload": "GET / HTTP/1.1[crlf]Host: test.invalid[crlf][crlf]",
        "ServerProtocol": 0,
        "TunnelType": 7,
    }],
}

RAW = bshieldnet.encrypt_profile(TEST_PROFILE)
EXPECTED = TEST_PROFILE


def _encrypt_with_profile(profile: str, config: dict) -> bytes:
    """Same outer envelope as bshieldnet.encrypt_profile, other profile."""
    data = json.dumps(config, ensure_ascii=False).encode("utf-8")
    spec = renz.RENZ_KEYS[profile]
    key = hashlib.sha256(spec["KEY_SEED"]).digest()[:16]
    transformed = bytes((b + 2) & 255 for b in data)
    blob = bshieldnet._xxtea_encrypt_custom(transformed, key)
    cipher = AES.new(key, AES.MODE_CBC, iv=spec["IV"])
    return base64.b64encode(cipher.encrypt(pad(blob, 16)))


# --- Synthetic inner-field encryptors (modes 1 and 2) ---------------------
import struct as _struct

_M = renz.RENZ_KEYS["bshield"]
_HKDF16 = renz.renz_generate_hkdf_key(_M["KEY_SEED"], _M["FIXED_SALT"])
_HKDF32 = renz.renz_generate_hkdf32_key(_M["KEY_SEED"], _M["FIXED_SALT"])
_PBKDF32 = hashlib.pbkdf2_hmac(
    "sha256", _M["KEY_SEED"], _M["FIXED_SALT"], 100000, 32)
_C240 = 0x1BD11BDAA9FC1A22
_TF_ROT = [[14, 16], [52, 57], [23, 40], [5, 37],
           [25, 33], [46, 12], [58, 22], [32, 32]]
_TF_PERM = [0, 3, 2, 1]
_M64 = (1 << 64) - 1


def _tf_encrypt_block(key32, tweak, block32):
    k = list(_struct.unpack("<4Q", key32))
    k.append(_C240 ^ k[0] ^ k[1] ^ k[2] ^ k[3])
    t = [tweak[0], tweak[1], tweak[0] ^ tweak[1]]
    sk = [[k[s % 5], (k[(s + 1) % 5] + t[s % 3]) & _M64,
           (k[(s + 2) % 5] + t[(s + 1) % 3]) & _M64,
           (k[(s + 3) % 5] + s) & _M64] for s in range(19)]
    v = list(_struct.unpack("<4Q", block32))
    v = [(v[i] + sk[0][i]) & _M64 for i in range(4)]
    for r in range(72):
        r0, r1 = _TF_ROT[r % 8]
        y0 = (v[0] + v[1]) & _M64
        y1 = (((v[1] << r0) | (v[1] >> (64 - r0))) & _M64) ^ y0
        y2 = (v[2] + v[3]) & _M64
        y3 = (((v[3] << r1) | (v[3] >> (64 - r1))) & _M64) ^ y2
        v = [y0, y1, y2, y3]
        v = [v[_TF_PERM[i]] for i in range(4)]
        if (r + 1) % 4 == 0:
            s_ = (r + 1) // 4
            v = [(v[i] + sk[s_][i]) & _M64 for i in range(4)]
    return _struct.pack("<4Q", *v)


def _encrypt_mode1(text):
    ct = AES.new(_HKDF16, AES.MODE_CBC, _M["IV"]).encrypt(
        pad(text.encode("utf-8"), 16))
    blob = ct + b"\x00" * ((32 - len(ct) % 32) % 32)
    out = b"".join(
        _tf_encrypt_block(_HKDF32, (i, i * 64), blob[i * 32:(i + 1) * 32])
        for i in range(len(blob) // 32))
    return base64.b64encode(out).decode("ascii"), ct


def _encrypt_mode2(text):
    iv = b"\x01" * 16
    ct = AES.new(_PBKDF32, AES.MODE_CBC, iv).encrypt(
        pad(text.encode("utf-8"), 16))
    blob = iv + ct
    return base64.b64encode(
        bshieldnet._xxtea_encrypt_custom(blob, _PBKDF32)).decode("ascii")


class BShieldNetCatalogTests(unittest.TestCase):
    def test_synthetic_catalog_codec_cli_and_isolated_worker(self):
        self.assertEqual(json.loads(catalog.run(RAW)), EXPECTED)
        result = decode_provider_catalog("bshield-net", RAW)
        self.assertEqual(result["structuredJson"], EXPECTED)
        self.assertEqual(json.loads(result["rawText"]), EXPECTED)
        self.assertFalse(result["isPartial"])
        path = ROOT / "decoders/Python/apps/BShieldNet/server_catalog_decoder.py"
        proc = subprocess.run(
            [sys.executable, str(path), "--stdin"], input=RAW,
            cwd="/tmp", capture_output=True, check=True)
        self.assertEqual(json.loads(proc.stdout), EXPECTED)

    def test_golden_vector_opens_through_codec(self):
        self.assertEqual(json.loads(catalog.run(GOLDEN_RAW)), GOLDEN_EXPECTED)

    def test_result_has_no_download_api_or_script_paths(self):
        rendered = catalog.run(RAW)
        for forbidden in ("raw.githubusercontent.com/snapb", "B-SHIELD-NET-2026",
                          "decoders/Python/", '"script":', "source_script",
                          "privateKey"):
            self.assertNotIn(forbidden, rendered)
        doc = json.loads(rendered)
        self.assertEqual(sorted(doc.keys()), sorted(
            ["Version", "Servers", "Networks"]))

    def test_file_round_trip_canonical_renz(self):
        self.assertEqual(json.loads(file_decoder.run(RAW))["config"], TEST_PROFILE)
        self.assertEqual(
            json.loads(file_decoder.run(
                ("bshieldnet://" + RAW.decode("ascii")).encode("utf-8")))["config"],
            TEST_PROFILE)
        self.assertEqual(
            json.loads(file_decoder.run(
                ("BSHIELDNET://" + RAW.decode("ascii")).encode("utf-8")))["config"],
            TEST_PROFILE)
        # Canonical C0 file route: .bshield -> decoders/Python/renz.py.
        self.assertEqual(decode_file("bshield", RAW)["structuredJson"]["config"],
                         TEST_PROFILE)
        with self.assertRaises(codec.DecodeError):
            file_decoder.run(b"AAAAAAAAAAAAAAAAAAAAAA==")
        with self.assertRaises(codec.DecodeError):
            file_decoder.run(b"")

    def test_text_link_round_trip_canonical_renz(self):
        payload = RAW.decode("ascii")
        for scheme in ("bshieldnet://", "bshield://"):
            link = scheme + payload
            parsed = json.loads(file_decoder.decode_text(link))
            self.assertEqual(parsed["application"], "RENZ / BSHIELD")
            self.assertEqual(parsed["protocol"], scheme)
            self.assertEqual(parsed["config"], TEST_PROFILE)
            self.assertEqual(json.loads(text_dispatch(link)), parsed)
            self.assertEqual(
                json.loads(file_decoder.decode_text(scheme.upper() + payload))["config"],
                TEST_PROFILE)
            self.assertEqual(
                json.loads(text_dispatch(scheme.upper() + payload))["config"],
                TEST_PROFILE)
            self.assertEqual(
                json.loads(file_decoder.run(link.encode("utf-8")))["config"],
                TEST_PROFILE)
        for bad in ("bshieldnet://AAAAAAAAAAAAAAAAAAAAAA==",
                    "bshield://AAAAAAAAAAAAAAAAAAAAAA==",
                    "bshieldnet://" + _encrypt_with_profile("7net", TEST_PROFILE).decode("ascii"),
                    "vless://" + payload):
            with self.subTest(bad=bad[:22]):
                self.assertIsNone(file_decoder.decode_text(bad))
                self.assertIsNone(text_dispatch(bad))
        self.assertIsNone(file_decoder.decode_text("bshieldnet://"))
        self.assertIsNone(file_decoder.decode_text("bshield://"))
        self.assertIsNone(file_decoder.decode_text(""))


    def test_generic_scan_modes_future_sealed_and_lookalikes(self):
        mode1, _ct = _encrypt_mode1("sni.test.invalid")
        doc = {
            "Version": "7.34",
            "Servers": [{
                "FutureField": bshieldnet.encrypt_text("future.example"),
                "ServerIPHost": mode1,
                "Username": _encrypt_mode2("test-user"),
                "Payload": base64.b64encode(bytes(range(48))).decode("ascii"),
                "PubKey": "a" * 64,
                "Port": "8080",
                "UUID": "123e4567-e89b-12d3-a456-426614174000",
                "Empty": "",
            }],
            "Networks": [{"Name": bshieldnet.encrypt_text("TEST")}],
        }
        opened, stats = codec.decode_fields(doc)
        server = opened["Servers"][0]
        self.assertEqual(server["FutureField"], "future.example")
        self.assertEqual(server["ServerIPHost"], "sni.test.invalid")
        self.assertEqual(server["Username"], "test-user")
        # Sealed stays encoded and is reported by location only.
        self.assertEqual(server["Payload"], doc["Servers"][0]["Payload"])
        self.assertEqual(stats["locations"], 5)
        self.assertEqual(stats["decoded"], 4)
        self.assertEqual(stats["failed"], 1)
        self.assertEqual(stats["failed_fields"], ["Servers[0].Payload"])
        # Plain lookalikes are untouched and never sealed.
        self.assertEqual(server["PubKey"], "a" * 64)
        self.assertEqual(server["Port"], "8080")
        self.assertEqual(server["UUID"],
                         "123e4567-e89b-12d3-a456-426614174000")
        # Catalog wrapper reports the sealed field, data only.
        catalog_doc = json.loads(catalog.run(
            bshieldnet.encrypt_profile(doc)))
        self.assertEqual(catalog_doc["decryptionStatus"], {
            "complete": False, "unresolvedFields": 1,
            "locations": ["Servers[0].Payload"]})

    def test_mode1_ciphertext_ending_in_zero_still_opens(self):
        # Regression: the lax shared speciale strips every trailing
        # zero and left Networks[601].Payload sealed live. Find a
        # synthetic plaintext whose AES ciphertext ends in 0x00.
        for suffix in range(10000):
            text = "payload-%d.test.invalid" % suffix
            enc, ct = _encrypt_mode1(text)
            if ct[-1] == 0:
                break
        else:  # pragma: no cover
            self.fail("no zero-ending ciphertext found")
        self.assertEqual(codec.decode_special(enc), text)
        opened, stats = codec.decode_fields({"Payload": enc})
        self.assertEqual(opened["Payload"], text)
        self.assertEqual(stats["failed"], 0)

    def test_manifest_and_registries_revalidated(self):
        manifest = json.loads((ROOT / "decoders/Python/apps/BShieldNet"
                               / "manifest.json").read_text())
        self.assertEqual(manifest["package"], "xyz.bshieldnet.org")
        self.assertEqual(manifest["versionCode"], 29)
        self.assertEqual(manifest["catalog"]["remoteVersion"], "7.34")
        self.assertEqual(manifest["catalog"]["remoteServersObserved"], 90)
        self.assertEqual(manifest["catalog"]["remoteNetworksObserved"], 792)
        self.assertFalse(manifest["files"]["realExportSupplied"])
        formats = json.loads((ROOT / "cloud/web/content"
                              / "file-formats.json").read_text())["formats"]
        self.assertEqual(len(formats), 329)
        self.assertIn("bshield", [f["suffix"] for f in formats])
        supplied = json.loads((ROOT / "cloud/web/content"
                               / "supplied-integrations.json")
                              .read_text())["apps"]
        self.assertEqual(len(supplied), 108)
        self.assertNotIn("bshield-net", [a["id"] for a in supplied])

    def test_corruption_rejects_entire_catalog(self):
        no_servers = dict(json.loads(json.dumps(EXPECTED)))
        del no_servers["Servers"]
        no_networks = dict(json.loads(json.dumps(EXPECTED)))
        no_networks["Networks"] = []
        for invalid in (b"", b"<html/>", RAW[:-5],
                        bshieldnet.encrypt_profile(no_servers),
                        bshieldnet.encrypt_profile(no_networks),
                        _encrypt_with_profile("7net", json.loads(json.dumps(EXPECTED)))):
            with self.subTest(length=len(invalid)):
                with self.assertRaises(codec.DecodeError):
                    catalog.run(invalid)
        with self.assertRaises(codec.DecodeError):
            catalog._NoRedirect().redirect_request(None, None, None, None, None, None)


if __name__ == "__main__":
    unittest.main()
