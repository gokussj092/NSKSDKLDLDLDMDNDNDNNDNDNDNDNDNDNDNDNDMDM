"""HTTP Injector Lite (.ehil) container fallback + version-gated alphabet.

Synthetic-only tests for the batch 25 patch to
decoders/Python/HTTPINJECTORLITE.py. No real sample, no real credential,
no live host: every fixture is built here with an encoder that mirrors
the decoder's inverse, using the decoder's own fixed keys.

Covered:
  (a) well-formed envelope file decodes (strict-path regression);
  (b) magic-less file, payload at offset 0, decodes with the patch and
      returns None with the UNPATCHED decoder (negative control);
  (c) magic-less file with a 40-byte prefix (payload at offset 40)
      decodes with the patch (plus offset 41 as an extra sub-case);
  (d) version-gated inner fields: configVersionCode 5000 decodes fields
      encoded with the bot-default (legacy) alphabet, 20000 decodes
      fields encoded with the repo alphabet, and each version with the
      other alphabet does NOT decode to the plaintext;
  (e) garbage input still returns None;
  (f) the repo golden fixture tests/golden/expected/ehil-aescbc-double.txt
      is unchanged: the mirrored encoder reproduces the manifest's
      frozen input SHA-256 and run() output equals the golden text.

The unpatched-decoder control in (b) needs the pristine decoder copy.
Point EHIL_PRISTINE_COPY at it (a copy of
decoders/Python/HTTPINJECTORLITE.py at the pre-patch head); when the
variable is unset that single sub-assertion is skipped with a clear
message, and the strict-path assertion (the envelope parser itself
rejects the magic-less file) still proves the gap.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from Crypto.Cipher import AES  # noqa: E402
from Crypto.Util.Padding import pad  # noqa: E402
from decoders.Python.HTTPINJECTORLITE import (  # noqa: E402
    HTTPInjectorLiteConstants as Consts,
    HTTPInjectorLiteDecryptor as Decryptor,
    run as decode_ehil,
)

GOLDEN = ROOT / "tests" / "golden"
GOLDEN_TEXT = GOLDEN / "expected" / "ehil-aescbc-double.txt"
MANIFEST = GOLDEN / "manifest.json"

SALT = "EVZJNI"
HOST_PLAINTEXT = "example.org"  # RFC 2606 reserved domain, synthetic only
GOLDEN_PROFILE = {"configSalt": SALT, "profileName": "A23 synthetic", "serverPort": 443}


def _aes_cbc_encrypt(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    return AES.new(key, AES.MODE_CBC, iv).encrypt(pad(plaintext, 16))


def _build_layer1(profile: dict) -> bytes:
    """Mirror of the decoder's inverse: JSON -> layer-2 -> envelope -> layer-1.

    Same construction as the repo's own golden generator
    (tests/golden/a23_generators.py::ehil_bytes): layer-2 AES-CBC with the
    first layer-2 key/IV, standard base64, "prefix:" envelope, layer-1
    AES-CBC with the first layer-1 key/IV, PKCS#7 padding on both layers.
    """
    plain = json.dumps(profile, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    layer2 = _aes_cbc_encrypt(plain, Consts.LAYER_TWO_KEYS[0], Consts.IVS[0])
    envelope = b"prefix:" + base64.b64encode(layer2)
    return _aes_cbc_encrypt(envelope, Consts.LAYER_ONE_KEYS[0], Consts.IVS[0])


def _build_envelope_file(profile: dict) -> bytes:
    """Well-formed .ehil container: "ehil" magic + second string + payload."""
    layer1 = _build_layer1(profile)
    extra = b"synthetic"
    return (
        struct.pack(">H", 4) + b"ehil" + bytes(8)
        + struct.pack(">H", len(extra)) + extra + bytes(8)
        + struct.pack(">I", len(layer1)) + bytes(8) + layer1
    )


def _build_magicless_file(profile: dict, prefix_len: int = 0) -> bytes:
    """Magic-less file: arbitrary prefix bytes + raw layer-1 payload."""
    return bytes(prefix_len) + _build_layer1(profile)


def _encode_inner_field(plaintext: str, salt: str, alphabet: str) -> str:
    """Inverse of _decrypt_xor_layer: XOR with cyclic salt -> hex -> custom
    base64 (standard alphabet translated onto `alphabet`, "=" padding
    written as "?" as in the bot format) -> reversed string."""
    raw = plaintext.encode("utf-8")
    salt_bytes = salt.encode("utf-8")
    encrypted = bytes(
        value ^ salt_bytes[index % len(salt_bytes)]
        for index, value in enumerate(raw)
    )
    # The decoder drops zero-result XOR bytes, so a plaintext byte equal
    # to its salt byte at the same position cannot round-trip; refuse it.
    assert all(value != 0 for value in encrypted), "plaintext collides with salt"
    hex_ascii = encrypted.hex().encode("ascii")
    std_b64 = base64.b64encode(hex_ascii).decode("ascii")
    custom = std_b64.translate(
        str.maketrans(Consts.STANDARD_ALPHABET, alphabet)
    ).replace("=", "?")
    return custom[::-1]


def _load_pristine_decoder():
    """Load the unpatched decoder module, or return None when its copy
    is not available (EHIL_PRISTINE_COPY unset)."""
    path = os.environ.get("EHIL_PRISTINE_COPY")
    if not path:
        return None
    spec = importlib.util.spec_from_file_location(
        "pristine_httpinjectorlite", path
    )
    if spec is None or spec.loader is None:
        return None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class EhilFallbackTests(unittest.TestCase):
    def test_a_well_formed_envelope_decodes(self):
        data = _build_envelope_file(GOLDEN_PROFILE)
        parsed = Decryptor.decode_profile(data)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed["configSalt"], SALT)
        self.assertEqual(parsed["profileName"], "A23 synthetic")
        self.assertEqual(parsed["serverPort"], 443)

    def test_b_magicless_offset0_decodes_with_patch_not_without(self):
        data = _build_magicless_file(GOLDEN_PROFILE, prefix_len=0)
        # The strict envelope parser itself rejects the file: this is the
        # gate the patch removes, and it holds with or without the patch.
        self.assertIsNone(Decryptor._parse_container(data))
        # With the patch, the offset-0 fallback decodes it.
        parsed = Decryptor.decode_profile(data)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed["profileName"], "A23 synthetic")
        self.assertEqual(parsed["serverPort"], 443)
        # Negative control: the unpatched decoder must return None for
        # the same bytes (proves the gap and the fix).
        pristine = _load_pristine_decoder()
        if pristine is None:
            self.skipTest(
                "EHIL_PRISTINE_COPY unset: unpatched-decoder control skipped"
            )
        self.assertIsNone(pristine.HTTPInjectorLiteDecryptor.decode_profile(data))

    def test_c_magicless_prefixed_payload_decodes(self):
        for prefix_len, offset in ((40, 40), (41, 41)):
            with self.subTest(prefix_len=prefix_len):
                data = _build_magicless_file(GOLDEN_PROFILE, prefix_len=prefix_len)
                self.assertIsNone(Decryptor._parse_container(data))
                parsed = Decryptor.decode_profile(data)
                self.assertIsNotNone(parsed, f"payload at offset {offset} did not decode")
                assert parsed is not None
                self.assertEqual(parsed["profileName"], "A23 synthetic")
                self.assertEqual(parsed["serverPort"], 443)

    def test_d_version_gated_inner_fields(self):
        cases = (
            # (version, alphabet used to encode, expected host)
            (5000, Consts.CUSTOM_ALPHABET_LEGACY, HOST_PLAINTEXT),
            (20000, Consts.CUSTOM_ALPHABET, HOST_PLAINTEXT),
            (None, Consts.CUSTOM_ALPHABET_LEGACY, HOST_PLAINTEXT),
        )
        for version, alphabet, expected in cases:
            with self.subTest(version=version):
                profile = dict(GOLDEN_PROFILE)
                profile["profileName"] = "A23 synthetic versioned"
                if version is not None:
                    profile["configVersionCode"] = version
                profile["host"] = _encode_inner_field(HOST_PLAINTEXT, SALT, alphabet)
                parsed = Decryptor.decode_profile(_build_envelope_file(profile))
                self.assertIsNotNone(parsed)
                assert parsed is not None
                self.assertEqual(parsed["host"], expected)
        # Wrong alphabet for the version must NOT decode to the plaintext.
        mismatches = (
            (5000, Consts.CUSTOM_ALPHABET),
            (20000, Consts.CUSTOM_ALPHABET_LEGACY),
        )
        for version, alphabet in mismatches:
            with self.subTest(version=version, mismatch=True):
                profile = dict(GOLDEN_PROFILE)
                profile["configVersionCode"] = version
                profile["host"] = _encode_inner_field(HOST_PLAINTEXT, SALT, alphabet)
                parsed = Decryptor.decode_profile(_build_envelope_file(profile))
                self.assertIsNotNone(parsed)
                assert parsed is not None
                self.assertNotEqual(parsed["host"], HOST_PLAINTEXT)

    def test_e_garbage_returns_none(self):
        cases = [
            ("empty", b""),
            ("wrong-magic", b"\x00\x04invalid"),
            ("ascii-garbage", b"garbage-garbage!" * 4),
            ("byte-range", bytes(range(64))),
        ]
        for name, payload in cases:
            with self.subTest(case=name):
                self.assertIsNone(Decryptor.decode_profile(payload))
                self.assertIsNone(decode_ehil(payload))

    def test_f_golden_fixture_output_unchanged(self):
        data = _build_envelope_file(GOLDEN_PROFILE)
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        frozen = next(
            c for c in manifest["fixtureCaseDefinitions"]
            if c["id"] == "ehil-aescbc-double"
        )
        # The mirrored encoder reproduces the repo generator's input bytes.
        self.assertEqual(hashlib.sha256(data).hexdigest(), frozen["inputSha256"])
        expected = GOLDEN_TEXT.read_text(encoding="utf-8")
        actual = decode_ehil(data)
        self.assertIsNotNone(actual)
        self.assertEqual(actual, expected)
        self.assertEqual(
            hashlib.sha256(expected.encode("utf-8")).hexdigest(),
            frozen["expectedRawUtf8Sha256"],
        )


if __name__ == "__main__":
    unittest.main()
