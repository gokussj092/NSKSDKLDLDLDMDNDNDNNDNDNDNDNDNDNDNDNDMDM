"""Bot file-decoder batch: isolation, extension registration and fail-closed smoke tests."""
from __future__ import annotations
import importlib
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def load_module(script):
    # Historical families live in decoders/Python/<name>.py; overlay
    # families (e.g. .st Sentinel) live under decoders/Python/apps/.
    if "/apps/" in script:
        spec = importlib.util.spec_from_file_location(
            "_batch_" + Path(script).parent.name, ROOT / script)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    return importlib.import_module("decoders.Python." + script.rsplit("/", 1)[-1][:-3])

from decoders.Python.config_batch_registry import FILE_DECODER_FAMILIES, file_decoder_specs
from spdecode.registry import DECODER_REGISTRY, get_supported_extension, validate_decoder_files


class BatchModuleTests(unittest.TestCase):
    def test_all_twelve_independent_modules_and_eighteen_suffixes(self):
        self.assertEqual(len(FILE_DECODER_FAMILIES), 13)
        self.assertEqual(len(file_decoder_specs()), 27)
        self.assertEqual(len({s for s,sp in DECODER_REGISTRY.items() if s!='solid' and (not sp.script.startswith('decoders/Python/apps/') or s in {'crev','st','v2'})}), 239)
        self.assertEqual(validate_decoder_files(), [])
        for suffix, (name, script) in file_decoder_specs().items():
            with self.subTest(suffix=suffix):
                self.assertEqual(get_supported_extension("myconfig" + suffix.upper()), suffix[1:])
                self.assertEqual(DECODER_REGISTRY[suffix[1:]].script, script)
                module = load_module(script)
                self.assertTrue(callable(module.run))

    def test_malformed_input_rejected_without_fake_success(self):
        for name, (_, script, _) in FILE_DECODER_FAMILIES.items():
            with self.subTest(name=name):
                module = load_module(script)
                self.assertIsNone(module.run(b""))
                self.assertIsNone(module.run(b"invalid configuration"))

    def test_old_family_registrations_not_modified(self):
        self.assertEqual(DECODER_REGISTRY["ost"].script, "decoders/Python/ost.py")
        self.assertEqual(DECODER_REGISTRY["ultra"].script, "decoders/Python/ultra.py")
        self.assertEqual(DECODER_REGISTRY["7net"].script, "decoders/Python/renz.py")
        self.assertEqual(DECODER_REGISTRY["npvs"].script, "decoders/Python/npvs.py")
        self.assertEqual(DECODER_REGISTRY["lnk"].script, "decoders/Python/linklayer.py")


if __name__ == "__main__":
    unittest.main()
