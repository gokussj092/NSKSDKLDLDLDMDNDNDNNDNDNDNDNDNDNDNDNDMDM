"""Synthetic JDK fixtures and real isolated worker contract for AboWaged 1.0.

Revalidated 2026-12-18 (CAT 143 base, repetition of the integrated build):
generic recursive field scan, result-only JSON (no download APIs / ad IDs),
sealed fields reported in decryptionStatus instead of false success.
"""
from __future__ import annotations
import base64
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from decoders.Python.apps.AboWaged_VPN import codec, file_decoder, server_catalog_decoder as catalogs

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"cloud/workers/python"))
FIXTURE=json.loads((ROOT/"tests/golden/abowaged_vectors.json").read_text())


class AboWagedTests(unittest.TestCase):
    def test_independent_jdk_cbc_and_cfb_vectors(self):
        for v in FIXTURE["primitives"]:
            with self.subTest(method=v["method"],length=len(v["plain"])):
                method=codec.decrypt_j if v["method"]=="J" else codec.decrypt_f
                self.assertEqual(method(v["cipher"]),v["plain"])

    def test_normal_and_custom_password_profiles_need_no_external_password(self):
        for v in FIXTURE["files"]:
            actual=json.loads(file_decoder.run(v["cipher"].encode()))
            self.assertEqual(actual,v["expected"])
            self.assertEqual(actual["isPassON"],v["name"]=="locked")
            self.assertIsInstance(actual["Server"],str)
            self.assertEqual(json.loads(actual["Server"])["SSHHost"],"synthetic SSHHost é\n")

    def test_complete_catalog_and_unknown_fields(self):
        v=FIXTURE["catalog"]
        actual,stats=codec.decode_catalog_with_stats(v["cipher"].encode())
        # Result-only: download APIs / ad IDs never leave the decoder.
        expected={k:val for k,val in v["expected"].items()
                  if k not in codec.DROP_KEYS}
        self.assertEqual(actual,expected)
        for key in codec.DROP_KEYS:
            self.assertNotIn(key,actual)
        self.assertEqual(stats["failed"],0)
        self.assertNotIn("decryptionStatus",actual)
        self.assertEqual(actual["unknown"]["Payload"],"ordinary Base64: YWJjZA==")
        self.assertEqual(actual["Servers"][0]["unknown"]["Password"],"untouched")
        self.assertIsNone(actual["Servers"][0]["WebPass"])

    def test_generic_scan_opens_unknown_envelope_and_keeps_plain_flag(self):
        # No whitelist: an envelope under an unknown key opens; the plain
        # Base64-looking Tweaks Flag "noob" is data, not a sealed field.
        envelope=FIXTURE["primitives"][0]["cipher"]
        plain=FIXTURE["primitives"][0]["plain"]
        doc={"Servers":[{"Name":"s","Flag":"noob","mystery":{"deep":[envelope]}}],
             "Tweaks":[{"Name":"t","Flag":"noob"}]}
        actual,stats=codec.scan_fields(doc,("J",))
        self.assertEqual(actual["Servers"][0]["mystery"]["deep"],[plain])
        self.assertEqual(actual["Servers"][0]["Flag"],"noob")
        self.assertEqual(actual["Tweaks"][0]["Flag"],"noob")
        self.assertEqual((stats["decoded"],stats["failed"]),(1,0))

    def test_sealed_catalog_field_is_reported_not_complete(self):
        doc={"Version":"9.9","Tweaks":[],
             "Servers":[{"Name":"s","SSHHost":"AAAAAAAAAAAAAAAAAAAAAA=="}]}
        cipher=_xxtea_catalog(json.dumps(doc).encode())
        actual,stats=codec.decode_catalog_with_stats(cipher)
        self.assertEqual(actual["Servers"][0]["SSHHost"],
                         "AAAAAAAAAAAAAAAAAAAAAA==")
        self.assertEqual(actual["decryptionStatus"],{
            "complete":False,"unresolvedFields":1,
            "locations":["Servers[0].SSHHost"]})
        self.assertEqual((stats["decoded"],stats["failed"]),(0,1))
        bundle=json.loads(catalogs.run(catalogs.pack_catalogs(
            cipher,FIXTURE["udp"]["cipher"].encode())))
        self.assertFalse(bundle["complete"])
        self.assertEqual(bundle["decryptionStatus"]["locations"],
                         ["catalogs.servers.Servers[0].SSHHost"])

    def test_complete_udp_with_utf16_surrogate_pair(self):
        v=FIXTURE["udp"]
        self.assertEqual(codec.decode_udp(v["cipher"].encode()),v["expected"])
        self.assertEqual(codec._decimal_chars("65,-1,"),"A\uffff")
        for invalid in ("",",", "1,,2", " 65", "2147483648", "65,x"):
            with self.assertRaises(ValueError):codec._decimal_chars(invalid)

    def test_both_sources_are_required_in_bundle(self):
        a=FIXTURE["catalog"]["cipher"].encode();b=FIXTURE["udp"]["cipher"].encode()
        packed=catalogs.pack_catalogs(a,b)
        servers={k:val for k,val in FIXTURE["catalog"]["expected"].items()
                 if k not in codec.DROP_KEYS}
        expected={"provider":"abowaged-vpn","complete":True,"catalogs":{
            "servers":servers,"udp":FIXTURE["udp"]["expected"]}}
        self.assertEqual(json.loads(catalogs.run(packed)),expected)
        bundle=json.loads(packed);del bundle["catalogs"]["udp"]
        with self.assertRaises(ValueError):catalogs.run(json.dumps(bundle).encode())
        bundle=json.loads(packed);bundle["catalogs"]["udp"]="not base64"
        with self.assertRaises(ValueError):catalogs.run(json.dumps(bundle).encode())

    def test_ciphers_and_schemas_are_not_interchangeable(self):
        with self.assertRaises(ValueError):codec.decode_file(FIXTURE["catalog"]["cipher"].encode())
        with self.assertRaises(ValueError):codec.decode_catalog(FIXTURE["files"][0]["cipher"].encode())
        with self.assertRaises(ValueError):codec.decode_udp(b'[{"Servers":[]}]')
        for method in (codec.decrypt_j,codec.decrypt_f):
            with self.assertRaises(ValueError):method("YWJjZA==!")
        with self.assertRaises(ValueError):codec._fields({"Password":True},{"Password"},codec.decrypt_j)

    def test_input_json_and_output_limits(self):
        for data in (b"",b"<html>error</html>",b"https://attacker.invalid/",b"A"*(codec.MAX_BYTES+1)):
            with self.assertRaises(ValueError):codec.decode_catalog(data)
        for data in ('{"x":1,"x":2}','{"x":NaN}','{"x":1e999}','{"x":"\\ud800"}','['*70+'0'+']'*70):
            with self.assertRaises(ValueError):codec._json(data)
        with self.assertRaises(ValueError):codec.render("x"*(codec.MAX_BYTES+1))

    def test_cli_from_another_directory_and_stdin(self):
        script=ROOT/"decoders/Python/apps/AboWaged_VPN/file_decoder.py"
        v=FIXTURE["files"][1]
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder)/"synthetic.awg";p.write_text(v["cipher"])
            for argv,incoming in (([str(p)],None),(["-"],v["cipher"].encode())):
                result=subprocess.run([sys.executable,str(script),*argv],input=incoming,
                                      cwd=folder,capture_output=True,timeout=20)
                self.assertEqual(result.returncode,0)
                self.assertEqual(result.stderr,b"")
                self.assertEqual(json.loads(result.stdout),v["expected"])

    def test_isolated_workers_and_http_handler_preserve_complete_documents(self):
        from cloud.workers.python import engine,server
        from types import SimpleNamespace
        import io
        v=FIXTURE["files"][1]
        actual=engine.decode_file("awg",v["cipher"].encode())
        self.assertEqual(actual["structuredJson"],v["expected"])
        self.assertFalse(actual["isPartial"])
        bundle=catalogs.pack_catalogs(FIXTURE["catalog"]["cipher"].encode(),FIXTURE["udp"]["cipher"].encode())
        body=json.dumps({"providerId":"abowaged-vpn","dataBase64":base64.b64encode(bundle).decode()}).encode()
        replies=[]
        fake=SimpleNamespace(path="/internal/v1/decode/import/server-vpn",headers={"Content-Length":str(len(body))},
                             rfile=io.BytesIO(body),_authorized=lambda:True,
                             _json=lambda status,body:replies.append((status,body)))
        server.WorkerHandler.do_POST(fake)
        self.assertEqual(replies[0][0],200)
        actual=replies[0][1]
        self.assertEqual(actual["structuredJson"],json.loads(catalogs.run(bundle)))
        self.assertEqual(json.loads(actual["rawText"]),actual["structuredJson"])
        self.assertFalse(actual["isPartial"])

    def test_bot_extension_has_a_dedicated_source(self):
        from spdecode.registry import get_decoder,get_supported_extension
        self.assertEqual(get_supported_extension("EXAMPLE.AWG"),"awg")
        self.assertTrue(get_decoder("awg").script.endswith("apps/AboWaged_VPN/file_decoder.py"))


def _xxtea_catalog(data: bytes) -> bytes:
    """Inverse of codec.decrypt_catalog_bytes, for synthetic fixtures."""
    words=(len(data)+7)//4
    values=list(struct.unpack(f"<{words}I",data.ljust(words*4,b"\0")))
    values[-1]=len(data)
    key=struct.unpack("<4I",codec.CATALOG_KEY); mask=0xffffffff
    total=0; z=values[-1]
    def mx(y,z,position,e,total):
        return ((((z>>5)^(y<<2))+((y>>3)^(z<<4)))^
                ((total^y)+(key[(position&3)^e]^z)))&mask
    for _ in range(6+52//words):
        total=(total+codec.CATALOG_DELTA)&mask; e=(total>>2)&3
        for position in range(words-1):
            y=values[position+1]
            values[position]=(values[position]+mx(y,z,position,e,total))&mask
            z=values[position]
        values[-1]=(values[-1]+mx(values[0],z,words-1,e,total))&mask
        z=values[-1]
    return base64.b64encode(struct.pack(f"<{words}I",*values))


if __name__=="__main__":unittest.main()
