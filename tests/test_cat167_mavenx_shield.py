import json, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..",
                                "decoders", "Python", "apps", "MavenX_Shield"))
import mavenx_shield as ms

# Synthetic catalog encrypted exactly like the app (outer
# AES-256-CBC/SHA-256("border004869AND"), fields
# AES-256-CBC/SHA-256(8 spaces), IV zero, Base64). No real data.
OUTER = ("roBWqNMOt9t25BfvOH72WOp7LxbZ/W0/oCgnO1I+cLNxVGISKDFw43Ofb0LV7RuxFuwOLdGKko082ymV6vtQz3gC7Ale0DhveU11FbpyCDbUJFxpulXb6ovVmVJAoyOvSxCrFJeaa+d6T4J5bKOv2tjDtp8P+Euj2Zqw5ZXmu6/E6/T+6Wv2SM2UdV67ValEIMsYPynBHwOAuK35kDkphty5fyp+z5lFrF4bwdaMqSFfbujjZF9fnNG1lsjpDFJOYcnNL+HGLiA890MgJei3VYulaujKVMOHY3HrrFMu+FXQ5YZspeZ/+iaoIfua7ZTioC9RFtxPEI/jvA2w83Yr/Aag4/NuHbU5jmwjtlwjNxjMkLR8TfuC0lIPxBhmsKMGu6qBZNvsktaDiFi178Sd3xdWR9NYJwS9OO7tm39zSw/j/Vb4g9egdGrksjuSe+nyaZ1Q1X91ImXpvk2VajYw3yurA6BGKI6X6C47/YtyUokSptD0AF21o3BJy0I1e5ddISAsJVDBGye+q50+ySEClBk3DO9b6Mipb6Jpmj/tVYUnwTI54CIM4mKmIUR3rKghQYsXK4abcAlR7PevvD6oTi8mVTLKmqr3do5WSgWuxKQ=")


class T(unittest.TestCase):
    def test_counts(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        supplied = json.load(open(os.path.join(
            root, "cloud/web/content/supplied-integrations.json")))
        self.assertEqual(len(supplied["apps"]), 150)
        entry = [a for a in supplied["apps"] if a["id"] == "mavenx-shield"]
        self.assertEqual(len(entry), 1)
        self.assertEqual(entry[0]["catalogState"], "CONNECTED")
        self.assertEqual(entry[0]["extensions"], [])
        self.assertEqual(entry[0]["textPrefixes"], [])
        self.assertEqual(entry[0]["requests"][0]["method"], "GET")
        self.assertIn("invent.kde.org", entry[0]["requests"][0]["url"])

    def test_catalog_complete(self):
        doc, stats = ms.decode_catalog(OUTER.encode())
        self.assertEqual(doc["Version"], "9.9.9")
        self.assertEqual(stats, {"servers": 1, "leaves": 13, "sealed": 0})
        self.assertTrue(doc["decryptionStatus"]["complete"])
        server = doc["Servers"][0]
        self.assertEqual(server["ServerHost"], "host.example.invalid")
        self.assertEqual(server["Username"], "synthetic-user")
        self.assertEqual(server["Password"], "synthetic-pass")
        self.assertEqual(server["SNI"], "sni.example.invalid")
        self.assertIn("example.invalid", server["Payload"])
        self.assertEqual(server["TunnelTypeName"], "ssl_sni_payload")

    def test_file_decode_same_body(self):
        doc = ms.decode(OUTER.encode())
        self.assertEqual(doc["Servers"][0]["ServerHost"],
                         "host.example.invalid")

    def test_field_ciphertext_vector(self):
        self.assertEqual(
            ms._open(ms._FIELD_PASSWORD,
                     "4cbdSD+te4xCIfsyLLpEvqErsUswFfcyBfvNxPhLSM4="),
            "host.example.invalid")

    def test_invalid_body_rejected(self):
        with self.assertRaises(ms.MavenXDecodeError):
            ms.decode_catalog(b"not base64!!")
        with self.assertRaises(ms.MavenXDecodeError):
            ms.decode_catalog(b"")


if __name__ == "__main__":
    unittest.main()
