import base64, importlib.util, json, os, pathlib
ROOT = pathlib.Path(__file__).resolve().parents[1]
APP = ROOT / "decoders/Python/apps/MehafVPN"
def load(name):
    spec = importlib.util.spec_from_file_location(name, APP / f"{name}.py")
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m
cat = load("MehafVPN"); files = load("MehafVPN_archivos")

def test_manifest_and_supplied_connected():
    man = json.loads((APP / "manifest.json").read_text())
    assert man["package"] == "vpn.jx.udpstrong" and man["versionCode"] == 15
    assert man["catalog"]["liveVerified"] and man["catalog"]["liveServers"] == 38
    assert man["catalog"]["liveNetworks"] == 758 and man["textPrefixes"] == []
    sup = json.loads((ROOT / "cloud/web/content/supplied-integrations.json").read_text())
    item = next(a for a in sup["apps"] if a["id"] == "mehaf-vpn")
    assert item["catalogState"] == "CONNECTED" and item["catalogModule"] == "MehafVPN.py"
    assert item["fileModule"] == "MehafVPN_archivos.py"
    assert item["requests"][0]["url"] == "https://strongteam.co/api/mehaf/"
    assert item["requests"][0]["body"] == "hash=xsandokUpdateMehafx"

def test_icon_192():
    data = (ROOT / "cloud/web/public/server-vpn-icons/mehaf-vpn.png").read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    assert int.from_bytes(data[16:20], "big") == 192
    assert int.from_bytes(data[20:24], "big") == 192

def test_file_forms_roundtrip():
    profile = {"Name": "Test", "TunnelType": "SSH", "SNI": "example.com",
               "Payload": "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"}
    plain = json.dumps(profile).encode()
    blob_a = files._encrypt_transport(plain, os.urandom(16), os.urandom(12))
    doc, key = files.decode_with_key(blob_a)
    assert key == "TRANSPORT" and doc == profile
    blob_b = files._encrypt_blob(plain, files.KEY_DO, os.urandom(16), os.urandom(12))
    doc, key = files.decode_with_key(blob_b)
    assert key == "DO" and doc == profile

def test_catalog_envelope_roundtrip():
    doc0 = {"Version": "9.99", "Servers": [{"Name": "S"}], "Networks": [{"Name": "N"}]}
    inner = cat._encrypt_blob(json.dumps(doc0).encode(), cat.KEY_TRANSPORT, os.urandom(16), os.urandom(12))
    blob = inner[:3] + "x" + inner[3:]
    assert cat.decode(blob) == doc0
