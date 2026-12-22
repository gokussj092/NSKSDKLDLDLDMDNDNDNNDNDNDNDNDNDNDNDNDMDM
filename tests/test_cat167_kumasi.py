import base64, json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "decoders/Python/apps/Kumasi_VPN"))
import kumasi_vpn as kv

def catalog_blob():
    doc = {"version": kv._xor16("9.9"),
           "url_updater": kv._xor16("https://example.invalid/km.js"),
           "banner_id": kv._xor16("ca-app-pub-synthetic"),
           "Servers": [{"Name": "SSH 1", "SSHHost": kv._xor16("host.example"),
                        "Username": kv._xor16("user1"),
                        "Password": kv._xor16("pass1")}],
           "Tweaks": [{"Name": "T1", "Payload": kv._xor16("GET / HTTP/1.1")}]}
    return base64.b64encode(kv._xxtea_encrypt(json.dumps(doc).encode())).decode()

def kmv_blob():
    cfg = {"KUMASI_CONFIG": {
        "DeviceID": "synthetic-device", "ExpireDate": 1893456000000,
        "isPassON": True, "MyPass": "synthetic-pw", "TunnelType": 88,
        "Payload": base64.b64encode(base64.b64encode(b"GET / HTTP/1.1")).decode(),
        "V2RAYLink": base64.b64encode(base64.b64encode(b"vless://uuid@host.example:443#x")).decode(),
        "Server": json.dumps({"Name": "SSH 1",
                              "SSHHost": kv._xor16("uk.example"),
                              "Username": kv._xor16("user1")})}}
    raw = json.dumps(cfg).encode()
    return base64.b64encode(bytes((b - 18) & 0xFF for b in raw))

def test_catalog_complete_and_stripped():
    doc = kv.decode_catalog(catalog_blob())
    assert doc["version"] == "9.9"
    assert doc["Servers"][0]["SSHHost"] == "host.example"
    assert doc["Tweaks"][0]["Payload"] == "GET / HTTP/1.1"
    blob = json.dumps(doc)
    assert "url_updater" not in blob and "ca-app-pub" not in blob
    assert "decryptionStatus" not in doc

def test_kmv_roundtrip():
    doc = kv.decode(kmv_blob())
    cfg = doc["KUMASI_CONFIG"]
    assert cfg["Payload"] == "GET / HTTP/1.1"
    assert cfg["V2RAYLink"].startswith("vless://")
    assert cfg["MyPass"] == "synthetic-pw"
    assert cfg["Server"]["SSHHost"] == "uk.example"

def test_rejects_garbage():
    for bad in (b"", b"not-base64!!", base64.b64encode(b"{}")):
        try:
            kv.decode(bad)
        except Exception:
            pass
        else:
            raise AssertionError("accepted garbage")

if __name__ == "__main__":
    test_catalog_complete_and_stripped(); test_kmv_roundtrip(); test_rejects_garbage()
    print("3/3 OK")
