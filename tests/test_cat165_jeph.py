import base64, json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "decoders/Python/apps/Jeph_BF_VPN"))
import jeph_bf_vpn as m

def pack(o, name="Test"):
    return "jpt://" + base64.b64encode(json.dumps(o).encode()).decode() + "#" + name

def test_catalog_complete():
    cat = m.decode_catalog()
    assert len(cat["servers"]) == 2
    for s in cat["servers"]:
        assert s["decoded"]["type"] == "VLESS" and s["decoded"]["port"] == 443
        assert len(s["decoded"]["id"]) == 36 and s["decoded"]["params"]["security"] == "tls"

def test_file_text_envelope():
    env = {"v":1,"s":{"name":"T1","type":"vless","raw":"vless://11111111-2222-3333-4444-555555555555@example.com:443?type=ws&security=tls&sni=a.example.com#T1"},
           "exp":123,"hw":["JEPH-AAAAAAAA"],"hide":True,"pw":m._h("secret"),"msg":"","cmsg":"hi"}
    doc = m.decode(pack(env).encode())
    assert doc["s"]["decoded"]["host"] == "example.com" and doc["hide"] is True
    assert m.decode(pack(env), password="secret")["exp"] == 123
    try:
        m.decode(pack(env), password="bad"); assert False
    except m.JephDecodeError as e:
        assert e.code == "AUTH_FAILED"

def test_ssh_direct_and_multi():
    ssh = {"ns":"ns.example.com","dns":"8.8.8.8","key":"K","host":"1.2.3.4","pssh":"22","pdns":"53","user":"u","pass":"p"}
    assert m.decode(pack(ssh))["pass"] == "p"
    assert m.decode(pack(ssh) + "\n" + pack(ssh))["count"] == 2
    for bad in ["", "https://x", "jpt://!!!", pack({"v":2})]:
        try:
            m.decode(bad); assert False, bad
        except m.JephDecodeError:
            pass
