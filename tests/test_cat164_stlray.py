"""CAT 164 STLRAY 1.1.47/code47: honest partial, counts unchanged."""
import json, pathlib
ROOT = pathlib.Path(__file__).resolve().parents[1]
def load(p): return json.loads((ROOT/p).read_text())
def test_manifest_47_partial():
    m = load("decoders/Python/apps/STLRAY/manifest.json")
    assert (m["id"], m["package"]) == ("stlray-vpn", "com.stlray.thvpn")
    assert (m["versionName"], m["versionCode"]) == ("1.1.47", 47)
    assert m["partial"] is True and m["catalog"]["liveVerified"] is False
    assert "410" in m["catalog"]["notes"]
    assert m["files"]["realFileSampleVerified"] is False
def test_card_partial_label():
    s = (ROOT/"cloud/web/lib/server-vpn-catalog.mjs").read_text()
    assert '"stlray-vpn"' in s.split("PARTIAL_CATALOG_IDS")[1].split("]);")[0]
    assert "CATALOG_VERSION = 166" in s
def test_labels_47_no_36():
    for f in ("file-formats.json", "text-formats.json"):
        s = (ROOT/"cloud/web/content"/f).read_text()
        assert "STLRAY 1.1.47" in s and "STLRAY 1.1.36" not in s
def test_dossier_47():
    d = load("analysis/com.stlray.thvpn/47/MANIFEST.json")
    assert d["version_code"] == 47 and d["status"] == "PARTIAL_HONEST"
    assert d["counts"] == {"apps":214,"formats":348,"supplied":138,"text":151}
