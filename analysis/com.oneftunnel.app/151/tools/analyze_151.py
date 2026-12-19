#!/usr/bin/env python3
"""Static analysis 1FTunnel 0.7.25 build151 vs integrated 0.7.18/144 (CFG1 v1-v8).
No credentials, no network. Prints hashes, manifest, dex strings of interest."""
import hashlib, json, logging, re, sys, zipfile
logging.disable(logging.CRITICAL)
from androguard.core.apk import APK
from androguard.core.dex import DEX

APK_PATH = sys.argv[1] if len(sys.argv) > 1 else "1FTunnel-v0.7.25-build151.apk"
data = open(APK_PATH, "rb").read()
print("apk_size", len(data), "sha256", hashlib.sha256(data).hexdigest())
a = APK(APK_PATH)
print("package", a.get_package(), "versionName", a.get_androidversion_name(),
      "versionCode", a.get_androidversion_code(),
      "minSdk", a.get_min_sdk_version(), "targetSdk", a.get_target_sdk_version())
print("app_name", a.get_app_name())
print("permissions", sorted(a.get_permissions()))
print("activities", a.get_activities())
print("services", a.get_services())
print("receivers", a.get_receivers())
# intent filters raw
try:
    print("intent_filters_main", json.dumps(a.get_intent_filters("activity", a.get_main_activity()), default=str)[:2000])
except Exception as e:
    print("intent err", e)
for act in a.get_activities():
    try:
        f = a.get_intent_filters("activity", act)
        if f: print("IF", act, json.dumps(f, default=str)[:3000])
    except Exception as e:
        print("IF err", act, e)
# signing certs
try:
    for c in a.get_certificates():
        der = c.dump()
        print("cert_sha256", hashlib.sha256(der).hexdigest(), "subject", c.subject.human_friendly if hasattr(c,'subject') else '')
except Exception as e:
    print("cert err", e)

z = zipfile.ZipFile(APK_PATH)
names = z.namelist()
print("entries", len(names))
for n in sorted(names):
    if n.startswith(("assets/", "lib/", "res/raw")) or n.endswith((".dex", ".so")) or "icon" in n.lower():
        info = z.getinfo(n)
        h = hashlib.sha256(z.read(n)).hexdigest()
        print("FILE", n, info.file_size, h)

all_strings = set()
for dexname in [n for n in names if n.endswith(".dex")]:
    raw = z.read(dexname)
    dex = DEX(raw)
    strs = set(dex.get_strings())
    all_strings |= strs
    classes = sorted(c.get_name() for c in dex.get_classes())
    real = [c for c in classes if any(len(p) > 2 for p in c.strip("L;").split("/"))]
    onef = [c for c in real if "oneftunnel" in c]
    print(f"DEX {dexname} size={len(raw)} sha256={hashlib.sha256(raw).hexdigest()} classes={len(classes)} real={len(real)} onef={len(onef)} strings={len(strs)}")
    print(" onef_classes", onef)

def show(label, pred):
    hits = sorted(s for s in all_strings if pred(s))
    print(f"--- {label} ({len(hits)})")
    for h in hits[:300]:
        print("  ", repr(h)[:400])

show("urls", lambda s: s.startswith(("http://", "https://")))
show("1ft/cfg/locked/lb", lambda s: any(k in s for k in ("1FT", "1ftunnel", "CFG1", "locked", "load-balance", "config-backup")))
show("inject/enums", lambda s: s in {"DIRECT","SSH_PAYLOAD","PROXY","PROXY_SNI","WILDCARD","SLOWDNS","XRAY_HEADERS"} or "XRAY" in s or "InjectMode" in s)
show("slowdns", lambda s: "slowdns" in s.lower() or "SlowDns" in s or "SLOWDNS" in s)
show("cloud/account/premium/catalog", lambda s: any(k in s.lower() for k in ("cloud", "catalog", "premium", "account", "login", "firebase", "play integrity", "appcheck", "integrity")))
show("extensions/mime", lambda s: "1ftnl" in s.lower() or s.endswith((".json",)) and "backup" in s.lower())
show("kdf/hkdf/gcm labels in dex", lambda s: any(k in s for k in ("HKDF", "AES-256", "password v", "PBKDF2", "Keystore")))
# enum-ish uppercase tokens
show("uppercase tokens", lambda s: bool(re.fullmatch(r"[A-Z][A-Z0-9_]{2,30}", s)))

for soname in [n for n in names if n.endswith("liboneftunnel-security.so")]:
    raw = z.read(soname)
    strs = set(re.findall(rb"[ -~]{4,}", raw))
    strs = {s.decode() for s in strs}
    print(f"SO {soname} size={len(raw)} sha256={hashlib.sha256(raw).hexdigest()} strings={len(strs)}")
    for label, pred in [
        ("kdf labels", lambda s: any(k in s for k in ("1FT1", "HKDF", "password v", "CFG1"))),
        ("inject", lambda s: s in {"DIRECT","SSH_PAYLOAD","PROXY","PROXY_SNI","WILDCARD","SLOWDNS","XRAY_HEADERS"} or "XRAY" in s),
        ("urls", lambda s: s.startswith(("http://","https://"))),
    ]:
        hits = sorted(s for s in strs if pred(s))
        print(f" SO {label} ({len(hits)}):", hits[:100])
    # JNI symbols-ish
    jni = sorted(s for s in strs if "oneftunnel" in s.lower() or s.startswith("Java_"))
    print(" SO jni/onef", jni[:100])
