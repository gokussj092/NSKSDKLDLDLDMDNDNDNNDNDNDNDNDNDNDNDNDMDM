import base64, binascii, json, os, re, sys
from multiprocessing import Pool
from argon2.low_level import hash_secret_raw, Type
from Crypto.Cipher import AES
import importlib.util as _ilu
_spec=_ilu.spec_from_file_location("flynet",os.path.join(os.path.dirname(os.path.abspath(__file__)),"../../../decoders/Python/apps/FlyNet_VPN/FlyNet_VPN.py"))
_mod=_ilu.module_from_spec(_spec); _spec.loader.exec_module(_mod)
PWS=[_mod.KEY_FIELD,_mod.KEY_LIVE]
def is_env(v,key=""):
    if not isinstance(v,str): return False
    n=v.replace("\r","").replace("\n","")
    if len(n)<60 or len(n)%4: return False
    if key=="SlowDNSKey" and re.fullmatch(r"[0-9a-fA-F]{64}",n): return False
    if key=="V2rayUUID" and len(n) in (38,76): return False
    if not re.fullmatch(r"[A-Za-z0-9+/]*={0,2}",n): return False
    try: blob=base64.b64decode(n,validate=True)
    except Exception: return False
    return len(blob)>=44
def open_one(v):
    raw=base64.b64decode(v.replace("\r","").replace("\n",""),validate=True)
    salt,nonce=raw[:16],raw[16:28]
    for pw in PWS:
        key=hash_secret_raw(secret=pw,salt=salt,time_cost=3,memory_cost=8192,parallelism=1,hash_len=32,type=Type.ID)
        c=AES.new(key,AES.MODE_GCM,nonce=nonce); c.update(salt)
        try: return True,c.decrypt_and_verify(raw[28:-16],raw[-16:]).decode('utf-8')
        except Exception: pass
    return False,None
def analyze(path):
    doc=json.load(open(path))
    print(path,"Version",doc.get("Version"),"Servers",len(doc.get("Servers",[])),"Networks",len(doc.get("Networks",[])),"topkeys",sorted(doc.keys()))
    locs={}
    def collect(node,where):
        if isinstance(node,dict):
            for k,v in node.items():
                p=f"{where}.{k}" if where else k
                if is_env(v,k): locs.setdefault(v,[]).append(p)
                else: collect(v,p)
        elif isinstance(node,list):
            for i,v in enumerate(node): collect(v,f"{where}[{i}]")
    collect(doc,"")
    vals=list(locs)
    print(" field locations",sum(len(x) for x in locs.values()),"unique",len(vals))
    # field name histogram
    from collections import Counter
    print(" ",Counter(p.rsplit('.',1)[-1].split('[')[0] for vs in locs.values() for p in vs))
    with Pool(8) as pool: res=pool.map(open_one,vals)
    ok=sum(1 for r,_ in res if r)
    print(" open unique",ok,"sealed unique",len(vals)-ok)
    sealed_locs=sorted(p for v,(r,_) in zip(vals,res) if not r for p in locs[v])
    print(" sealed locations",len(sealed_locs),sealed_locs[:20])
    # total scalar fields
    total=0
    def count(node):
        global total
        nonlocal_total=[0]
    def cnt(node):
        if isinstance(node,dict): return sum(cnt(v) for v in node.values())
        if isinstance(node,list): return sum(cnt(v) for v in node)
        return 1
    print(" total scalar fields",cnt(doc))
if __name__=='__main__':
    for p in sys.argv[1:]: analyze(p)
