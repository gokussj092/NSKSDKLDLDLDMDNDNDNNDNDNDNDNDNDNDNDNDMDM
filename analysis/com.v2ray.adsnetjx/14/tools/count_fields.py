import sys, base64, json, re, collections
sys.path.insert(0,"/home/hatch/workspace/repo-integration/staging-katiba/work/pylibs")
from argon2.low_level import hash_secret_raw, Type
from Crypto.Cipher import AES
so=open("/home/hatch/workspace/repo-integration/staging-katiba/work/libgojni.so",'rb').read()
PW_CAT=so[0x365dfb:0x365dfb+32]; PW_FILE=so[0x365e1b:0x365e1b+32]
blob=re.compile(r'^[A-Za-z0-9+/]+={0,2}$')
def looks(v):
    if not isinstance(v,str) or len(v)<40 or not blob.match(v): return False
    try: return len(base64.b64decode(v+"="*(-len(v)%4)))>=28
    except: return False
def dec(text,pw):
    raw=base64.b64decode(text+"="*(-len(text)%4)); salt,nonce,ct=raw[:16],raw[16:28],raw[28:]
    if len(ct)<16: raise ValueError("short")
    key=hash_secret_raw(pw,salt,time_cost=3,memory_cost=8192,parallelism=1,hash_len=32,type=Type.ID)
    c=AES.new(key,AES.MODE_GCM,nonce=nonce); c.update(salt)
    return c.decrypt_and_verify(ct[:-16],ct[-16:]).decode()
for label,path in [("live","live_decrypted.json"),("asset","asset_decrypted.json")]:
    j=json.load(open("/home/hatch/workspace/repo-integration/staging-katiba/work/"+path))
    print(label,"Version",j.get("Version"),"Servers",len(j.get("Servers",[])),"Networks",len(j.get("Networks",[])))
    total=ok_file=ok_cat=sealed=0; sealed_locs=[]; per_field=collections.Counter(); sealed_field=collections.Counter()
    def process(loc,k,v):
        global total
        if not looks(v): return v
        total_inc=1; per_field[k]+=1
        for pw,tag in [(PW_FILE,"file"),(PW_CAT,"cat")]:
            try:
                pt=dec(v,pw)
                if tag=="file": globals()['okf']=globals().get('okf',0)+1
                else: globals()['okc']=globals().get('okc',0)+1
                return pt
            except Exception: pass
        sealed_locs.append((loc,k,len(v))); sealed_field[k]+=1
        return v
    globals()['okf']=0; globals()['okc']=0
    # top
    for k in list(j.keys()):
        if isinstance(j[k],str): j[k]=process("top",k,j[k])
    for coll in ["Servers","Networks"]:
        for i,item in enumerate(j.get(coll,[])):
            for k in list(item.keys()):
                if isinstance(item[k],str): item[k]=process(f"{coll}[{i}]",k,item[k])
    tot=sum(per_field.values())
    print(f" blob fields total={tot} decrypted_file_pw={globals()['okf']} decrypted_cat_pw={globals()['okc']} sealed={len(sealed_locs)}")
    print(" per_field",dict(per_field))
    print(" sealed_field",dict(sealed_field))
    print(" sealed_locs",sealed_locs)
    # all fields count (every key in top+servers+networks)
    allf=len(j)+sum(len(s) for s in j.get("Servers",[]))+sum(len(n) for n in j.get("Networks",[]))
    print(" all_fields_top+servers+networks",allf,"decrypted_or_plain",allf-len(sealed_locs))
    json.dump(j,open(f"/home/hatch/workspace/repo-integration/staging-katiba/work/{label}_full.json","w"))
