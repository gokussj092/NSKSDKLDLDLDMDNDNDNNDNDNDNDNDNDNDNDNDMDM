#!/usr/bin/env python3
"""Home Tunnel VPN 1.7 (com.aunglay.hometunnelvpn) decoder for SP-DECODE.
Credits: SP-DECODE / Ghost Developer (@GhostDeve). Stdlib only.
Catalog/file envelope: Unicode block glyphs (nibble pairs) -> Base64 ->
AES-256-CBC/PKCS7 IV zero, key SHA256(Base64(aes_enc_key2)+HEX(enc_key)).
Inner fields XXTEA+Base64 with the app tea key. Text hometunnel:// is
XXTEA+Base64 JSON, optionally HWID-bound with MD5(tea+"_"+hwid.lower()).
Expiry/HWID surfaced, not enforced."""
import base64,hashlib,json,struct,sys
TEA_KEY='H0m3VpN@#2026$!sY'; AES_KEY2='N@nd4$VPN#2026proplus'; ENC_KEY='x0m3XyZ!9@kV#pQ2$p70'
ALPHA=base64.b64decode("4paZ4paa4pab4pac4pad4pae4paf4paD4paE4paF4paG4paH4paI4paJ4paK4paQ").decode()
class DecodeError(ValueError):
 def __init__(self,code): super().__init__(code);self.code=code
# AES decrypt (inverse cipher)
def _sboxes():
 def mul(a,b):
  r=0
  while b:
   if b&1:r^=a
   a=((a<<1)^0x11b)&0xff if a&0x80 else a<<1; b>>=1
  return r
 s=[];si=[0]*256
 for i in range(256):
  inv=0
  if i:
   inv=1;base,exp=i,254
   while exp:
    if exp&1:inv=mul(inv,base)
    base=mul(base,base);exp>>=1
  y=inv
  for k in range(1,5):y^=((inv<<k)|(inv>>(8-k)))&0xff
  v=(y^0x63)&0xff;s.append(v);si[v]=i
 return s,si,mul
_S,_SI,_mul=_sboxes();_R=[1,2,4,8,16,32,64,128,27,54,108,216,171,77]
def _expand(key):
 nk=len(key)//4;w=[list(key[i*4:i*4+4]) for i in range(nk)]
 for i in range(nk,4*(nk+7)):
  t=list(w[i-1])
  if i%nk==0:t=[_S[t[1]]^_R[i//nk-1],_S[t[2]],_S[t[3]],_S[t[0]]]
  elif nk>6 and i%nk==4:t=[_S[x] for x in t]
  w.append([w[i-nk][j]^t[j] for j in range(4)])
 return w
def _aes_dec_block(key,block,w=None):
 nk=len(key)//4;nr=nk+6;w=w or _expand(key);st=[block[i]^w[nr*4+i//4][i%4] for i in range(16)]
 def ark(r):
  for i in range(16):st[i]^=w[r*4+i//4][i%4]
 def isub():
  for i in range(16):st[i]=_SI[st[i]]
 def ishift():
  old=list(st)
  for r in range(4):
   for c in range(4):st[c*4+r]=old[((c-r)%4)*4+r]
 def imix():
  for c in range(4):
   a=st[c*4:c*4+4]
   st[c*4+0]=_MUL[14][a[0]]^_MUL[11][a[1]]^_MUL[13][a[2]]^_MUL[9][a[3]]
   st[c*4+1]=_MUL[9][a[0]]^_MUL[14][a[1]]^_MUL[11][a[2]]^_MUL[13][a[3]]
   st[c*4+2]=_MUL[13][a[0]]^_MUL[9][a[1]]^_MUL[14][a[2]]^_MUL[11][a[3]]
   st[c*4+3]=_MUL[11][a[0]]^_MUL[13][a[1]]^_MUL[9][a[2]]^_MUL[14][a[3]]
 for r in range(nr-1,0,-1):ishift();isub();ark(r);imix()
 ishift();isub();ark(0);return bytes(st)
_MUL={c:[_mul(x,c) for x in range(256)] for c in (9,11,13,14)}
def _aes_cbc_dec(key,ct):
 out=b"";prev=bytes(16);w=_expand(key)
 for i in range(0,len(ct),16):
  blk=ct[i:i+16];dec=_aes_dec_block(key,blk,w)
  out+=bytes(dec[j]^prev[j] for j in range(16));prev=blk
 pad=out[-1]
 if pad<1 or pad>16 or out[-pad:]!=bytes([pad])*pad:raise DecodeError("AUTH_FAILED")
 return out[:-pad]
def _xxtea_dec(data,key):
 if not data:return b""
 k=(key.encode()+bytes(16))[:16];kw=list(struct.unpack("<4I",k))
 v=list(struct.unpack("<%dI"%(len(data)//4),data));n=len(v)-1
 if n<1:raise DecodeError("INVALID_INPUT")
 y=v[0];q=6+52//(n+1);s=(q*0x9E3779B9)&0xffffffff
 while q:
  e=(s>>2)&3
  for p in range(n,0,-1):
   z=v[p-1]
   mx=(((z>>5)^(y<<2))+((y>>3)^(z<<4)))^((s^y)+(kw[(p&3)^e]^z))
   v[p]=(v[p]-mx)&0xffffffff;y=v[p]
  z=v[n];p=0
  mx=(((z>>5)^(y<<2))+((y>>3)^(z<<4)))^((s^y)+(kw[(p&3)^e]^z))
  v[0]=(v[0]-mx)&0xffffffff;y=v[0];s=(s-0x9E3779B9)&0xffffffff;q-=1
 raw=struct.pack("<%dI"%len(v),*v);ln=struct.unpack("<I",raw[-4:])[0]
 if ln>len(raw)-4:raise DecodeError("AUTH_FAILED")
 return raw[:ln]
def _xxtea_field(s):
 raw=base64.b64decode(s,validate=True)
 if len(raw)<8 or len(raw)%4:raise ValueError
 return _xxtea_dec(raw,TEA_KEY).decode("utf-8")
FIELDS={"Payload","Username","Password","ServerIPHost","ServerCloudFrontHost",
"ServerHTTPHost","OpenVPNConfig","Nameserver","PublicKey","Squid","SNIHost"}
def _open_fields(o,stats):
 if isinstance(o,dict):
  return {k:(_try_field(v,stats) if k in FIELDS and isinstance(v,str) and v else _open_fields(v,stats)) for k,v in o.items()}
 if isinstance(o,list):return [_open_fields(x,stats) for x in o]
 return o
def _try_field(v,stats):
 try:
  d=_xxtea_field(v)
  if d and sum(c.isprintable() or c.isspace() or c in "\r\n\t" for c in d)>=len(d)*0.95:
   stats["opened"]+=1;return d
  raise ValueError
 except Exception:
  # Short/plain values (e.g. Psiphon placeholder, [Default]) are not sealed.
  if len(v)<24 or " " in v or v.startswith(("[","http","vless:","trojan:","ss:")):
   return v
  stats["sealed"]+=1;return v
def _envelope_doc(text):
 text=text.replace(" ","").replace("\n","").replace("\r","")
 if text.startswith("{"):return json.loads(text)
 if len(text)%2:raise DecodeError("INVALID_INPUT")
 try:b=bytes(ALPHA.index(text[i])*16+ALPHA.index(text[i+1]) for i in range(0,len(text),2))
 except ValueError:raise DecodeError("INVALID_INPUT")
 ct=base64.b64decode(b)
 key=hashlib.sha256((base64.b64encode(AES_KEY2.encode()).decode()+"\n"+ENC_KEY.encode().hex().upper()).encode()).digest()
 return json.loads(_aes_cbc_dec(key,ct).decode("utf-8"))
def decode_catalog(raw):
 text=raw.decode("utf-8-sig") if isinstance(raw,(bytes,bytearray)) else raw
 doc=_envelope_doc(text);stats={"opened":0,"sealed":0}
 doc=_open_fields(doc,stats)
 for k in list(doc):
  if k.lower() in ("banner_ad","interstitial_ad","rewarded_ad","app_open_ad","auth_api","update_api","notice_api") or k.startswith("banner") and k.endswith("_url"):
   del doc[k]
 return doc,stats
def decode(raw,credentials=None):
 if isinstance(raw,(bytes,bytearray)):
  try:text=raw.decode("utf-8-sig")
  except UnicodeDecodeError:raise DecodeError("INVALID_INPUT")
 else:text=raw
 text=text.strip()
 if text.lower().startswith("hometunnel://"):
  payload=text[len("hometunnel://"):].strip()
  keys=[TEA_KEY]
  hwid=(credentials or {}).get("hwid") if isinstance(credentials,dict) else None
  if hwid:keys.insert(0,hashlib.md5((TEA_KEY+"_"+str(hwid).lower()).encode()).hexdigest())
  for key in keys:
   try:
    pt=_xxtea_dec(base64.b64decode(payload),key).decode("utf-8")
    doc=json.loads(pt);stats={"opened":0,"sealed":0};return _open_fields(doc,stats)
   except Exception:pass
  raise DecodeError("HWID_REQUIRED" if not hwid else "AUTH_FAILED")
 doc,stats=decode_catalog(text)
 if stats["sealed"]:doc=dict(doc);doc["decryptionStatus"]={"complete":False,"sealedFields":stats["sealed"],"unresolvedFields":stats["sealed"]}
 return doc
def _selftest():
 # XXTEA round-trip vector via catalog field opening is covered by tests;
 # envelope rejection must be honest.
 try:decode("not-a-config");raise AssertionError
 except DecodeError:pass
 print("home_tunnel selftest ok")
if __name__=="__main__":
 if "--selftest" in sys.argv:_selftest()
 else:
  data=open(sys.argv[1],"rb").read() if len(sys.argv)>1 else sys.stdin.buffer.read()
  creds={}
  try:
   import os
   if os.environ.get("SPDECODE_CREDENTIALS"):creds=json.loads(os.environ["SPDECODE_CREDENTIALS"])
  except Exception:creds={}
  try:print(json.dumps(decode(data,creds),ensure_ascii=False))
  except DecodeError as e:
   print(json.dumps({"workerError":e.code}));sys.exit(3)
