import zipfile,struct,sys
WIDTH=[1, 1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 3, 2, 2, 3, 5, 2, 2, 3, 2, 1, 1, 2, 2, 1, 2, 2, 3, 3, 3, 1, 1, 2, 3, 3, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 3, 3, 3, 3, 1, 3, 3, 3, 3, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 4, 4, 4, 4, 2, 2]
z=zipfile.ZipFile("apks/base.apk")
TARGETS={".irfan","irfan","Irfan","KidConfig7","parseConfig","decrypt","vmess://","vless://","trojan://","hy2://","hysteria2://","wireguard://","socks://","ss://"}
def u32(d,o): return struct.unpack_from("<I",d,o)[0]
def u16(d,o): return struct.unpack_from("<H",d,o)[0]
def uleb(d,o):
 r=0;s=0
 while True:
  b=d[o];o+=1;r|=(b&0x7f)<<s
  if not b&0x80: return r,o
  s+=7
for dexname in ("classes.dex","classes2.dex","classes3.dex"):
 d=z.read(dexname)
 ssz,soff=u32(d,0x38),u32(d,0x3c); tsz,toff=u32(d,0x40),u32(d,0x44)
 psz,poff=u32(d,0x48),u32(d,0x4c); msz,moff=u32(d,0x58),u32(d,0x5c)
 csz,coff=u32(d,0x60),u32(d,0x64)
 strs=[]
 for i in range(ssz):
  o=u32(d,soff+4*i); l,o2=uleb(d,o); strs.append(d[o2:o2+l].decode('utf-8',errors='replace'))
 types=[strs[u32(d,toff+4*i)] for i in range(tsz)]
 methods=[]
 for i in range(msz):
  o=moff+8*i; cls,proto,name=u16(d,o),u16(d,o+2),u32(d,o+4)
  methods.append((types[cls],strs[name]))
 # class defs
 for ci in range(csz):
  o=coff+32*ci; cls=u32(d,o); cdata=u32(d,o+24)
  if not cdata: continue
  p=cdata; sf,p=uleb(d,p); inf,p=uleb(d,p); dm,p=uleb(d,p); vm,p=uleb(d,p)
  for _ in range(sf+inf):
   _,p=uleb(d,p); _,p=uleb(d,p)
  for kind,count in (("direct",dm),("virtual",vm)):
   midx=0
   for _ in range(count):
    diff,p=uleb(d,p); midx+=diff; acc,p=uleb(d,p); code,p=uleb(d,p)
    if not code: continue
    insz=u32(d,code+12); ins=code+16
    hits=[]; calls=[]
    i=0
    while i<insz:
     op=d[ins+2*i]
     if op==0x1a and i+1<insz:
      idx=u16(d,ins+2*i+2)
      if idx<len(strs) and strs[idx] in TARGETS: hits.append(strs[idx])
      i+=2; continue
     if op==0x1b and i+2<insz:
      idx=u32(d,ins+2*i+2)
      if idx<len(strs) and strs[idx] in TARGETS: hits.append(strs[idx])
      i+=3; continue
     if 0x6e<=op<=0x72 or 0x74<=op<=0x78:
      if i+1<insz:
       mid=u16(d,ins+2*i+2)
       if mid<len(methods) and methods[mid][0]=="Llibv2ray/Libv2ray;": calls.append(methods[mid][1])
      i+=3; continue
     # crude width: use common widths, else 1 - may desync; acceptable for hits? better table
     i+=WIDTH[op]
    if hits or calls:
     print(dexname,types[cls],methods[midx][1],"strings=",sorted(set(hits)),"libv2ray_calls=",sorted(set(calls)))
