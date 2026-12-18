import zipfile,struct,re
base=zipfile.ZipFile("base.apk")
def uleb(d,o):
    r=0;s=0
    while True:
        b=d[o];o+=1;r|=(b&0x7f)<<s
        if not b&0x80: return r,o
        s+=7
for name in ["classes.dex","classes2.dex","classes3.dex"]:
    d=base.read(name)
    ssize,soff=struct.unpack_from("<II",d,0x38)
    strs=[]
    for i in range(ssize):
        o=struct.unpack_from("<I",d,soff+i*4)[0]
        ln,o2=uleb(d,o); strs.append(d[o2:o2+ln].decode('utf-8',errors='replace'))
    targets=[i for i,s in enumerate(strs) if 'bigboss' in s.lower() or s in ('Big Boss VPN ','BigBoss_3','configfile.json','appcode')]
    print(name,[(i,strs[i]) for i in targets])
    # const-string 0x1a reg, idx16 ; const-string/jumbo 0x1b reg, idx32
    for i in targets:
        for pat in [bytes([0x1a])+b'..'+struct.pack('<H',i), bytes([0x1b])+b'....'+struct.pack('<I',i)]:
            pass
        # manual scan aligned 2
        hits=[]
        for o in range(0,len(d)-4,2):
            if d[o]==0x1a and struct.unpack_from('<H',d,o+2)[0]==i: hits.append(o)
            if d[o]==0x1b and o+6<=len(d) and struct.unpack_from('<I',d,o+2)[0]==i: hits.append(o)
        print(" ",i,strs[i],[hex(h) for h in hits[:20]])
