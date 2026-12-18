import zipfile,struct,sys
base=zipfile.ZipFile("base.apk"); d=base.read("classes3.dex")
def uleb(o):
    r=s=0
    while True:
        b=d[o];o+=1;r|=(b&0x7f)<<s
        if not b&0x80: return r,o
        s+=7
ssize,soff=struct.unpack_from("<II",d,0x38); strs=[]
for i in range(ssize):
    o=struct.unpack_from("<I",d,soff+i*4)[0]; ln,o=uleb(o); strs.append(d[o:o+ln].decode('utf-8',errors='replace'))
tsize,toff=struct.unpack_from("<II",d,0x40); types=[strs[struct.unpack_from("<I",d,toff+i*4)[0]] for i in range(tsize)]
psize,poff=struct.unpack_from("<II",d,0x48); protos=[strs[struct.unpack_from("<I",d,poff+i*12)[0]] for i in range(psize)]
fsize,foff=struct.unpack_from("<II",d,0x50); fields=[]
for i in range(fsize):
    cls,typ,nm=struct.unpack_from("<HHI",d,foff+i*8); fields.append(f"{types[cls]}->{strs[nm]}:{types[typ]}")
msize,moff=struct.unpack_from("<II",d,0x58); methods=[]
for i in range(msize):
    cls,proto,nm=struct.unpack_from("<HHI",d,moff+i*8); methods.append(f"{types[cls]}->{strs[nm]}{protos[proto]}")
# opcode lengths in 16-bit units, standard table
L=[1]*256
for op in range(256):
    if op in (0x00,): L[op]=1
    elif op in range(0x01,0x0e): L[op]=1
    elif op in (0x0e,0x0f,0x10,0x11,0x1d,0x1e,0x27,0x28): L[op]=1
    elif op in (0x12,): L[op]=1
    elif op in (0x13,0x15,0x16,0x19,0x1a,0x1c,0x1f,0x20,0x22,0x23,0x29,0x2a): L[op]=2
    elif op in (0x14,0x17,0x1b,0x24,0x25,0x26,0x2b,0x2c): L[op]=3
    elif op in (0x18,): L[op]=5
    elif op in range(0x2d,0x3e): L[op]=2
    elif op in range(0x3e,0x44): L[op]=1
    elif op in range(0x44,0x6e): L[op]=2
    elif op in range(0x6e,0x73): L[op]=3
    elif op in range(0x73,0x78): L[op]=1
    elif op in range(0x78,0x7a): L[op]=3
    elif op in range(0x7b,0x90): L[op]=1
    elif op in range(0x90,0xb0): L[op]=2
    elif op in range(0xb0,0xd0): L[op]=1
    elif op in range(0xd0,0xe3): L[op]=2
    elif op in range(0xfa,0xfd): L[op]=4
    elif op in (0xfd,0xfe): L[op]=3
    elif op==0xff: L[op]=2
L[0x00]=1
start=int(sys.argv[1],16); end=int(sys.argv[2],16); p=start
while p<end:
    op=d[p]; ln=L[op]*2
    if op==0x00 and p+2<end and d[p+1] in (1,2,3): # payload
        print(hex(p),"payload",d[p+1]); break
    extra=""
    if op==0x1a: extra=strs[struct.unpack_from('<H',d,p+2)[0]]
    elif op==0x1b: extra=strs[struct.unpack_from('<I',d,p+2)[0]]
    elif op in range(0x6e,0x73) or op in (0xfa,0xfb): extra=methods[struct.unpack_from('<H',d,p+2)[0]]
    elif op in range(0x52,0x6e): extra=fields[struct.unpack_from('<H',d,p+2)[0]]
    elif op==0x12: 
        v=d[p+1]>>4; extra=str(v-16 if v>=8 else v)
    elif op==0x13: extra=str(struct.unpack_from('<h',d,p+2)[0])
    elif op==0x14: extra=str(struct.unpack_from('<i',d,p+2)[0])
    elif op==0x15: extra=hex(struct.unpack_from('<I',d,p+2)[0]<<16)
    elif op==0x16: extra=str(struct.unpack_from('<h',d,p+2)[0])
    elif op==0x17: extra=str(struct.unpack_from('<i',d,p+2)[0])
    elif op==0x18: extra=hex(struct.unpack_from('<Q',d,p+2)[0])
    elif op==0x1c: extra=types[struct.unpack_from('<H',d,p+2)[0]]
    print(hex(p),hex(op),d[p:p+ln].hex(),extra)
    p+=ln
