import struct,sys
d=open(sys.argv[1],'rb').read()
def u16(o): return struct.unpack_from('<H',d,o)[0]
def u32(o): return struct.unpack_from('<I',d,o)[0]
# string pool at offset 8
off=8
strings=[]
while off < len(d):
 typ,hs,size=u16(off),u16(off+2),u32(off+4)
 if typ==1: # string pool
  count,styles,flags,so,sto=struct.unpack_from('<IIIII',d,off+8)
  utf8=flags&0x100
  for i in range(count):
   p=off+so+u32(off+hs+i*4)
   if utf8:
    # u8 len(s)
    def rd(p):
     v=d[p]
     return ((v&0x7f)<<8|d[p+1],p+2) if v&0x80 else (v,p+1)
    _,p=rd(p); ln,p=rd(p); strings.append(d[p:p+ln].decode('utf8','replace'))
   else:
    ln=u16(p); p+=2
    if ln&0x8000: ln=((ln&0x7fff)<<16)|u16(p); p+=2
    strings.append(d[p:p+ln*2].decode('utf-16le','replace'))
  print('strings',len(strings))
 elif typ==0x0102: # start element
  ns,name=struct.unpack_from('<II',d,off+16)
  astart,asize,acount=struct.unpack_from('<HHH',d,off+24)
  el=strings[name] if name<len(strings) else str(name)
  attrs=[]
  for i in range(acount):
   ao=off+16+astart+i*asize
   ans,an,raw=struct.unpack_from('<III',d,ao)
   tsize,t0,ttype,tdata=struct.unpack_from('<HBBI',d,ao+12)
   aname=strings[an] if an<len(strings) else str(an)
   val=strings[raw] if raw!=0xffffffff and raw<len(strings) else tdata
   attrs.append(f"{aname}={val!r}(type={ttype})")
  print(el, ' '.join(attrs))
 if size<=0: break
 off+=size
