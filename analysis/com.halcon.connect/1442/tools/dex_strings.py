import struct,sys
d=open(sys.argv[1],'rb').read()
u32=lambda o: struct.unpack_from('<I',d,o)[0]
ssize,soff=u32(0x38),u32(0x3c)
for i in range(ssize):
 p=u32(soff+i*4)
 while d[p]&0x80: p+=1
 p+=1; end=d.find(b'\x00',p)
 print(d[p:end].decode('utf8','replace'))
