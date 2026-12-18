import struct,json,os
BASE=os.path.dirname(os.path.abspath(__file__))
data=open(BASE+'/split/lib/arm64-v8a/libgojni.so','rb').read()
base=0x13fbb00
print(data[base:base+16].hex())
vals=struct.unpack_from('<8Q',data,base+8)
nfunc,nfiles,textStart,funcnameOff,cuOff,filetabOff,pctabOff,pclnOff=vals
print(nfunc,nfiles,hex(textStart),funcnameOff,cuOff,filetabOff,pctabOff,pclnOff)
funcs=[]
for i in range(nfunc):
    entryoff,funcoff=struct.unpack_from('<II',data,base+pclnOff+i*8)
    fo=base+pclnOff+funcoff
    eoff,nameoff=struct.unpack_from('<Ii',data,fo)
    ns=base+funcnameOff+nameoff; ne=data.find(b'\0',ns)
    funcs.append((entryoff,data[ns:ne].decode('utf-8','replace')))
funcs.sort()
json.dump(funcs,open(BASE+'/funcs.json','w'))
print("textStart",hex(textStart))
for j,(addr,name) in enumerate(funcs):
    if 'AndroidLibXrayLite' in name:
        end=funcs[j+1][0] if j+1<len(funcs) else addr
        print(hex(textStart+addr),hex(textStart+end),end-addr,name)
