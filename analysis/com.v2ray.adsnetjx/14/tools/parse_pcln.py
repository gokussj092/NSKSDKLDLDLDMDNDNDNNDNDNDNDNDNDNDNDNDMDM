import struct
data=open("/home/hatch/workspace/repo-integration/staging-katiba/work/libgojni.so",'rb').read()
base=0x13fde60
print(data[base:base+16].hex())
minLC=data[base+6]; ptr=data[base+7]
print("minLC",minLC,"ptr",ptr)
vals=struct.unpack_from('<8Q',data,base+8)
nfunc,nfiles,textStart,funcnameOff,cuOff,filetabOff,pctabOff,pclnOff=vals
print(nfunc,nfiles,hex(textStart),funcnameOff,cuOff,filetabOff,pctabOff,pclnOff)
funcs=[]
for i in range(nfunc):
    entryoff,funcoff=struct.unpack_from('<II',data,base+pclnOff+i*8)
    fo=base+pclnOff+funcoff
    eoff,nameoff=struct.unpack_from('<Ii',data,fo)
    ns=base+funcnameOff+nameoff
    ne=data.find(b'\0',ns)
    name=data[ns:ne].decode('utf-8','replace')
    funcs.append((textStart+entryoff,name))
funcs.sort()
for j,(addr,name) in enumerate(funcs):
    if 'libv2ray' in name or 'AndroidLibXrayLite' in name:
        end=funcs[j+1][0] if j+1<len(funcs) else addr
        print(hex(addr),hex(end),end-addr,name)
import json
json.dump(funcs,open("/home/hatch/workspace/repo-integration/staging-katiba/work/funcs.json","w"))
