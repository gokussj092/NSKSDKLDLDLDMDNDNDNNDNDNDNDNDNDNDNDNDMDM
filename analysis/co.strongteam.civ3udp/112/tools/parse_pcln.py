import struct, json, os
W=os.path.dirname(os.path.abspath(__file__))
data=open(os.path.join(W,'libgojni.so'),'rb').read()
base=0x13f98a0
minLC=data[base+6]; ptr=data[base+7]
nfunc,nfiles,textStart,funcnameOff,cuOff,filetabOff,pctabOff,pclnOff=struct.unpack_from('<8Q',data,base+8)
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
    if 'libv2ray' in name and 'github.com/xtls' not in name:
        end=funcs[j+1][0] if j+1<len(funcs) else addr
        print(hex(addr),hex(end),end-addr,name)
json.dump(funcs,open(os.path.join(W,'funcs.json'),'w'))
