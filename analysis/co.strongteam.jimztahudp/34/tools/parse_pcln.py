import struct,json,os,sys
# Run from analysis-work with split/lib/arm64-v8a/libgojni.so extracted.
data=open('split/lib/arm64-v8a/libgojni.so','rb').read()
base=0x410dd0  # .gopclntab file offset (= VA)
vals=struct.unpack_from('<8Q',data,base+8)
nfunc,nfiles,textStart,funcnameOff,cuOff,filetabOff,pctabOff,pclnOff=vals
print(nfunc,nfiles,hex(textStart),funcnameOff,pclnOff)
funcs=[]
for i in range(nfunc):
    entryoff,funcoff=struct.unpack_from('<II',data,base+pclnOff+i*8)
    fo=base+pclnOff+funcoff
    eoff,nameoff=struct.unpack_from('<Ii',data,fo)
    ns=base+funcnameOff+nameoff; ne=data.find(b'\0',ns)
    funcs.append((entryoff,data[ns:ne].decode('utf-8','replace')))
funcs.sort()
json.dump(funcs,open('funcs.json','w'))
TEXT_VA=0xf2c000
for j,(off,name) in enumerate(funcs):
    if 'AndroidLibXrayLite' in name:
        end=funcs[j+1][0] if j+1<len(funcs) else off
        print(hex(TEXT_VA+off),hex(TEXT_VA+end),end-off,name)
