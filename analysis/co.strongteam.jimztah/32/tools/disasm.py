import sys,json,os
sys.path.insert(0,os.path.join(os.getcwd(),"pylibs"))
from capstone import *
data=open('libgojni.so','rb').read()
TEXT_VA=0x5242c0; TEXT_OFF=0x5202c0
funcs=sorted((int(a),n) for a,n in json.load(open('funcs.json')))
# entryoff relative to textStart=0? hassi: VA=TEXT_VA+entryoff . Check EO addr 0xaed390 plausible offset
fmap={n:(a,funcs[j+1][0] if j+1<len(funcs) else a+0x1000) for j,(a,n) in enumerate(funcs)}
byva={TEXT_VA+a:n for a,n in funcs}
md=Cs(CS_ARCH_ARM64,CS_MODE_LITTLE_ENDIAN)
for short in sys.argv[1:]:
    name=[n for n in fmap if n=='github.com/2dust/AndroidLibXrayLite.'+short][0]
    a,e=fmap[name]; print('==',name,hex(TEXT_VA+a),hex(TEXT_VA+e))
    for i in md.disasm(data[TEXT_OFF+a:TEXT_OFF+e],TEXT_VA+a):
        extra=''
        if i.mnemonic=='bl':
            try:
                t=int(i.op_str.lstrip('#'),0); extra='  ; '+byva.get(t,'')
            except: pass
        print(hex(i.address),i.mnemonic,i.op_str,extra)
