import sys,json,os
sys.path.insert(0,os.path.join(os.path.dirname(os.path.abspath(__file__)),"pylibs"))
from capstone import *
BASE=os.path.dirname(os.path.abspath(__file__))
data=open(BASE+'/split/lib/arm64-v8a/libgojni.so','rb').read()
funcs=sorted((int(a),n) for a,n in json.load(open(BASE+'/funcs.json')))
fmap={n:(a,funcs[j+1][0] if j+1<len(funcs) else a+0x1000) for j,(a,n) in enumerate(funcs)}
md=Cs(CS_ARCH_ARM64,CS_MODE_LITTLE_ENDIAN)
for short in sys.argv[1:]:
    name=[n for n in fmap if n.endswith('.'+short)][0]
    a,e=fmap[name]; print('==',name,hex(a),hex(e))
    for i in md.disasm(data[a:e],a):
        print(hex(i.address),i.mnemonic,i.op_str)
