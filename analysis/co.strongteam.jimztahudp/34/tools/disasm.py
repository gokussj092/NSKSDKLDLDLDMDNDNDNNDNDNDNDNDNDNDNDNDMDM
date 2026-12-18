import sys,os,json
sys.path.insert(0,"pylibs")
from capstone import *
data=open('split/lib/arm64-v8a/libgojni.so','rb').read()
TEXT_VA=0xf2c000; TEXT_OFF=0xf28000
funcs=sorted((int(a),n) for a,n in json.load(open('funcs.json')))
byva={TEXT_VA+a:n for a,n in funcs}
fmap={}
for j,(a,n) in enumerate(funcs): fmap[n]=(a,funcs[j+1][0] if j+1<len(funcs) else a+0x1000)
md=Cs(CS_ARCH_ARM64,CS_MODE_LITTLE_ENDIAN)
for short in sys.argv[1:]:
    name='github.com/2dust/AndroidLibXrayLite.'+short
    a,e=fmap[name]; print('==',name,hex(TEXT_VA+a),hex(TEXT_VA+e))
    for i in md.disasm(data[TEXT_OFF+a:TEXT_OFF+e],TEXT_VA+a):
        extra=''
        if i.mnemonic=='bl':
            try: extra=' ; '+byva.get(int(i.op_str.lstrip('#'),0),'')
            except: pass
        print(hex(i.address),i.mnemonic,i.op_str,extra)
