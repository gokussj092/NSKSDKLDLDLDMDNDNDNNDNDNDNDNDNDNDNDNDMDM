import sys,os,json
sys.path.insert(0,os.path.join(os.getcwd(),"pylibs"))
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_LITTLE_ENDIAN
data=open('split/lib/arm64-v8a/libgojni.so','rb').read()
funcs=sorted((int(a),n) for a,n in json.load(open('funcs.json')))
byva={a:n for a,n in funcs}
md=Cs(CS_ARCH_ARM64,CS_MODE_LITTLE_ENDIAN)
a,e=int(sys.argv[1],0),int(sys.argv[2],0)
for i in md.disasm(data[a:e],a):
 extra=''
 if i.mnemonic=='bl':
  try: extra=' ; '+byva.get(int(i.op_str.lstrip('#'),0),'')
  except: pass
 print(hex(i.address),i.mnemonic,i.op_str,extra)
