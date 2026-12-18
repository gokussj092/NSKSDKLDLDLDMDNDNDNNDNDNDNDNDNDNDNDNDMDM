import json,sys
from capstone import *
data=open('split/lib/arm64-v8a/libgojni.so','rb').read()
funcs=json.load(open('funcs.json')); fmap={n:o for o,n in funcs}
# sorted for call target naming
offs=sorted((o,n) for o,n in funcs)
import bisect
def name_at(va):
 va-=0x523350
 i=bisect.bisect_right(offs,(va,''))-1
 return offs[i][1] if i>=0 and offs[i][0]==va else (offs[i][1]+f'+{va-offs[i][0]:#x}' if i>=0 else '?')
md=Cs(CS_ARCH_ARM64,CS_MODE_LITTLE_ENDIAN); md.detail=True
for target in sys.argv[1:]:
 va=0x523350+fmap[target]; # size
 i=[o for o,n in offs].index(fmap[target]); end=0x523350+offs[i+1][0]
 print(f"\n=== {target} {va:#x}-{end:#x} {end-va}")
 regs={}
 for ins in md.disasm(data[va:end],va):
  note=''
  if ins.mnemonic=='adrp' and len(ins.operands)==2:
   regs[ins.operands[0].reg]=ins.operands[1].imm
  elif ins.mnemonic=='add' and len(ins.operands)==3 and ins.operands[1].reg in regs:
   v=regs[ins.operands[1].reg]+ins.operands[2].imm; regs[ins.operands[0].reg]=v
   if 0x33da60<=v<0x520ea0:
    s=data[v:v+90]; note=' ; STR '+repr(s)
  elif ins.mnemonic in ('bl','b') and ins.operands and ins.operands[0].type==2:
   note=' ; -> '+name_at(ins.operands[0].imm)
  elif ins.mnemonic=='mov' and len(ins.operands)==2 and ins.operands[1].type==2:
   note=f' ; ={ins.operands[1].imm:#x} ({ins.operands[1].imm})'
  print(f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}{note}")
