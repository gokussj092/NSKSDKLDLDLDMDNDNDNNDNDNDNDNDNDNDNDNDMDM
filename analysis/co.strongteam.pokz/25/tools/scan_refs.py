import sys,json,os
sys.path.insert(0,os.path.join(os.path.dirname(os.path.abspath(__file__)),"pylibs"))
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_LITTLE_ENDIAN
from capstone.arm64 import *
BASE=os.path.dirname(os.path.abspath(__file__))
data=open(BASE+'/split/lib/arm64-v8a/libgojni.so','rb').read()
funcs=sorted((int(a),n) for a,n in json.load(open(BASE+'/funcs.json')))
md=Cs(CS_ARCH_ARM64,CS_MODE_LITTLE_ENDIAN); md.detail=True
out={}
for j,(addr,name) in enumerate(funcs):
    if 'AndroidLibXrayLite.' not in name: continue
    end=funcs[j+1][0] if j+1<len(funcs) else addr+0x1000
    regs={}; refs=[]
    for insn in md.disasm(data[addr:end],addr):
        if insn.id==ARM64_INS_ADRP and len(insn.operands)>=2:
            regs[insn.operands[0].reg]=insn.operands[1].imm
        elif insn.id==ARM64_INS_ADD and len(insn.operands)>=3 and insn.operands[2].type==ARM64_OP_IMM:
            src=regs.get(insn.operands[1].reg)
            if src is not None:
                val=src+insn.operands[2].imm; regs[insn.operands[0].reg]=val
                if 0x300000 <= val < 0x600000:
                    ctx=data[val:val+64]
                    refs.append([hex(insn.address),hex(val),ctx.decode('latin1')])
        elif insn.id==ARM64_INS_MOV and len(insn.operands)>=2 and insn.operands[1].type==ARM64_OP_IMM:
            regs[insn.operands[0].reg]=insn.operands[1].imm
    if refs: out[name]=refs
json.dump(out,open(BASE+'/refs.json','w'),indent=1)
for name,refs in out.items():
    print(name)
    for a,v,c in refs:
        printable=''.join(ch if 32<=ord(ch)<127 else '.' for ch in c)
        print(' ',a,v,repr(printable[:64]))
