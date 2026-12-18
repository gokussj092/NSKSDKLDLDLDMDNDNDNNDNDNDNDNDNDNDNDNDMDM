import sys, json
sys.path.insert(0,"/home/hatch/workspace/repo-integration/staging-katiba/work/pylibs")
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
from capstone.arm64 import *
data=open("/home/hatch/workspace/repo-integration/staging-katiba/work/libgojni.so",'rb').read()
funcs=sorted((int(a),n) for a,n in json.load(open("/home/hatch/workspace/repo-integration/staging-katiba/work/funcs.json")))
fmap=dict(funcs)
md=Cs(CS_ARCH_ARM64,CS_MODE_LITTLE_ENDIAN); md.detail=True
targets={0x3552cf,0x348676}
# scan AndroidLibXrayLite + main proxy funcs only, print all rodata string refs with following mov len guess
for j,(addr,name) in enumerate(funcs):
    if 'AndroidLibXrayLite.' not in name: continue
    end=funcs[j+1][0] if j+1<len(funcs) else addr+0x1000
    regs={}
    ins=list(md.disasm(data[addr:end],addr))
    for k,insn in enumerate(ins):
        if insn.id==ARM64_INS_ADRP and len(insn.operands)>=2:
            regs[insn.operands[0].reg]=insn.operands[1].imm
        elif insn.id==ARM64_INS_ADD and len(insn.operands)>=3 and insn.operands[2].type==ARM64_OP_IMM:
            src=regs.get(insn.operands[1].reg)
            if src is not None:
                val=src+insn.operands[2].imm
                regs[insn.operands[0].reg]=val
                if 0x33da60 <= val < 0x520f60:
                    ctx=''.join(chr(b) if 32<=b<127 else '.' for b in data[val:val+48])
                    print(name,hex(insn.address),hex(val),repr(ctx))
