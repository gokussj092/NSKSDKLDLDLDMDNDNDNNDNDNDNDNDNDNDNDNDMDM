import sys, json
sys.path.insert(0,"/home/hatch/workspace/repo-integration/staging-katiba/work/pylibs")
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
from capstone.arm64 import *
data=open("/home/hatch/workspace/repo-integration/staging-katiba/work/libgojni.so",'rb').read()
funcs=json.load(open("/home/hatch/workspace/repo-integration/staging-katiba/work/funcs.json"))
fmap={int(a)+0x523410:n for a,n in funcs}
md=Cs(CS_ARCH_ARM64,CS_MODE_LITTLE_ENDIAN); md.detail=True
def show(start,end,label):
    print(f"\n== {label} {hex(start)}-{hex(end)}")
    regs={}
    for ins in md.disasm(data[start:end],start):
        note=""
        # track adrp/add/mov imm
        if ins.id==ARM64_INS_ADRP and len(ins.operands)>=2:
            regs[ins.operands[0].reg]=ins.operands[1].imm
        elif ins.id==ARM64_INS_ADD and len(ins.operands)>=3 and ins.operands[2].type==ARM64_OP_IMM:
            src=regs.get(ins.operands[1].reg)
            if src is not None:
                val=src+ins.operands[2].imm
                regs[ins.operands[0].reg]=val
                if 0x33da60 <= val < 0x520f60:
                    ctx=data[val:val+64]
                    note=" ; rodata "+hex(val)+" "+repr(''.join(chr(b) if 32<=b<127 else '.' for b in ctx))
        elif ins.id==ARM64_INS_MOV and len(ins.operands)>=2 and ins.operands[1].type==ARM64_OP_IMM:
            regs[ins.operands[0].reg]=ins.operands[1].imm
        if ins.id==ARM64_INS_BL:
            tgt=ins.operands[0].imm
            note+=" ; call "+fmap.get(tgt,hex(tgt))
        print(hex(ins.address),ins.mnemonic,ins.op_str,note)
show(0x1012930,0x1012bd0,"EO")
show(0x1012d50,0x1013020,"DO")
show(0x1012070,0x1012370,"Encrypt")
show(0x1012420,0x1012660,"decrypt")
show(0x1011f10,0x1012070,"GV")
show(0x1012660,0x1012930,"getAppInfo+getAppName")
show(0x1015850,0x1015da0,"CU")
