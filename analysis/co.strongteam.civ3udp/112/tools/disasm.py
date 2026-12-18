import json, os
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
from capstone.arm64 import *
W=os.path.dirname(os.path.abspath(__file__))
data=open(os.path.join(W,'libgojni.so'),'rb').read()
funcs=json.load(open(os.path.join(W,'funcs.json')))
TEXT_VA=0x5258c0; TEXT_OFF=0x5218c0
fmap={TEXT_VA+a:n for a,n in funcs}
md=Cs(CS_ARCH_ARM64,CS_MODE_LITTLE_ENDIAN); md.detail=True
def show(entryoff,endoff,label):
    start=TEXT_VA+entryoff; end=TEXT_VA+endoff
    print(f"\n== {label} VA {hex(start)}-{hex(end)}")
    regs={}
    for ins in md.disasm(data[TEXT_OFF+entryoff:TEXT_OFF+endoff],start):
        note=""
        if ins.id==ARM64_INS_ADRP and len(ins.operands)>=2:
            regs[ins.operands[0].reg]=ins.operands[1].imm
        elif ins.id==ARM64_INS_ADD and len(ins.operands)>=3 and ins.operands[2].type==ARM64_OP_IMM:
            src=regs.get(ins.operands[1].reg)
            if src is not None:
                val=src+ins.operands[2].imm; regs[ins.operands[0].reg]=val
                if 0x33d2e0 <= val < 0x51f7b0:
                    ctx=data[val:val+90]
                    note=" ; rodata "+hex(val)+" "+repr(''.join(chr(b) if 32<=b<127 else '.' for b in ctx))
        elif ins.id==ARM64_INS_MOV and len(ins.operands)>=2 and ins.operands[1].type==ARM64_OP_IMM:
            regs[ins.operands[0].reg]=ins.operands[1].imm
        if ins.id==ARM64_INS_BL:
            note+=" ; call "+fmap.get(ins.operands[0].imm,hex(ins.operands[0].imm))
        print(hex(ins.address),ins.mnemonic,ins.op_str,note)
if __name__=='__main__':
    names={n:a for a,n in funcs}
    order=[a for a,n in funcs]
    for label in ["github.com/2dust/AndroidLibXrayLite.CU","github.com/2dust/AndroidLibXrayLite.Encrypt","github.com/2dust/AndroidLibXrayLite.decrypt","github.com/2dust/AndroidLibXrayLite.EO","github.com/2dust/AndroidLibXrayLite.DO"]:
        a=names[label]; i=order.index(a); show(a,order[i+1],label)
