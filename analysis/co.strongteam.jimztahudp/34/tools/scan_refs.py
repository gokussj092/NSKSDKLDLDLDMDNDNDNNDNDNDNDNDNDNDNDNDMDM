import sys,json,os
sys.path.insert(0,"pylibs")
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_LITTLE_ENDIAN
from capstone.arm64 import *
data=open('split/lib/arm64-v8a/libgojni.so','rb').read()
TEXT_VA=0xf2c000; TEXT_OFF=0xf28000
funcs=sorted((int(a),n) for a,n in json.load(open('funcs.json')))
md=Cs(CS_ARCH_ARM64,CS_MODE_LITTLE_ENDIAN); md.detail=True
targets={'CU','Encrypt','decrypt','EO','DO','GV','GetVerNotes','compareVersion'}
for j,(addr,name) in enumerate(funcs):
    if 'AndroidLibXrayLite.' not in name: continue
    short=name.split('.')[-1]
    if short not in targets: continue
    end=funcs[j+1][0] if j+1<len(funcs) else addr+0x1000
    print('==',name,hex(TEXT_VA+addr),end-addr)
    regs={}
    for insn in md.disasm(data[TEXT_OFF+addr:TEXT_OFF+end],TEXT_VA+addr):
        if insn.id==ARM64_INS_ADRP and len(insn.operands)>=2:
            regs[insn.operands[0].reg]=insn.operands[1].imm
        elif insn.id==ARM64_INS_ADD and len(insn.operands)>=3 and insn.operands[2].type==ARM64_OP_IMM:
            src=regs.get(insn.operands[1].reg)
            if src is not None:
                val=src+insn.operands[2].imm; regs[insn.operands[0].reg]=val
                if 0x380000 <= val < 0x420000:
                    ctx=data[val:val+80]
                    pr=''.join(chr(c) if 32<=c<127 else '.' for c in ctx)
                    print(' ',hex(insn.address),'->',hex(val),repr(pr))
        elif insn.mnemonic in ('mov','movk','movz'):
            print(' ',hex(insn.address),insn.mnemonic,insn.op_str)
