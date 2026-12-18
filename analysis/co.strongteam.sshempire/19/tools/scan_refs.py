import sys,json
import os
sys.path.insert(0,os.path.join(os.getcwd(),"pylibs"))
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_LITTLE_ENDIAN
from capstone.arm64 import *
data=open('split/lib/arm64-v8a/libgojni.so','rb').read()
TEXT_VA=0xf2dda0; TEXT_OFF=0xf29da0
funcs=sorted((int(a),n) for a,n in json.load(open('funcs.json')))
md=Cs(CS_ARCH_ARM64,CS_MODE_LITTLE_ENDIAN); md.detail=True
targets={'CU','Encrypt','decrypt','EO','DO','GV','GC','GetVerNotes','compareVersion','randomLetter','isSecured'}
for j,(off,name) in enumerate(funcs):
    if 'AndroidLibXrayLite.' not in name: continue
    short=name.split('.')[-1]
    if short not in targets: continue
    end=funcs[j+1][0] if j+1<len(funcs) else off+0x1000
    print('==',name,hex(TEXT_VA+off),end-off)
    regs={}
    for insn in md.disasm(data[TEXT_OFF+off:TEXT_OFF+end],TEXT_VA+off):
        if insn.id==ARM64_INS_ADRP and len(insn.operands)>=2:
            regs[insn.operands[0].reg]=insn.operands[1].imm
        elif insn.id in (ARM64_INS_ADD,ARM64_INS_SUB) and len(insn.operands)>=3 and insn.operands[2].type==ARM64_OP_IMM:
            src=regs.get(insn.operands[1].reg)
            if src is not None:
                val=src+insn.operands[2].imm if insn.id==ARM64_INS_ADD else src-insn.operands[2].imm
                regs[insn.operands[0].reg]=val
                if 0x300000 <= val < 0x500000:
                    ctx=data[val:val+80]
                    pr=''.join(chr(c) if 32<=c<127 else '.' for c in ctx)
                    print(' ',hex(insn.address),'->',hex(val),repr(pr))
        elif insn.id==ARM64_INS_MOV and len(insn.operands)>=2 and insn.operands[1].type==ARM64_OP_IMM:
            regs[insn.operands[0].reg]=insn.operands[1].imm
            print('  mov',hex(insn.address),insn.op_str)
        elif insn.mnemonic in ('movk','movz'):
            print(' ',insn.mnemonic,hex(insn.address),insn.op_str)
