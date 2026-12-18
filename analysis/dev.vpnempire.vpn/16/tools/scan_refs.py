import sys,json,os
sys.path.insert(0,os.path.join(os.path.dirname(os.path.abspath(__file__)),"pylibs"))
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_LITTLE_ENDIAN
from capstone.arm64 import *
BASE=os.path.dirname(os.path.abspath(__file__))
data=open(BASE+'/split/lib/arm64-v8a/libgojni.so','rb').read()
TEXT_VA=0xf2ce70; TEXT_OFF=0xf28e70
def va2off(va):
    if va < 0xf28e64: return va
    if 0xf2ce70 <= va < 0x1aa9200: return va-0x4000
    if 0x1aad200 <= va < 0x1aad200+0x3e1398: return va-0x8000
    return None
funcs=sorted((int(a),n) for a,n in json.load(open(BASE+'/funcs.json')))
md=Cs(CS_ARCH_ARM64,CS_MODE_LITTLE_ENDIAN); md.detail=True
out={}
for j,(entry,name) in enumerate(funcs):
    if 'AndroidLibXrayLite.' not in name: continue
    end=funcs[j+1][0] if j+1<len(funcs) else entry+0x1000
    addr=TEXT_VA+entry; foff=TEXT_OFF+entry; size=end-entry
    regs={}; refs=[]; imms=[]
    for insn in md.disasm(data[foff:foff+size],addr):
        if insn.id==ARM64_INS_ADRP and len(insn.operands)>=2:
            regs[insn.operands[0].reg]=insn.operands[1].imm
        elif insn.id in (ARM64_INS_ADD,ARM64_INS_LDR) and len(insn.operands)>=3:
            # ADD reg, reg, imm ; LDR reg,[reg,imm]
            try:
                if insn.id==ARM64_INS_ADD and insn.operands[2].type==ARM64_OP_IMM:
                    src=regs.get(insn.operands[1].reg)
                    if src is not None:
                        val=src+insn.operands[2].imm; regs[insn.operands[0].reg]=val
                        o=va2off(val)
                        if o is not None and o < 0xf28e64:
                            refs.append([hex(insn.address),hex(val),data[o:o+80].decode('latin1')])
                elif insn.id==ARM64_INS_LDR and insn.operands[1].type==ARM64_OP_MEM:
                    src=regs.get(insn.operands[1].mem.base)
                    if src is not None:
                        val=src+insn.operands[1].mem.disp
                        refs.append([hex(insn.address),'LDR '+hex(val),''])
            except Exception: pass
        elif insn.id==ARM64_INS_MOV and len(insn.operands)>=2 and insn.operands[1].type==ARM64_OP_IMM:
            regs[insn.operands[0].reg]=insn.operands[1].imm
            if insn.operands[1].imm>=16: imms.append([hex(insn.address),insn.operands[0].reg,insn.operands[1].imm])
    if refs or imms: out[name]={'refs':refs,'imms':imms}
json.dump(out,open(BASE+'/refs.json','w'),indent=1)
for name in out:
    if any(k in name for k in ['.CU','.Encrypt','.decrypt','.EO','.DO','.GV','.GC','GetVerNotes']):
        print(name)
        for a,v,c in out[name]['refs']:
            printable=''.join(ch if 32<=ord(ch)<127 else '.' for ch in c)
            print(' ',a,v,repr(printable[:80]))
        print(' imms',out[name]['imms'][:40])
