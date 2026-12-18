import struct,sys
data=open('/home/hatch/workspace/batch-vlx-bee-ignix/bee/work/native/lib/arm64-v8a/libgojni.so','rb').read()
TEXT_OFF=0x522180; TEXT_VA=0x522180; TEXT_SZ=0xb4ab74
words=struct.unpack('<%dI'%(TEXT_SZ//4),data[TEXT_OFF:TEXT_OFF+TEXT_SZ//4*4])
targets=[int(x,16) for x in sys.argv[1:]]
# track adrp regs
adrp={}
for i,w in enumerate(words):
 va=TEXT_VA+i*4
 if (w & 0x9f000000)==0x90000000: # adrp
  rd=w&31; immlo=(w>>29)&3; immhi=(w>>5)&0x7ffff
  imm=(immhi<<2)|immlo
  if imm & (1<<20): imm-=1<<21
  adrp[rd]=(va & ~0xfff)+(imm<<12)
 elif (w & 0xff800000)==0x91000000: # add imm 64
  rd=w&31; rn=(w>>5)&31; imm=(w>>10)&0xfff; sh=(w>>22)&1
  if sh: imm<<=12
  if rn in adrp:
   addr=adrp[rn]+imm
   for t in targets:
    if abs(addr-t)<64:
     print(f"xref va={va:#x} -> {addr:#x} (target {t:#x} delta {addr-t}) rd=x{rd}")
   adrp[rd]=addr
 # movz/movk tracking skipped
