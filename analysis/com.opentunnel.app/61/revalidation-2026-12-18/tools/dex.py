import struct, sys, json
data=open('base/classes.dex','rb').read()
def u32(o): return struct.unpack_from('<I',data,o)[0]
def u16(o): return struct.unpack_from('<H',data,o)[0]
# header offsets
string_ids_size, string_ids_off = u32(56), u32(60)
type_ids_size, type_ids_off = u32(64), u32(68)
proto_ids_size, proto_ids_off = u32(72), u32(76)
field_ids_size, field_ids_off = u32(80), u32(84)
method_ids_size, method_ids_off = u32(88), u32(92)
class_defs_size, class_defs_off = u32(96), u32(100)
def uleb(o):
    r=0;s=0
    while True:
        b=data[o];o+=1;r|=(b&0x7f)<<s
        if not b&0x80: return r,o
        s+=7
strings=[]
for i in range(string_ids_size):
    off=u32(string_ids_off+i*4); ln,p=uleb(off)
    end=data.index(b'\x00',p)
    strings.append(data[p:end].decode('utf-8','replace'))
types=[strings[u32(type_ids_off+i*4)] for i in range(type_ids_size)]
def proto(i):
    o=proto_ids_off+i*12; shorty,ret,params=u32(o),u32(o+4),u32(o+8)
    ps=[]
    if params:
        n=u32(params); ps=[types[u16(params+4+j*2)] for j in range(n)]
    return f"({','.join(ps)}){types[ret]}"
fields=[]
for i in range(field_ids_size):
    o=field_ids_off+i*8; cls,typ,name=u16(o),u16(o+2),u32(o+4)
    fields.append(f"{types[cls]}->{strings[name]}:{types[typ]}")
methods=[]
for i in range(method_ids_size):
    o=method_ids_off+i*8; cls,pr,name=u16(o),u16(o+2),u32(o+4)
    methods.append(f"{types[cls]}->{strings[name]}{proto(pr)}")
if __name__=='__main__' and len(sys.argv)>1 and sys.argv[1]=='strings':
    pat=sys.argv[2].lower() if len(sys.argv)>2 else ''
    for i,s in enumerate(strings):
        if pat in s.lower(): print(i,repr(s))

# class defs + code disasm (subset)
OPNAMES={0x00:'nop',0x01:'move',0x02:'move/from16',0x03:'move/16',0x04:'move-wide',0x07:'move-object',0x08:'move-object/from16',0x0a:'move-result',0x0b:'move-result-wide',0x0c:'move-result-object',0x0d:'move-exception',0x0e:'return-void',0x0f:'return',0x10:'return-wide',0x11:'return-object',0x12:'const/4',0x13:'const/16',0x14:'const',0x15:'const/high16',0x16:'const-wide/16',0x17:'const-wide/32',0x18:'const-wide',0x19:'const-wide/high16',0x1a:'const-string',0x1b:'const-string/jumbo',0x1c:'const-class',0x1d:'monitor-enter',0x1e:'monitor-exit',0x1f:'check-cast',0x20:'instance-of',0x21:'array-length',0x22:'new-instance',0x23:'new-array',0x24:'filled-new-array',0x25:'filled-new-array/range',0x26:'fill-array-data',0x27:'throw',0x28:'goto',0x29:'goto/16',0x2a:'goto/32',0x2b:'packed-switch',0x2c:'sparse-switch',0x2d:'cmpl-float',0x2e:'cmpg-float',0x2f:'cmpl-double',0x30:'cmpg-double',0x31:'cmp-long',0x32:'if-eq',0x33:'if-ne',0x34:'if-lt',0x35:'if-ge',0x36:'if-gt',0x37:'if-le',0x38:'if-eqz',0x39:'if-nez',0x3a:'if-ltz',0x3b:'if-gez',0x3c:'if-gtz',0x3d:'if-lez',0x44:'aget',0x45:'aget-wide',0x46:'aget-object',0x47:'aget-boolean',0x48:'aget-byte',0x49:'aget-char',0x4a:'aget-short',0x4b:'aput',0x4c:'aput-wide',0x4d:'aput-object',0x4e:'aput-boolean',0x4f:'aput-byte',0x50:'aput-char',0x51:'aput-short',0x52:'iget',0x53:'iget-wide',0x54:'iget-object',0x55:'iget-boolean',0x56:'iget-byte',0x57:'iget-char',0x58:'iget-short',0x59:'iput',0x5a:'iput-wide',0x5b:'iput-object',0x5c:'iput-boolean',0x5d:'iput-byte',0x5e:'iput-char',0x5f:'iput-short',0x60:'sget',0x61:'sget-wide',0x62:'sget-object',0x63:'sget-boolean',0x64:'sget-byte',0x65:'sget-char',0x66:'sget-short',0x67:'sput',0x68:'sput-wide',0x69:'sput-object',0x6a:'sput-boolean',0x6b:'sput-byte',0x6c:'sput-char',0x6d:'sput-short',0x6e:'invoke-virtual',0x6f:'invoke-super',0x70:'invoke-direct',0x71:'invoke-static',0x72:'invoke-interface',0x74:'invoke-virtual/range',0x75:'invoke-super/range',0x76:'invoke-direct/range',0x77:'invoke-static/range',0x78:'invoke-interface/range',0x7b:'neg-int',0x7c:'not-int',0x7d:'neg-long',0x7f:'neg-float',0x80:'neg-double',0x81:'int-to-long',0x82:'int-to-float',0x83:'int-to-double',0x84:'long-to-int',0x85:'long-to-float',0x86:'long-to-double',0x87:'float-to-int',0x88:'float-to-long',0x89:'float-to-double',0x8a:'double-to-int',0x8b:'double-to-long',0x8c:'double-to-float',0x8d:'int-to-byte',0x8e:'int-to-char',0x8f:'int-to-short',0x90:'add-int',0x91:'sub-int',0x92:'mul-int',0x93:'div-int',0x94:'rem-int',0x95:'and-int',0x96:'or-int',0x97:'xor-int',0x98:'shl-int',0x99:'shr-int',0x9a:'ushr-int',0xb0:'add-int/2addr',0xb1:'sub-int/2addr',0xb2:'mul-int/2addr',0xb3:'div-int/2addr',0xb4:'rem-int/2addr',0xb5:'and-int/2addr',0xb6:'or-int/2addr',0xb7:'xor-int/2addr',0xb8:'shl-int/2addr',0xb9:'shr-int/2addr',0xba:'ushr-int/2addr',0xd0:'add-int/lit16',0xd1:'rsub-int',0xd2:'mul-int/lit16',0xd3:'div-int/lit16',0xd4:'rem-int/lit16',0xd5:'and-int/lit16',0xd6:'or-int/lit16',0xd7:'xor-int/lit16',0xd8:'add-int/lit8',0xd9:'rsub-int/lit8',0xda:'mul-int/lit8',0xdb:'div-int/lit8',0xdc:'rem-int/lit8',0xdd:'and-int/lit8',0xde:'or-int/lit8',0xdf:'xor-int/lit8',0xe0:'shl-int/lit8',0xe1:'shr-int/lit8',0xe2:'ushr-int/lit8'}
# instruction lengths in 16-bit units by format approx
def insn_len(op):
    if op in (0x00,0x01,0x04,0x07,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10,0x11,0x12,0x1d,0x1e,0x21,0x27,0x28) or 0x7b<=op<=0x8f or 0xb0<=op<=0xcf: return 1
    if op in (0x02,0x05,0x08,0x13,0x15,0x16,0x19,0x1a,0x1c,0x1f,0x20,0x22,0x23,0x29,0x38,0x39,0x3a,0x3b,0x3c,0x3d) or 0x2d<=op<=0x31 or 0x44<=op<=0x6d or 0x90<=op<=0xaf or 0xd0<=op<=0xe2: return 2
    if op in (0x03,0x06,0x09,0x14,0x17,0x1b,0x24,0x25,0x26,0x2a,0x2b,0x2c) or 0x32<=op<=0x37 or 0x6e<=op<=0x72 or 0x74<=op<=0x78: return 3
    if op==0x18: return 5
    if op in (0xfa,0xfb,0xfc,0xfd): return 4
    if op in (0xfe,0xff): return 2
    return 1
def disasm(code_off):
    regs,ins,outs,tries,debug,insns_size=struct.unpack_from('<HHHHII',data,code_off)
    base=code_off+16; i=0; out=[]
    while i<insns_size:
        w=u16(base+i*2); op=w&0xff; ln=insn_len(op)
        if op==0x00 and (w>>8) in (1,2,3):
            ident=w>>8
            if ident==1: ln=4+u16(base+(i+1)*2)*2
            elif ident==2: ln=2+u16(base+(i+1)*2)*4
            else:
                ew=u16(base+(i+1)*2); sz=u32(base+(i+2)*2); ln=4+(sz*ew+1)//2
            out.append(f"{i:04x}: payload ident={ident} len={ln}"); i+=ln; continue
        words=[u16(base+(i+j)*2) for j in range(ln)]
        note=''
        if op==0x1a and words[1]<len(strings): note=' ; '+repr(strings[words[1]])
        elif op==0x1b and (words[1]|(words[2]<<16))<len(strings): note=' ; '+repr(strings[words[1]|(words[2]<<16)])
        elif op in (0x1c,0x1f,0x20,0x22,0x23) and words[1]<len(types): note=' ; '+types[words[1]]
        elif 0x52<=op<=0x6d and words[1]<len(fields): note=' ; '+fields[words[1]]
        elif (0x6e<=op<=0x72 or 0x74<=op<=0x78) and words[1]<len(methods): note=' ; '+methods[words[1]]
        elif op==0x12:
            v=(w>>12)&0xf; note=f' ; v{(w>>8)&0xf}={v-16 if v>=8 else v}'
        elif op in (0x13,0x16): note=f' ; ={struct.unpack("<h",struct.pack("<H",words[1]))[0]}'
        elif op==0x14: note=f' ; ={words[1]|(words[2]<<16):#x}'
        out.append(f"{i:04x}: {OPNAMES.get(op,hex(op))} {' '.join(f'{x:04x}' for x in words)}{note}")
        i+=ln
    return out
def classes():
    res={}
    for ci in range(class_defs_size):
        o=class_defs_off+ci*32
        cls,access,super_,interfaces,source,annot,class_data,static_vals=struct.unpack_from('<IIIIIIII',data,o)
        res[types[cls]]=(access,class_data)
    return res
def class_members(class_data):
    if not class_data: return [],[],[],[]
    p=class_data
    sf, p = uleb(p); inf,p=uleb(p); dm,p=uleb(p); vm,p=uleb(p)
    def rd_fields(n,p):
        idx=0;out=[]
        for _ in range(n):
            d,p=uleb(p); idx+=d; acc,p=uleb(p); out.append((fields[idx],acc))
        return out,p
    def rd_methods(n,p):
        idx=0;out=[]
        for _ in range(n):
            d,p=uleb(p); idx+=d; acc,p=uleb(p); code,p=uleb(p); out.append((methods[idx],acc,code))
        return out,p
    a,p=rd_fields(sf,p); b,p=rd_fields(inf,p); c,p=rd_methods(dm,p); d,p=rd_methods(vm,p)
    return a,b,c,d
