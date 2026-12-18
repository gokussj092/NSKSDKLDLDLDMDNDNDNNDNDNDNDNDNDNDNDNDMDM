import base64, struct
def legacy(text):
    seed=bytes(x^63 for x in [7,6,11,12,122,7,125,7,123,123,122,13,9,9,11,9,8,121,124,13,125,121,10,9,14,8,13,6,9,15])
    key=bytearray((i*29)%255+1 for i in range(32))
    for i,c in enumerate(seed):
        k=key[i%32];key[i%32]=((((k>>5)|(k<<3))^((i+7)*c))^((i*13)%255))&255
    for _ in range(3):
        for i in range(31):key[i]=(key[i]^((key[i]%7)+key[i+1]))&255
    s=''.join(text.split()); s+='='*(-len(s)%4)
    raw=base64.b64decode(s)
    nonce,n=struct.unpack_from('>II',raw)
    print('nonce',nonce,'declared',n,'actual',len(raw)-8)
    out=bytearray()
    for i,c in enumerate(raw[8:]):
        x=c^((i*7+13)&255);out.append((((x<<5)|(x>>3))&255)^key[i%32]^((nonce>>((i%4)*8))&255))
    return bytes(out)
