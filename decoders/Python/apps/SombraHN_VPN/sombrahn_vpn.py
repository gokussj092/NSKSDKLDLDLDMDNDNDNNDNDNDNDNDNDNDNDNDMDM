#!/usr/bin/env python3
"""SombraHN VPN 1.0.0 (com.sombrahn.vpn) decoder for SP-DECODE.

Credits: SP-DECODE / Ghost Developer (@GhostDeve).
Pure standard library (AES-GCM/CBC implemented below, GCM tag verified).

SombraHN is a custom-config client: no live server catalog, no cloud
config service. It imports .shn files (or the same invisible text via
clipboard) and vmess/vless/trojan/ss/hysteria links.
Routes:
  * SNX2 (current): invisible-alphabet (U+2000..U+200F nibbles of
    Base64) container "SNX2" version flags salt[16] iv[12] body;
    body = AES-256-GCM(key, AAD=header6) over zlib(JSON envelope
    {Type, Version, App, Data}). key = HMAC(secret,
    "SOMBRAHN-FILE-KEY-v1"||salt), then optionally
    HMAC(key, "PWD"||PBKDF2-HMAC-SHA256(password, salt, 12000)) and
    HMAC(key, "HWID"||normalized device id). secret recovered
    statically from SnSecureCodec PART_A/PART_B.
  * Legacy: invisible-alphabet Base64 of AES-256-CBC/PKCS7 (zero IV,
    key SHA256(hex(fixed password))) over the same JSON envelope;
    legacy Type SSH/SSL/UDP/HTTP/DNSTT/V2RAY/CUSTOM.
Output JSON is the complete decrypted envelope, every field kept.
"""
import base64, hashlib, hmac, json, sys, zlib

_PART_A = bytes([53, 32, 159, 220, 69, 200, 60, 202, 245, 131, 79, 192, 223, 48, 242, 170, 5, 68, 244, 86, 224, 114, 17, 148, 184, 148, 209, 216, 253, 37, 178, 34])
_PART_B = bytes([16, 178, 117, 9, 169, 5, 255, 227, 23, 27, 8, 95, 50, 213, 255, 202, 52, 169, 8, 60, 85, 169, 135, 85, 86, 139, 255, 12, 75, 204, 119, 39])
_LEGACY_PASSWORD = 'ShnKOlfXgmZSWHMd327'
_MAGIC = b"SNX2"
_ALPHABET = [chr(0x2000+i) for i in range(16)]

class DecodeError(ValueError):
    def __init__(self, code):
        super().__init__(code); self.code = code

def _hmac(key, *parts):
    m = hmac.new(key, digestmod=hashlib.sha256)
    for p in parts: m.update(p)
    return m.digest()

def _secret():
    return bytes(((a ^ b) ^ ((i*31+7) & 0xff)) for i,(a,b) in enumerate(zip(_PART_A,_PART_B)))

def _normalize_hwid(hwid):
    return "".join(c for c in str(hwid).upper() if c.isalnum())

def _derive(salt, password, hwid):
    key = _hmac(_secret(), b"SOMBRAHN-FILE-KEY-v1", salt)
    if password:
        key = _hmac(key, b"PWD", hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 12000, 32))
    if hwid:
        key = _hmac(key, b"HWID", _normalize_hwid(hwid).encode())
    return key

def _from_invisible(text):
    clean = [c for c in text if c in _ALPHABET]
    if len(clean) < 2: return None
    ascii_bytes = bytes((_ALPHABET.index(clean[i])<<4)|_ALPHABET.index(clean[i+1]) for i in range(0, len(clean)-1, 2))
    return base64.b64decode(ascii_bytes)

# --- AES-256-GCM decrypt (encrypt-block only + GHASH, tag checked) ---
def _sbox():
    def mul(a, b):
        r = 0
        while b:
            if b & 1: r ^= a
            a = ((a << 1) ^ 0x11b) & 0xff if a & 0x80 else a << 1
            b >>= 1
        return r
    s = []
    for i in range(256):
        inv = 0
        if i:
            inv = 1
            base, exp = i, 254
            while exp:
                if exp & 1: inv = mul(inv, base)
                base = mul(base, base); exp >>= 1
        y = inv
        for k in range(1, 5):
            y ^= ((inv << k) | (inv >> (8 - k))) & 0xff
        s.append((y ^ 0x63) & 0xff)
    return s
_S = _sbox()
_RCON = [1,2,4,8,16,32,64,128,27,54,108,216,171,77]

def _aes256_block(key, block):
    w = [list(key[i:i+4]) for i in range(0, 32, 4)]
    for i in range(8, 60):
        t = list(w[i-1])
        if i % 8 == 0:
            t = [_S[t[1]] ^ _RCON[i//8-1], _S[t[2]], _S[t[3]], _S[t[0]]]
        elif i % 8 == 4:
            t = [_S[c] for c in t]
        w.append([a ^ b for a, b in zip(w[i-8], t)])
    st = [[block[r + 4*c] for c in range(4)] for r in range(4)]
    def add_rk(rnd):
        for c in range(4):
            for r in range(4):
                st[r][c] ^= w[rnd*4+c][r]
    def xtime(a):
        return ((a << 1) ^ (0x1b if a & 0x80 else 0)) & 0xff
    add_rk(0)
    for rnd in range(1, 15):
        for r in range(4):
            for c in range(4):
                st[r][c] = _S[st[r][c]]
            st[r] = st[r][r:] + st[r][:r]
        if rnd < 14:
            for c in range(4):
                a = [st[r][c] for r in range(4)]
                st[0][c] = xtime(a[0]) ^ (xtime(a[1]) ^ a[1]) ^ a[2] ^ a[3]
                st[1][c] = a[0] ^ xtime(a[1]) ^ (xtime(a[2]) ^ a[2]) ^ a[3]
                st[2][c] = a[0] ^ a[1] ^ xtime(a[2]) ^ (xtime(a[3]) ^ a[3])
                st[3][c] = (xtime(a[0]) ^ a[0]) ^ a[1] ^ a[2] ^ xtime(a[3])
        add_rk(rnd)
    return bytes(st[r][c] for c in range(4) for r in range(4))

def _ghash(h, aad, ct):
    def mul(x, y):
        z = v = 0
        v = y
        for i in range(128):
            if (x >> (127 - i)) & 1: z ^= v
            v = (v >> 1) ^ (0xe1000000000000000000000000000000
                            if v & 1 else 0)
        return z
    hint = int.from_bytes(h, "big")
    y = 0
    for data in (aad, ct):
        for i in range(0, len(data), 16):
            chunk = data[i:i+16].ljust(16, b"\0")
            y = mul(y ^ int.from_bytes(chunk, "big"), hint)
    lens = (len(aad)*8).to_bytes(8, "big") + (len(ct)*8).to_bytes(8, "big")
    return mul(y ^ int.from_bytes(lens, "big"), hint).to_bytes(16, "big")

def _aes_gcm_decrypt(key, nonce, ct_tag, aad):
    if len(ct_tag) < 16:
        raise ValueError("ciphertext too short")
    ct, tag = ct_tag[:-16], ct_tag[-16:]
    h = _aes256_block(key, bytes(16))
    j0 = nonce + b"\0\0\0\x01"
    s = _ghash(h, aad, ct)
    expect = bytes(a ^ b for a, b in zip(s, _aes256_block(key, j0)))
    if not hmac.compare_digest(expect, tag):
        raise ValueError("AES-GCM tag mismatch")
    out = bytearray()
    counter = int.from_bytes(j0, "big")
    for i in range(0, len(ct), 16):
        counter = (counter & ~0xffffffff) | ((counter + 1) & 0xffffffff)
        ks = _aes256_block(key, counter.to_bytes(16, "big"))
        out += bytes(a ^ b for a, b in zip(ct[i:i+16], ks))
    return bytes(out)


# --- AES-CBC decrypt (inverse cipher, for the legacy container) ---
def _inv_sbox():
    inv=[0]*256
    for i,v in enumerate(_S): inv[v]=i
    return inv
_IS=_inv_sbox()
def _aes_decrypt_block(key, block):
    # expand (same schedule as _aes256_block)
    nk=len(key)//4; nr=nk+6
    w=[list(key[i:i+4]) for i in range(0,len(key),4)]
    for i in range(nk,4*(nr+1)):
        t=list(w[i-1])
        if i%nk==0:
            t=[_S[t[1]]^_RCON[i//nk-1],_S[t[2]],_S[t[3]],_S[t[0]]]
        elif nk>6 and i%nk==4:
            t=[_S[c] for c in t]
        w.append([a^b for a,b in zip(w[i-nk],t)])
    st=[[block[r+4*c] for c in range(4)] for r in range(4)]
    def add_rk(rnd):
        for c in range(4):
            for r in range(4): st[r][c]^=w[rnd*4+c][r]
    def mul(a,b):
        r=0
        while b:
            if b&1: r^=a
            a=((a<<1)^0x11b)&0xff if a&0x80 else a<<1; b>>=1
        return r
    add_rk(nr)
    for rnd in range(nr-1,0,-1):
        for r in range(4):
            st[r]=st[r][-r:]+st[r][:-r] if r else st[r]
            st[r]=[_IS[x] for x in st[r]]
        add_rk(rnd)
        for c in range(4):
            a=[st[r][c] for r in range(4)]
            st[0][c]=mul(a[0],14)^mul(a[1],11)^mul(a[2],13)^mul(a[3],9)
            st[1][c]=mul(a[0],9)^mul(a[1],14)^mul(a[2],11)^mul(a[3],13)
            st[2][c]=mul(a[0],13)^mul(a[1],9)^mul(a[2],14)^mul(a[3],11)
            st[3][c]=mul(a[0],11)^mul(a[1],13)^mul(a[2],9)^mul(a[3],14)
    for r in range(4):
        st[r]=st[r][-r:]+st[r][:-r] if r else st[r]
        st[r]=[_IS[x] for x in st[r]]
    add_rk(0)
    return bytes(st[r][c] for c in range(4) for r in range(4))

def _aes_cbc_decrypt(key, data):
    if not data or len(data)%16: raise ValueError("bad CBC length")
    out=bytearray(); prev=bytes(16)
    for i in range(0,len(data),16):
        blk=data[i:i+16]
        dec=_aes_decrypt_block(key,blk)
        out+=bytes(a^b for a,b in zip(dec,prev)); prev=blk
    pad=out[-1]
    if pad<1 or pad>16 or out[-pad:]!=bytes([pad])*pad: raise ValueError("bad padding")
    return bytes(out[:-pad])

def _count_fields(obj):
    if isinstance(obj,dict): return sum(_count_fields(v) for v in obj.values()) or 1
    if isinstance(obj,list): return sum(_count_fields(v) for v in obj)
    return 1

def decode(raw, password=None, hwid=None):
    if isinstance(raw,bytes): raw=raw.decode("utf-8-sig")
    text=raw.strip(" \n\r\t\ufeff")
    if not text: raise DecodeError("DECODE_FAILED")
    if text.startswith("{"):
        return json.loads(text)
    compact="".join(text.split(" ")).replace("\n","").replace("\r","").replace("\t","")
    try: blob=_from_invisible(compact)
    except Exception: blob=None
    if blob and len(blob)>6 and blob[:4]==_MAGIC:
        if len(blob)<50: raise DecodeError("DECODE_FAILED")
        flags=blob[5]
        need_pwd=bool(flags&1); need_hwid=bool(flags&2)
        if need_pwd and not password and need_hwid and not hwid:
            raise DecodeError("HWID_PASSWORD_REQUIRED")
        if need_pwd and not password: raise DecodeError("PASSWORD_REQUIRED")
        if need_hwid and not hwid: raise DecodeError("HWID_REQUIRED")
        header,salt,iv,body=blob[:6],blob[6:22],blob[22:34],blob[34:]
        key=_derive(salt,password if need_pwd else None,hwid if need_hwid else None)
        try:
            plain=zlib.decompress(_aes_gcm_decrypt(key,iv,body,header))
        except Exception:
            raise DecodeError("AUTH_FAILED" if (need_pwd or need_hwid) else "DECODE_FAILED")
        return json.loads(plain.decode("utf-8"))
    # Legacy invisible AES-CBC container.
    try:
        cipher=_from_invisible(compact)
        key=hashlib.sha256(_LEGACY_PASSWORD.encode().hex().upper().encode()).digest()
        plain=_aes_cbc_decrypt(key,cipher)
        return json.loads(plain.decode("utf-8"))
    except DecodeError: raise
    except Exception: raise DecodeError("DECODE_FAILED")

def decode_file(raw, password=None, hwid=None):
    doc=decode(raw,password=password,hwid=hwid)
    return doc,{"fields":_count_fields(doc),"sealed":0,"complete":True}

def _to_invisible(data):
    b64=base64.b64encode(data)
    return "".join(_ALPHABET[b>>4]+_ALPHABET[b&15] for b in b64)

def _selftest():
    import os
    envelope={"Type":"CUSTOM","Version":2,"App":"SombraHN VPN",
      "Data":{"name":"Test","protocol":"SSH","host":"example.com","port":"443",
              "username":"u","password":"p","payload":"GET / HTTP/1.1[crlf]",
              "sniHost":"example.com","proxyHost":"127.0.0.1","proxyPort":"8080",
              "note":"n","creator":"c","expiresAt":0,"locked":False}}
    plain=json.dumps(envelope).encode()
    def enc_gcm(key,nonce,data,aad):
        h=_aes256_block(key,bytes(16)); j0=nonce+b"\0\0\0\x01"
        out=bytearray(); counter=int.from_bytes(j0,"big")
        for i in range(0,len(data),16):
            counter=(counter&~0xffffffff)|((counter+1)&0xffffffff)
            ks=_aes256_block(key,counter.to_bytes(16,"big"))
            out+=bytes(a^b for a,b in zip(data[i:i+16],ks))
        tag=bytes(a^b for a,b in zip(_ghash(h,aad,bytes(out)),_aes256_block(key,j0)))
        return bytes(out)+tag
    for password,hwid,flags in [(None,None,0),("secret",None,1),(None,"ABCD-1234",2),("secret","ABCD-1234",3)]:
        salt,iv=os.urandom(16),os.urandom(12)
        header=_MAGIC+bytes([2,flags])
        body=enc_gcm(_derive(salt,password,hwid),iv,zlib.compress(plain,9),header)
        text=_to_invisible(header+salt+iv+body)
        doc=decode(text,password=password,hwid=hwid)
        assert doc==envelope,(password,hwid)
        # credential gates
        try:
            decode(text); assert flags==0
        except DecodeError as e:
            assert e.code in ("PASSWORD_REQUIRED","HWID_REQUIRED","HWID_PASSWORD_REQUIRED")
    # Legacy CBC round-trip via inverse-cipher check against GCM block fn:
    key=hashlib.sha256(_LEGACY_PASSWORD.encode().hex().upper().encode()).digest()
    pad=16-len(plain)%16; padded=plain+bytes([pad])*pad
    cipher=bytearray(); prev=bytes(16)
    for i in range(0,len(padded),16):
        blk=bytes(a^b for a,b in zip(padded[i:i+16],prev))
        enc=_aes256_block(key,blk); cipher+=enc; prev=enc
    assert decode(_to_invisible(bytes(cipher)))==envelope
    print("selftest OK: SNX2 plain/password/HWID/both + legacy CBC complete, 0 sealed")

if __name__=="__main__":
    if len(sys.argv)<2 or sys.argv[1]=="--selftest":
        _selftest(); raise SystemExit(0)
    data=open(sys.argv[1],"rb").read()
    doc,stats=decode_file(data)
    print(json.dumps(doc,indent=2,ensure_ascii=False))
    print("stats:",stats,file=sys.stderr)
