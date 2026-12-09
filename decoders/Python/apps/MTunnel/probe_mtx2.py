#!/usr/bin/env python3
"""Probe MTX2 (.MX) envelope: tries AES ECB/CBC/CTR/CFB/OFB/GCM, ChaCha20-Poly1305,
XXTEA (HX variant + standard delta) and repeating-XOR over plausible offsets/keys.

Reference: subscriber script MTunnel_1_jymm.py (HCTools HCDecryptor, GPL v3):
  key = SHA1(password)[:16], AES-ECB, plaintext contains '[splitConfig]'.
The .MX file does NOT open with that script as-is (not UTF-8, 1194 bytes is not
a multiple of 16 after the 4-byte MTX2 magic), so this probe explores the
envelope systematically. A hit prints; silence means no combination opened.
"""
import hashlib, struct, sys, zlib
from Crypto.Cipher import AES, ChaCha20_Poly1305
from Crypto.Util import Counter

DATA = open('/home/hatch/workspace/user/files/_BAIT-SINSALDO__2_4u0o.MX', 'rb').read()

KEYS = ['hc_reborn___7', 'hc_reborn_tester', 'hc_reborn_tester_5', 'hc_reborn_7',
        'hc_reborn_6', 'hc_reborn_5', 'hc_reborn_4', 'hc_reborn_3', 'hc_reborn_2',
        'hc_reborn_1', 'hc_reborn10', 'hc_reborn9', 'hc_reborn8', 'hc_reborn7',
        'keY_secReaT_hc', 'keY_secReaT_hc1', 'keY_secReaT_hc2',
        'keY_secReaT_hc_reborn', 'keY_secReaT_hc_reborn1', 'keY_secReaT_hc_2',
        'keY_secReaT_hc_reborn3', 'keY_secReaT_hc_reborn4', 'keY_secReaT_hc_reborn5',
        'keY_secReaT_hc_reborn6', 'keY_secReaT_te4Z9', 'keY_secReaT_te4Z10',
        'keY_secReaT_te4Z11', 'keY_secReaT_e',
        'mtunnel', 'MTunnel', 'MTUNNEL', 'mtunnel1', 'mTunnel', 'MTX2', 'mtx2',
        'bait', 'BAIT', 'Bait', 'sinsaldo', 'BAIT-SINSALDO', 'BAITSINSALDO',
        'sin saldo', 'SIN SALDO', 'bait sin saldo', 'mtunnelbait', 'free',
        'internet', 'gratis', 'mexico', 'telcel', 'Telcel', 'altan', 'Altan',
        'tunnel', 'Tunnel', 'mx', 'MX', 'mxtunnel', 'MXTunnel', 'mtunnelpro',
        'MTunnelPro', 'Princie!']

def kvars(k):
    kb = k.encode()
    return [('sha1_16', hashlib.sha1(kb).digest()[:16]),
            ('md5', hashlib.md5(kb).digest()),
            ('sha256_16', hashlib.sha256(kb).digest()[:16]),
            ('sha256_32', hashlib.sha256(kb).digest()),
            ('raw16', (kb + b'\x00' * 16)[:16]),
            ('raw32', (kb + b'\x00' * 32)[:32])]

def printable(b):
    return sum(32 <= x < 127 or x in (9, 10, 13) for x in b) / max(1, len(b))

def looks_like_plaintext(pt):
    if b'splitConfig' in pt:
        return 'splitConfig'
    if pt[:1] == b'{' and printable(pt) > 0.8:
        return 'json?'
    if printable(pt) > 0.92:
        return 'printable'
    for magic, name in ((b'\x1f\x8b', 'gzip'), (b'\x78\x9c', 'zlib'), (b'\x78\x01', 'zlib'),
                        (b'\x78\xda', 'zlib'), (b'BZh', 'bz2'), (b'PK\x03\x04', 'zip')):
        if pt[:len(magic)] == magic:
            return 'compressed:' + name
    return None

def report(tag, pt):
    print('*** HIT', tag, '| verdict:', looks_like_plaintext(pt), '| head:', pt[:160])
    return True

hits = 0
# --- AES block + stream modes ---
for k in KEYS:
    for dname, dk in kvars(k):
        for off in (4, 6, 10, 20, 26):
            body = DATA[off:]
            for mode, mname in ((AES.MODE_CTR, 'CTR'), (AES.MODE_CFB, 'CFB'), (AES.MODE_OFB, 'OFB')):
                for iv in (b'\x00' * 16, DATA[4:20]):
                    try:
                        if mode == AES.MODE_CTR:
                            ctr = Counter.new(128, initial_value=int.from_bytes(iv, 'big'))
                            c = AES.new(dk, AES.MODE_CTR, counter=ctr)
                        else:
                            c = AES.new(dk, mode, iv=iv)
                        pt = c.decrypt(body)
                    except Exception:
                        continue
                    if looks_like_plaintext(pt):
                        hits += report(f'AES-{mname} key={k} deriv={dname} off={off} iv={iv[:4].hex()}', pt)
            # CBC on 16-aligned truncation
            trunc = body[:len(body) // 16 * 16]
            if len(trunc) >= 32:
                for iv in (b'\x00' * 16, DATA[4:20]):
                    try:
                        pt = AES.new(dk, AES.MODE_CBC, iv=iv).decrypt(trunc)
                    except Exception:
                        continue
                    if looks_like_plaintext(pt):
                        hits += report(f'AES-CBC key={k} deriv={dname} off={off} iv={iv[:4].hex()}', pt)
            # ECB on 16-aligned truncation
            try:
                pt = AES.new(dk, AES.MODE_ECB).decrypt(trunc)
            except Exception:
                continue
            if looks_like_plaintext(pt):
                hits += report(f'AES-ECB key={k} deriv={dname} off={off}', pt)
        # GCM / ChaCha20-Poly1305: nonce after magic, tag = last 16 bytes
        for nonce, ct in ((DATA[4:16], DATA[16:]), (DATA[4:20], DATA[20:]),
                          (DATA[4:28], DATA[28:])):
            for cls, cname in ((AES, 'AES-GCM'), (ChaCha20_Poly1305, 'ChaCha20-Poly1305')):
                try:
                    if cls is AES:
                        c = AES.new(dk, AES.MODE_GCM, nonce=nonce)
                    else:
                        c = ChaCha20_Poly1305.new(key=dk, nonce=nonce)
                    pt = c.decrypt_and_verify(ct[:-16], ct[-16:])
                    hits += report(f'{cname} key={k} deriv={dname} nonce_len={len(nonce)}', pt)
                except Exception:
                    pass

# --- XXTEA (HX APK variant delta 0x9e5729b1 + standard 0x9e3779b9) ---
MASK = 0xFFFFFFFF

def _mx(total, y, z, pos, e, key):
    return (((total ^ y) + (key[(pos & 3) ^ e] ^ z))
            ^ (((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4)))) & MASK

def xxtea_decrypt(blob, key_bytes, delta):
    if len(blob) < 8 or len(blob) % 4:
        return None
    values = list(struct.unpack('<' + 'I' * (len(blob) // 4), blob))
    key = struct.unpack('<4I', key_bytes[:16].ljust(16, b'\x00'))
    count = len(values)
    total = ((6 + 52 // count) * delta) & MASK
    y = values[0]
    while total:
        e = (total >> 2) & 3
        for pos in range(count - 1, 0, -1):
            values[pos] = (values[pos] - _mx(total, y, values[pos - 1], pos, e, key)) & MASK
            y = values[pos]
        values[0] = (values[0] - _mx(total, y, values[-1], 0, e, key)) & MASK
        y = values[0]
        total = (total - delta) & MASK
    length = values[-1]
    maximum = count * 4 - 4
    if not (maximum - 3 <= length <= maximum):
        return None
    return struct.pack('<' + 'I' * (count - 1), *values[:-1])[:length]

for k in KEYS:
    kb = k.encode()
    for off in (4, 6, 10, 20):
        body = DATA[off:]
        body = body[:len(body) // 4 * 4]
        for delta in (0x9e5729b1, 0x9E3779B9):
            pt = xxtea_decrypt(body, kb, delta)
            if pt is not None and looks_like_plaintext(pt):
                hits += report(f'XXTEA key={k} off={off} delta={delta:#x}', pt)

# --- repeating XOR with short keys / single byte ---
for k in KEYS:
    kb = k.encode()
    for off in (4, 0):
        pt = bytes(b ^ kb[i % len(kb)] for i, b in enumerate(DATA[off:]))
        if looks_like_plaintext(pt):
            hits += report(f'XOR-repeating key={k} off={off}', pt)
for sb in range(256):
    pt = bytes(b ^ sb for b in DATA[4:])
    if b'splitConfig' in pt or printable(pt) > 0.95:
        hits += report(f'XOR-single byte={sb:#x}', pt)

print('total hits:', hits)
sys.exit(0 if hits else 1)
