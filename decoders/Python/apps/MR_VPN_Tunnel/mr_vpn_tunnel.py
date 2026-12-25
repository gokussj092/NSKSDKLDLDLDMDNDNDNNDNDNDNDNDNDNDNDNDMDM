#!/usr/bin/env python3
"""MR VPN TUNNEL 1.0.597 (com.sshproxy.vpn) decoder for SP-DECODE (CAT 173).
Credits: SP-DECODE / Ghost Developer (@GhostDeve). Python stdlib only.

Routes:
  .ml file  MVCP v3: AES-256-GCM. flags=0 fixed embedded key;
            flags=1 PBKDF2-HMAC-SHA256(password, salt16, 600000|210000).
  text      MRVPN://V2.<base62>: ChaCha20-Poly1305, key derived in
            libmrvpn-v2.so from SHA-256(signing cert) + fixed constants
            + package name; ECDSA P-256 signature over header+ciphertext.
  text      MRVPN://<base62> legacy v1: AES-GCM with a key fetched at
            runtime from Firestore v1_keys/current (needs Firebase Auth);
            not decryptable offline -- reported, not attempted.

Usage:
  mrv8_decode.py file.ml [--password PW]
  mrv8_decode.py --text 'MRVPN://V2....'
Output: JSON (header metadata + decrypted config). Credentials inside a
decrypted config are printed only because the user supplied the file/text
(and password, when protected).
"""
import argparse, base64, hashlib, hmac, json, struct, sys

class DecodeError(ValueError):
    def __init__(self, code):
        super().__init__(code); self.code = code

# ---------- AES-256-GCM (pure python) ----------
_SBOX = [99,124,119,123,242,107,111,197,48,1,103,43,254,215,171,118,202,130,201,125,250,89,71,240,173,212,162,175,156,164,114,192,183,253,147,38,54,63,247,204,52,165,229,241,113,216,49,21,4,199,35,195,24,150,5,154,7,18,128,226,235,39,178,117,9,131,44,26,27,110,90,160,82,59,214,179,41,227,47,132,83,209,0,237,32,252,177,91,106,203,190,57,74,76,88,207,208,239,170,251,67,77,51,133,69,249,2,127,80,60,159,168,81,163,64,143,146,157,56,245,188,182,218,33,16,255,243,210,205,12,19,236,95,151,68,23,196,167,126,61,100,93,25,115,96,129,79,220,34,42,144,136,70,238,184,20,222,94,11,219,224,50,58,10,73,6,36,92,194,211,172,98,145,149,228,121,231,200,55,109,141,213,78,169,108,86,244,234,101,122,174,8,186,120,37,46,28,166,180,198,232,221,116,31,75,189,139,138,112,62,181,102,72,3,246,14,97,53,87,185,134,193,29,158,225,248,152,17,105,217,142,148,155,30,135,233,206,85,40,223,140,161,137,13,191,230,66,104,65,153,45,15,176,84,187,22]
_RCON = [1,2,4,8,16,32,64,128,27,54,108,216,171,77]
def _aes_key_expand(key):
    Nk = len(key)//4; Nr = Nk+6
    w = [list(key[i*4:i*4+4]) for i in range(Nk)]
    for i in range(Nk, 4*(Nr+1)):
        t = list(w[i-1])
        if i % Nk == 0:
            t = [_SBOX[t[1]] ^ _RCON[i//Nk-1], _SBOX[t[2]], _SBOX[t[3]], _SBOX[t[0]]]
        elif Nk > 6 and i % Nk == 4:
            t = [_SBOX[c] for c in t]
        w.append([w[i-Nk][j] ^ t[j] for j in range(4)])
    return w, Nr
def _xtime(a): return ((a << 1) ^ (0x1b if a & 0x80 else 0)) & 0xff
def _aes_encrypt_block(key, block):
    w, Nr = _aes_key_expand(key)
    s = [[block[r+4*c] ^ w[c][r] for c in range(4)] for r in range(4)]
    for rnd in range(1, Nr+1):
        s = [[_SBOX[s[r][c]] for c in range(4)] for r in range(4)]
        s = [[s[r][(c+r) % 4] for c in range(4)] for r in range(4)]
        if rnd < Nr:
            for c in range(4):
                a = [s[r][c] for r in range(4)]
                s[0][c] = _xtime(a[0]) ^ (_xtime(a[1]) ^ a[1]) ^ a[2] ^ a[3]
                s[1][c] = a[0] ^ _xtime(a[1]) ^ (_xtime(a[2]) ^ a[2]) ^ a[3]
                s[2][c] = a[0] ^ a[1] ^ _xtime(a[2]) ^ (_xtime(a[3]) ^ a[3])
                s[3][c] = (_xtime(a[0]) ^ a[0]) ^ a[1] ^ a[2] ^ _xtime(a[3])
        for c in range(4):
            for r in range(4): s[r][c] ^= w[rnd*4+c][r]
    return bytes(s[r][c] for c in range(4) for r in range(4))
def _ghash(h, aad, ct):
    def mul(x, y):
        z = 0; v = y
        for i in range(128):
            if (x >> (127-i)) & 1: z ^= v
            v = (v >> 1) ^ (0xe1000000000000000000000000000000 if v & 1 else 0)
        return z
    H = int.from_bytes(h, 'big'); y = 0
    for data in (aad, ct):
        for i in range(0, len(data), 16):
            blk = data[i:i+16].ljust(16, b'\0')
            y = mul(y ^ int.from_bytes(blk, 'big'), H)
    lens = struct.pack('>QQ', len(aad)*8, len(ct)*8)
    return mul(y ^ int.from_bytes(lens, 'big'), H).to_bytes(16, 'big')
def aes_gcm_decrypt(key, nonce, ct_tag, aad):
    if len(ct_tag) < 16: raise ValueError('ciphertext too short')
    ct, tag = ct_tag[:-16], ct_tag[-16:]
    H = _aes_encrypt_block(key, b'\0'*16)
    J0 = nonce + b'\0\0\0\x01'
    s = _ghash(H, aad, ct)
    calc = bytes(a ^ b for a, b in zip(s, _aes_encrypt_block(key, J0)))
    if not hmac.compare_digest(calc, tag): raise ValueError('AES-GCM tag mismatch (wrong password or corrupt)')
    out = bytearray(); ctr = 2
    for i in range(0, len(ct), 16):
        ks = _aes_encrypt_block(key, nonce + struct.pack('>I', ctr)); ctr += 1
        out += bytes(a ^ b for a, b in zip(ct[i:i+16], ks))
    return bytes(out)

# ---------- ChaCha20-Poly1305 (pure python) ----------
def _chacha_block(key, counter, nonce):
    consts = struct.unpack('<4I', b'expand 32-byte k')
    st = list(consts) + list(struct.unpack('<8I', key)) + [counter] + list(struct.unpack('<3I', nonce))
    x = list(st)
    def qr(a, b, c, d):
        x[a] = (x[a] + x[b]) & 0xffffffff; x[d] ^= x[a]; x[d] = ((x[d] << 16) | (x[d] >> 16)) & 0xffffffff
        x[c] = (x[c] + x[d]) & 0xffffffff; x[b] ^= x[c]; x[b] = ((x[b] << 12) | (x[b] >> 20)) & 0xffffffff
        x[a] = (x[a] + x[b]) & 0xffffffff; x[d] ^= x[a]; x[d] = ((x[d] << 8) | (x[d] >> 24)) & 0xffffffff
        x[c] = (x[c] + x[d]) & 0xffffffff; x[b] ^= x[c]; x[b] = ((x[b] << 7) | (x[b] >> 25)) & 0xffffffff
    for _ in range(10):
        qr(0,4,8,12); qr(1,5,9,13); qr(2,6,10,14); qr(3,7,11,15)
        qr(0,5,10,15); qr(1,6,11,12); qr(2,7,8,13); qr(3,4,9,14)
    return struct.pack('<16I', *[((x[i] + st[i]) & 0xffffffff) for i in range(16)])
def _chacha_xor(key, nonce, counter, data):
    out = bytearray()
    for i in range(0, len(data), 64):
        ks = _chacha_block(key, counter, nonce); counter += 1
        out += bytes(a ^ b for a, b in zip(data[i:i+64], ks))
    return bytes(out)
def _poly1305(msg, key32):
    r = int.from_bytes(key32[:16], 'little') & 0x0ffffffc0ffffffc0ffffffc0fffffff
    s = int.from_bytes(key32[16:], 'little'); p = (1 << 130) - 5; acc = 0
    for i in range(0, len(msg), 16):
        blk = msg[i:i+16]
        acc = ((acc + int.from_bytes(blk, 'little') + (1 << (8*len(blk)))) * r) % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, 'little')
def chacha_poly_decrypt(key, nonce, ct_tag, aad):
    if len(ct_tag) < 16: raise ValueError('ciphertext too short')
    ct, tag = ct_tag[:-16], ct_tag[-16:]
    poly_key = _chacha_block(key, 0, nonce)[:32]
    mac_data = aad + b'\0' * ((-len(aad)) % 16) + ct + b'\0' * ((-len(ct)) % 16) \
        + struct.pack('<QQ', len(aad), len(ct))
    if not hmac.compare_digest(_poly1305(mac_data, poly_key), tag):
        raise ValueError('ChaCha20-Poly1305 tag mismatch')
    return _chacha_xor(key, nonce, 1, ct)

# ---------- ECDSA P-256 verify (for V2 text + .ml signed wrapper) ----------
_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
_A = _P - 3
_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
_G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
      0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)
_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
def _ec_add(Pt, Qt):
    if Pt is None: return Qt
    if Qt is None: return Pt
    x1, y1 = Pt; x2, y2 = Qt
    if x1 == x2 and (y1 + y2) % _P == 0: return None
    if Pt == Qt: m = (3*x1*x1 + _A) * pow(2*y1, -1, _P) % _P
    else: m = (y2 - y1) * pow(x2 - x1, -1, _P) % _P
    x3 = (m*m - x1 - x2) % _P
    return x3, (m*(x1 - x3) - y1) % _P
def _ec_mul(k, Pt):
    R = None
    while k:
        if k & 1: R = _ec_add(R, Pt)
        Pt = _ec_add(Pt, Pt); k >>= 1
    return R
def _der_ints(sig):
    # ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }
    if sig[0] != 0x30: raise ValueError('bad DER signature')
    i = 2
    if sig[1] & 0x80: i = 2 + (sig[1] & 0x7f)
    vals = []
    for _ in range(2):
        if sig[i] != 0x02: raise ValueError('bad DER signature')
        ln = sig[i+1]; vals.append(int.from_bytes(sig[i+2:i+2+ln], 'big')); i += 2 + ln
    return vals
def ecdsa_verify(pub_xy, data, sig_der):
    r, s = _der_ints(sig_der)
    if not (1 <= r < _N and 1 <= s < _N): return False
    z = int.from_bytes(hashlib.sha256(data).digest(), 'big')
    w = pow(s, -1, _N)
    Pt = _ec_add(_ec_mul(z*w % _N, _G), _ec_mul(r*w % _N, pub_xy))
    return Pt is not None and Pt[0] % _N == r
def _spki_xy(spki_der):
    # uncompressed point is the last 65 bytes of a P-256 SPKI
    pt = spki_der[-65:]
    if pt[0] != 4: raise ValueError('not an uncompressed P-256 point')
    return int.from_bytes(pt[1:33], 'big'), int.from_bytes(pt[33:], 'big')

# ---------- MR VPN TUNNEL specifics ----------
ML_MAGIC = b'MVCP'
ML_FIXED_KEY = hashlib.sha256(b'zTvVvcRw8Mia3CsXR8GslSL7uGRS6_MU1cNudxYSaaUzlwO72aE2bKcqs-5_7B_m').digest()
# V2 text: master = SHA-256(signing cert DER of com.sshproxy.vpn 1.0.597)
V2_MASTER = bytes.fromhex('5feec753fc5645e7fc26c6a9bd97e39fd9db60b5bba753e30b80abac4171679e')
V2_CONST = bytes.fromhex('cafe1001bb2d216b0b773d10e5962760' 'b658df9472ffb3a858c761ac0ff1a4f5')
V2_PACKAGE = b'com.sshproxy.vpn'
V2_SIGN_PUB = _spki_xy(base64.b64decode(
    'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEQ45VSeJF9MB1oDKd0JG1BilJToTl07uJKY/LW9huUOkDpN0RkR27ke6gSUD42Jd6jymOFkTH0/DnrfGE5gjZUg=='))
BASE62 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'

def base62_decode(s):
    s = s.strip()
    zeros = len(s) - len(s.lstrip('0'))
    n = 0
    for ch in s:
        v = BASE62.find(ch)
        if v < 0: raise ValueError(f'invalid base62 char: {ch!r}')
        n = n*62 + v
    body = n.to_bytes((n.bit_length()+7)//8, 'big') if n else b''
    return b'\0'*zeros + body

def _hmac(key, msg): return hmac.new(key, msg, hashlib.sha256).digest()
def v2_key(salt16):
    step1 = _hmac(V2_CONST, V2_MASTER)
    step2 = _hmac(salt16, step1)
    info = b'MRVPN-V2/chacha20poly1305|' + V2_PACKAGE + b'\x01'
    return _hmac(step2, info)

def decode_ml(data, password=None):
    if len(data) < 15 or data[:4] != ML_MAGIC:
        raise DecodeError('DECODE_FAILED')
    version, flags, byte6 = data[4], data[5], data[6]
    if version != 3: raise DecodeError('UNSUPPORTED_VERSION')
    if flags not in (0, 1): raise DecodeError('DECODE_FAILED')
    expiry_ms = struct.unpack('>Q', data[7:15])[0]
    meta = {'format': 'ml-v3', 'app': {'package': 'com.sshproxy.vpn', 'version_name': '1.0.597', 'version_code': 597, 'name': 'MR VPN TUNNEL'}, 'version': version, 'password_protected': bool(flags),
            'rooted_block': bool(byte6 & 1), 'expiry_ms': expiry_ms or None}
    aad = data[:15]
    if flags == 0:
        nonce, ct = data[15:27], data[27:]
        plain = aes_gcm_decrypt(ML_FIXED_KEY, nonce, ct, aad)
    else:
        if not password:
            raise DecodeError('PASSWORD_REQUIRED')
        salt, nonce, ct = data[15:31], data[31:43], data[43:]
        last = None
        for iters in (600000, 210000):
            key = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, iters, 32)
            try:
                plain = aes_gcm_decrypt(key, nonce, ct, aad); meta['pbkdf2_iterations'] = iters; break
            except ValueError as e:
                last = e
        else:
            raise DecodeError('AUTH_FAILED')
    wrapper = json.loads(plain.decode('utf-8'))
    meta['wrapper_keys'] = sorted(wrapper.keys())
    if 'data' in wrapper:
        if 'signature' in wrapper and 'ownerPublicKey' in wrapper:
            pub = _spki_xy(base64.b64decode(wrapper['ownerPublicKey']))
            meta['owner_signature_valid'] = ecdsa_verify(
                pub, wrapper['data'].encode(), base64.b64decode(wrapper['signature']))
        try:
            meta['config'] = json.loads(wrapper['data'])
        except ValueError:
            meta['config'] = wrapper['data']
    else:
        meta['config'] = wrapper
    return meta

def decode_text(text):
    text = text.strip()
    if not text.upper().startswith('MRVPN://'):
        raise DecodeError('DECODE_FAILED')
    rest = text[len('MRVPN://'):]
    if not rest.upper().startswith('V2.'):
        # Legacy v1: AES-GCM key is fetched by the app from Firestore
        # v1_keys/current after Firebase anonymous auth. SP-DECODE does
        # not connect that route: honest partial, structure + signature
        # surfaced, config stays sealed.
        try:
            blob = base62_decode(rest)
        except ValueError:
            raise DecodeError('DECODE_FAILED')
        if len(blob) < 17 or blob[0] != 1:
            raise DecodeError('DECODE_FAILED')
        ct_len = struct.unpack('>H', blob[1:3])[0]
        sig_off = 15 + ct_len
        if len(blob) < sig_off + 2:
            raise DecodeError('DECODE_FAILED')
        sig_len = struct.unpack('>H', blob[sig_off:sig_off+2])[0]
        sig = blob[sig_off+2:sig_off+2+sig_len]
        if len(sig) != sig_len:
            raise DecodeError('DECODE_FAILED')
        try:
            sig_ok = ecdsa_verify(V2_SIGN_PUB, blob[:sig_off], sig)
        except Exception:
            sig_ok = False
        return {'format': 'text-legacy-v1', 'status': 'partial',
                'app_signature_valid': sig_ok,
                'decryptionStatus': {'complete': False, 'unresolvedFields': 1,
                                     'locations': ['config']},
                'unresolvedFields': ['config'],
                'note': 'Legacy v1 key lives in Firestore v1_keys/current '
                        '(Firebase anonymous auth); not connected in '
                        'SP-DECODE, config stays sealed.'}
    data = base62_decode(rest[3:])
    if len(data) < 50 or data[0] != 2 or data[1] != 0:
        raise DecodeError('DECODE_FAILED')
    salt, nonce = data[2:18], data[18:30]
    clen = struct.unpack('>H', data[30:32])[0]
    ct = data[32:32+clen]
    off = 32 + clen
    if len(ct) != clen or len(data) < off + 2:
        raise DecodeError('DECODE_FAILED')
    slen = struct.unpack('>H', data[off:off+2])[0]
    sig = data[off+2:off+2+slen]
    if len(sig) != slen:
        raise DecodeError('DECODE_FAILED')
    try:
        sig_ok = ecdsa_verify(V2_SIGN_PUB, data[:off], sig)
    except Exception:
        sig_ok = False
    try:
        plain = chacha_poly_decrypt(v2_key(salt), nonce, ct, data[:32])
    except ValueError:
        raise DecodeError('DECODE_FAILED')
    try:
        config = json.loads(plain.decode('utf-8'))
    except ValueError:
        config = plain.decode('utf-8', 'replace')
    return {'format': 'text-v2', 'signature_valid': sig_ok, 'config': config}

def decode(raw, password=None):
    """Supplied-bridge contract: .ml bytes or MRVPN:// text (bytes/str)."""
    if isinstance(raw, (bytes, bytearray)):
        data = bytes(raw)
        if data[:4] == ML_MAGIC:
            return decode_ml(data, password)
        try:
            text = data.decode('utf-8').strip()
        except UnicodeDecodeError:
            raise DecodeError('DECODE_FAILED')
    else:
        text = str(raw).strip()
    if text.upper().startswith('MRVPN://'):
        return decode_text(text)
    raise DecodeError('DECODE_FAILED')

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('file', nargs='?', help='.ml file')
    ap.add_argument('--text', help='MRVPN://... text config')
    ap.add_argument('--password', help='creator password for a protected .ml')
    a = ap.parse_args()
    try:
        if a.text:
            result = decode_text(a.text)
        elif a.file:
            with open(a.file, 'rb') as f: data = f.read()
            result = decode(data, a.password)
        else:
            ap.error('give a .ml file or --text')
    except DecodeError as e:
        print(json.dumps({'workerError': e.code})); return 3
    except Exception:
        print(json.dumps({'workerError': 'DECODE_FAILED'})); return 3
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0

if __name__ == '__main__':
    sys.exit(main())
